"""Proxyman-style domain-targeted SSL Proxying rule engine with atomic persistence."""

from __future__ import annotations

import fnmatch
import ipaddress
import json
import os
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

SslMode = Literal["allowlist", "all"]

_MULTI_LABEL_PUBLIC_SUFFIXES = frozenset({
    "co.uk",
    "org.uk",
    "ac.uk",
    "gov.uk",
    "com.cn",
    "net.cn",
    "org.cn",
    "edu.cn",
    "gov.cn",
    "com.au",
    "net.au",
    "org.au",
    "co.jp",
    "ne.jp",
    "or.jp",
    "com.hk",
    "com.tw",
    "com.sg",
    "co.kr",
    "com.br",
    "com.mx",
    "co.in",
    "co.nz",
    "co.za",
})


def _split_pattern_host_port(raw: str) -> tuple[str, int | None]:
    pat = normalize_pattern(raw)
    if not pat:
        return "", None
    if pat.startswith("[") and "]:" in pat:
        bracket_host, port_part = pat.rsplit("]:", 1)
        if port_part.isdigit():
            return bracket_host[1:], int(port_part)
    if pat.startswith("[") and pat.endswith("]"):
        return pat[1:-1], None
    if pat.count(":") == 1:
        host_part, port_part = pat.rsplit(":", 1)
        if port_part.isdigit():
            return host_part, int(port_part)
    return pat, None


def _is_wildcard_pattern(pattern: str) -> bool:
    host_part, _ = _split_pattern_host_port(pattern)
    if not host_part or is_ip_literal(host_part):
        return False
    return any(ch in host_part for ch in ("*", "?", "["))


def _strip_host_port(raw: str) -> str:
    host_part, _ = _split_pattern_host_port(raw)
    return host_part


def is_ip_literal(host: str) -> bool:
    h = _strip_host_port(host)
    if not h:
        return False
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        return False


def normalize_pattern(raw: str) -> str:
    text = raw.strip().lower()
    if "://" in text:
        text = text.split("://", 1)[1]
    if "/" in text:
        text = text.split("/", 1)[0]
    return text.strip()


def host_matches_pattern(host: str, port: int, pattern: str) -> bool:
    pat, target_port = _split_pattern_host_port(pattern)
    if not pat:
        return False

    h = _strip_host_port(host)
    if target_port is not None and target_port != port:
        return False

    if pat == "*":
        return True

    # Proxyman-intuitive wildcard: `*.example.com` matches both `api.example.com` AND `example.com`
    if pat.startswith("*."):
        suffix = pat[2:]
        if h == suffix or h.endswith("." + suffix):
            return True

    if is_ip_literal(pat):
        return h == pat

    return fnmatch.fnmatchcase(h, pat)


def is_blanket_wildcard_pattern(pattern: str) -> bool:
    """Return True for match-all or non-concrete wildcard patterns (`*`, `*.*`, `?*`, `[! ]*`, etc.)."""
    clean = normalize_pattern(pattern)
    if not clean:
        return True
    bare_host, _ = _split_pattern_host_port(clean)
    if not bare_host:
        return True
    # Reject fnmatch metacharacters (`?`, `[`, `]`) that are invalid in DNS hostnames and can match every host
    if any(ch in bare_host for ch in ("?", "[", "]")):
        return True
    # Require at least one concrete alphanumeric label character after removing wildcards and dots
    stripped = bare_host.replace("*", "").replace(".", "").strip()
    return not stripped or not any(ch.isalnum() for ch in stripped)


def wildcard_for_host(host: str) -> str:
    h = _strip_host_port(host)
    if not h:
        return "*"
    # Never synthesize wildcards for IP literals or single-label hostnames like localhost
    if is_ip_literal(h):
        return h
    parts = [p for p in h.split(".") if p]
    if len(parts) < 2:
        return h
    if len(parts) >= 3 and ".".join(parts[-2:]) in _MULTI_LABEL_PUBLIC_SUFFIXES:
        return "*." + ".".join(parts[-3:])
    if len(parts) == 2 and ".".join(parts) in _MULTI_LABEL_PUBLIC_SUFFIXES:
        return h
    return "*." + ".".join(parts[-2:])


@dataclass(slots=True)
class SslRule:
    pattern: str
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {"pattern": self.pattern, "enabled": self.enabled}

    @classmethod
    def from_dict(cls, raw: Any) -> SslRule | None:
        if isinstance(raw, str):
            pat = normalize_pattern(raw)
            return cls(pattern=pat, enabled=True) if pat else None
        if isinstance(raw, dict):
            pat = normalize_pattern(str(raw.get("pattern", "")))
            if not pat:
                return None
            return cls(pattern=pat, enabled=bool(raw.get("enabled", True)))
        return None


class SslRuleStore:
    """Thread-safe, hot-reloadable SSL Proxying rule manager persisted as JSON.

    Supports an in-memory ephemeral domain override layer (never written to disk,
    cleared on restart) that takes precedence over persisted rules.
    """

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._mode: SslMode = "allowlist"
        self._include_rules: list[SslRule] = []
        self._exclude_rules: list[SslRule] = []
        # pattern -> (enabled, source, created_at_ms)
        self._ephemeral_overrides: dict[str, tuple[bool, str, int]] = {}
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        if not isinstance(data, dict):
            return
        mode = data.get("mode")
        if mode in ("allowlist", "all"):
            self._mode = mode
        inc = [r for item in data.get("include_rules", []) if (r := SslRule.from_dict(item)) is not None]
        exc = [r for item in data.get("exclude_rules", []) if (r := SslRule.from_dict(item)) is not None]
        self._include_rules = inc
        self._exclude_rules = exc

    def _persisted_payload_locked(self) -> dict[str, Any]:
        return {
            "mode": self._mode,
            "include_rules": [r.to_dict() for r in self._include_rules],
            "exclude_rules": [r.to_dict() for r in self._exclude_rules],
        }

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = self._persisted_payload_locked()
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._path)

    def ephemeral_count(self) -> int:
        with self._lock:
            return len(self._ephemeral_overrides)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "mode": self._mode,
                "include_rules": [r.to_dict() for r in self._include_rules],
                "exclude_rules": [r.to_dict() for r in self._exclude_rules],
                "ephemeral_rules": [
                    {
                        "pattern": pat,
                        "enabled": enabled,
                        "ephemeral": True,
                        "source": source,
                        "created_at_ms": created_at_ms,
                    }
                    for pat, (enabled, source, created_at_ms) in self._ephemeral_overrides.items()
                ],
            }

    def should_decrypt(self, host: str, port: int = 443) -> bool:
        if not host:
            return False
        with self._lock:
            # 0. In-memory ephemeral overrides take precedence (exact+port > exact > wildcard+port > wildcard)
            if self._ephemeral_overrides:
                for want_wildcard in (False, True):
                    for want_port in (True, False):
                        for pat, (enabled, _, _) in self._ephemeral_overrides.items():
                            _, pat_port = _split_pattern_host_port(pat)
                            if (
                                _is_wildcard_pattern(pat) == want_wildcard
                                and (pat_port is not None) == want_port
                                and host_matches_pattern(host, port, pat)
                            ):
                                return enabled

            # 1. Exact exclude rule always wins
            for rule in self._exclude_rules:
                if rule.enabled and not _is_wildcard_pattern(rule.pattern) and host_matches_pattern(host, port, rule.pattern):
                    return False
            # 2. Exact include rule overrides broader wildcard exclude rules
            for rule in self._include_rules:
                if rule.enabled and not _is_wildcard_pattern(rule.pattern) and host_matches_pattern(host, port, rule.pattern):
                    return True
            # 3. Wildcard exclude rules
            for rule in self._exclude_rules:
                if rule.enabled and _is_wildcard_pattern(rule.pattern) and host_matches_pattern(host, port, rule.pattern):
                    return False
            # 4. Mode fallback or wildcard include rules
            if self._mode == "all":
                return True
            return any(
                rule.enabled and _is_wildcard_pattern(rule.pattern) and host_matches_pattern(host, port, rule.pattern)
                for rule in self._include_rules
            )

    def clear_ephemeral(self) -> tuple[int, dict[str, Any]]:
        with self._lock:
            count = len(self._ephemeral_overrides)
            self._ephemeral_overrides.clear()
            return count, self.snapshot()

    def remove_ephemeral(self, pattern: str) -> tuple[bool, dict[str, Any]]:
        norm = normalize_pattern(pattern)
        with self._lock:
            removed = self._ephemeral_overrides.pop(norm, None) is not None
            return removed, self.snapshot()

    def _parse_replace(
        self,
        *,
        mode: SslMode,
        include_rules: list[Any],
        exclude_rules: list[Any],
    ) -> tuple[SslMode, list[SslRule], list[SslRule]]:
        if mode not in ("allowlist", "all"):
            raise ValueError("mode must be 'allowlist' or 'all'")
        parsed_inc = self._dedupe([r for item in include_rules if (r := SslRule.from_dict(item)) is not None])
        parsed_exc = self._dedupe([r for item in exclude_rules if (r := SslRule.from_dict(item)) is not None])
        return mode, parsed_inc, parsed_exc

    def validate_replace(
        self,
        *,
        mode: SslMode,
        include_rules: list[Any],
        exclude_rules: list[Any],
    ) -> None:
        self._parse_replace(mode=mode, include_rules=include_rules, exclude_rules=exclude_rules)

    def replace(
        self,
        *,
        mode: SslMode,
        include_rules: list[Any],
        exclude_rules: list[Any],
    ) -> dict[str, Any]:
        parsed_mode, parsed_inc, parsed_exc = self._parse_replace(
            mode=mode,
            include_rules=include_rules,
            exclude_rules=exclude_rules,
        )
        with self._lock:
            self._mode = parsed_mode
            self._include_rules = parsed_inc
            self._exclude_rules = parsed_exc
            self._save_locked()
            return self.snapshot()

    def toggle_domain(
        self,
        *,
        host: str,
        enable: bool,
        wildcard: bool = False,
        port: int | None = None,
        ephemeral: bool = False,
        source: str = "user",
        allow_blanket_wildcard: bool = True,
    ) -> dict[str, Any]:
        clean = normalize_pattern(host)
        if not clean:
            raise ValueError("host must be non-empty")
        bare_host, inline_port = _split_pattern_host_port(clean)
        effective_port = port if port is not None else (inline_port if inline_port is not None else 443)
        if not (1 <= effective_port <= 65535):
            raise ValueError("port must be between 1 and 65535")
        pattern = wildcard_for_host(bare_host) if wildcard else clean
        if wildcard:
            explicit_port = port if port is not None else inline_port
            if explicit_port is not None and explicit_port != 443:
                pattern = f"[{pattern}]:{explicit_port}" if ":" in pattern else f"{pattern}:{explicit_port}"
        elif port is not None and inline_port is None:
            pattern = f"[{bare_host}]:{effective_port}" if ":" in bare_host else f"{bare_host}:{effective_port}"
        if not allow_blanket_wildcard and (
            is_blanket_wildcard_pattern(clean) or is_blanket_wildcard_pattern(pattern)
        ):
            raise PermissionError(
                "Blanket wildcard SSL decryption ('*') is forbidden for CLI callers; specify a concrete domain or subdomain wildcard like *.example.com."
            )

        with self._lock:
            if ephemeral:
                norm_source = source if source in ("agent", "cli", "user") else "agent"
                self._ephemeral_overrides[pattern] = (bool(enable), norm_source, int(time.time() * 1000))
                return self.snapshot()

            # Persisting a domain clears any ephemeral override on the same pattern.
            self._ephemeral_overrides.pop(pattern, None)
            if enable:
                # Only remove exact same exclude rule; preserve broader wildcard excludes
                self._exclude_rules = [r for r in self._exclude_rules if r.pattern != pattern]
                # Also remove port-scoped exact exclude if toggling a specific port
                port_scoped = (
                    f"[{bare_host}]:{effective_port}"
                    if ":" in bare_host
                    else f"{bare_host}:{effective_port}"
                )
                if not wildcard:
                    self._exclude_rules = [r for r in self._exclude_rules if r.pattern != port_scoped]
                still_excluded = any(
                    r.enabled and host_matches_pattern(bare_host, effective_port, r.pattern)
                    for r in self._exclude_rules
                )
                if self._mode == "allowlist" or still_excluded:
                    updated = False
                    for r in self._include_rules:
                        if r.pattern == pattern:
                            r.enabled = True
                            updated = True
                            break
                    if not updated:
                        self._include_rules.append(SslRule(pattern=pattern, enabled=True))
            else:
                self._include_rules = [r for r in self._include_rules if r.pattern != pattern]
                port_scoped = (
                    f"[{bare_host}]:{effective_port}"
                    if ":" in bare_host
                    else f"{bare_host}:{effective_port}"
                )
                if not wildcard:
                    self._include_rules = [r for r in self._include_rules if r.pattern != port_scoped]
                if self._mode == "allowlist":
                    # If still matched by a broader wildcard include rule on this port, add to exclude_rules
                    if any(
                        r.enabled and host_matches_pattern(bare_host, effective_port, r.pattern)
                        for r in self._include_rules
                    ):
                        if not any(r.pattern == pattern for r in self._exclude_rules):
                            self._exclude_rules.append(SslRule(pattern=pattern, enabled=True))
                else:
                    updated = False
                    for r in self._exclude_rules:
                        if r.pattern == pattern:
                            r.enabled = True
                            updated = True
                            break
                    if not updated:
                        self._exclude_rules.append(SslRule(pattern=pattern, enabled=True))

            self._save_locked()
            return self.snapshot()

    @staticmethod
    def _dedupe(rules: list[SslRule]) -> list[SslRule]:
        seen: set[str] = set()
        out: list[SslRule] = []
        for r in rules:
            if r.pattern not in seen:
                seen.add(r.pattern)
                out.append(r)
        return out
