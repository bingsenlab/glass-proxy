"""Host / DNS Mapping rules (override destination IP/host/port while preserving TLS SNI)."""

from __future__ import annotations

import json
import os
import tempfile
import threading
import uuid
from dataclasses import asdict, dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from typing import Any


def _normalize_host(raw: str) -> str:
    val = raw.strip().lower()
    if "://" in val:
        val = val.split("://", 1)[1]
    if "/" in val:
        val = val.split("/", 1)[0]
    if val.startswith("[") and val.endswith("]"):
        val = val[1:-1]
    return val.strip()


def _parse_optional_port(raw: Any) -> int | None:
    if raw is None or raw == "":
        return None
    if isinstance(raw, bool):
        raise ValueError("Port must be an integer 1..65535")
    port = int(raw)
    if not (1 <= port <= 65535):
        raise ValueError("Port must be between 1 and 65535")
    return port


def _host_matches(host: str, pattern: str) -> bool:
    h = _normalize_host(host)
    p = _normalize_host(pattern)
    if not h or not p:
        return False
    if p == "*":
        return True
    if p.startswith("*."):
        suffix = p[2:]
        if h == suffix or h.endswith(f".{suffix}"):
            return True
    return fnmatchcase(h, p)


@dataclass(slots=True)
class HostMappingRule:
    id: str
    name: str
    source_host: str
    source_port: int | None
    target_host: str
    target_port: int | None
    enabled: bool = True

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> HostMappingRule:
        source_host = _normalize_host(str(raw.get("source_host") or ""))
        target_host = _normalize_host(str(raw.get("target_host") or ""))
        if not source_host:
            raise ValueError("Host mapping rule requires a non-empty 'source_host'.")
        if not target_host:
            raise ValueError("Host mapping rule requires a non-empty 'target_host'.")
        return cls(
            id=str(raw.get("id") or f"hm-{uuid.uuid4().hex[:10]}"),
            name=str(raw.get("name") or f"{source_host} -> {target_host}").strip()[:120],
            source_host=source_host,
            source_port=_parse_optional_port(raw.get("source_port")),
            target_host=target_host,
            target_port=_parse_optional_port(raw.get("target_port")),
            enabled=bool(raw.get("enabled", True)),
        )


def parse_hosts_text(raw_text: str) -> list[HostMappingRule]:
    """Parse standard `/etc/hosts` formatted text into HostMappingRule entries."""
    rules: list[HostMappingRule] = []
    seen: set[tuple[str, str]] = set()
    for line in raw_text.splitlines():
        stripped = line.split("#", 1)[0].strip()
        if not stripped:
            continue
        parts = stripped.split()
        if len(parts) < 2:
            continue
        target_ip = _normalize_host(parts[0])
        if not target_ip:
            continue
        for domain in parts[1:]:
            src = _normalize_host(domain)
            if not src or src in ("localhost", "localhost.localdomain", "broadcasthost"):
                continue
            key = (src, target_ip)
            if key in seen:
                continue
            seen.add(key)
            rules.append(
                HostMappingRule(
                    id=f"hm-{uuid.uuid4().hex[:10]}",
                    name=f"{src} -> {target_ip}",
                    source_host=src,
                    source_port=None,
                    target_host=target_ip,
                    target_port=None,
                    enabled=True,
                )
            )
    return rules


class HostMappingStore:
    """Thread-safe persisted Host/DNS Mapping rule store."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._enabled: bool = True
        self._rules: list[HostMappingRule] = []
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._enabled = bool(data.get("enabled", True))
                loaded: list[HostMappingRule] = []
                for item in data.get("rules", []):
                    if isinstance(item, dict):
                        try:
                            loaded.append(HostMappingRule.from_dict(item))
                        except ValueError:
                            continue
                self._rules = loaded
        except Exception:  # noqa: BLE001
            self._enabled = True
            self._rules = []

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(
            {
                "enabled": self._enabled,
                "rules": [r.to_dict() for r in self._rules],
            },
            indent=2,
            ensure_ascii=False,
        )
        fd, tmp = tempfile.mkstemp(prefix=".host_mapping_", suffix=".tmp", dir=str(self._path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "rules": [r.to_dict() for r in self._rules],
            }

    def _parse_rules(self, rules: list[Any]) -> list[HostMappingRule]:
        parsed: list[HostMappingRule] = []
        for idx, item in enumerate(rules):
            if not isinstance(item, dict):
                raise ValueError(f"Host mapping rule #{idx + 1} must be a JSON object")
            parsed.append(HostMappingRule.from_dict(item))
        return parsed

    def validate_replace(self, *, enabled: bool, rules: list[Any]) -> None:
        self._parse_rules(rules)

    def replace(self, *, enabled: bool, rules: list[dict[str, Any]]) -> dict[str, Any]:
        parsed = self._parse_rules(rules)
        with self._lock:
            self._enabled = bool(enabled)
            self._rules = parsed
            self._save_locked()
            return self.snapshot()

    def import_hosts(self, raw_text: str, *, replace_existing: bool = False) -> tuple[dict[str, Any], int]:
        incoming = parse_hosts_text(raw_text)
        with self._lock:
            if replace_existing:
                self._rules = incoming
            else:
                existing_keys = {(r.source_host, r.source_port) for r in self._rules}
                for rule in incoming:
                    key = (rule.source_host, rule.source_port)
                    if key in existing_keys:
                        self._rules = [
                            rule if (r.source_host, r.source_port) == key else r for r in self._rules
                        ]
                    else:
                        self._rules.append(rule)
                        existing_keys.add(key)
            self._save_locked()
            return self.snapshot(), len(incoming)

    def match(self, host: str, port: int) -> tuple[str, int] | None:
        with self._lock:
            if not self._enabled or not self._rules:
                return None
            for rule in self._rules:
                if not rule.enabled:
                    continue
                if rule.source_port is not None and rule.source_port != port:
                    continue
                if _host_matches(host, rule.source_host):
                    return rule.target_host, (rule.target_port if rule.target_port is not None else port)
            return None
