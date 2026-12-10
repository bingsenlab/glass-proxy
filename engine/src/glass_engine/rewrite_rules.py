"""Map Local and Map Remote traffic rewrite rule engine with atomic JSON persistence."""

from __future__ import annotations

import fnmatch
import json
import logging
import os
import re
import sys
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit

logger = logging.getLogger("glass_engine.rewrite")

SourceType = Literal["inline", "file"]
MAX_MAP_LOCAL_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB cap


def _split_host_and_port(netloc: str) -> tuple[str, str | None]:
    if netloc.startswith("["):
        if "]:" in netloc:
            h, p = netloc.rsplit("]:", 1)
            return h[1:], p
        if netloc.endswith("]"):
            return netloc[1:-1], None
    if netloc.count(":") == 1:
        h, p = netloc.rsplit(":", 1)
        return h, p
    return netloc, None


def url_matches_rule(
    *,
    pattern: str,
    is_regex: bool,
    methods: list[str],
    method: str,
    url: str,
    host: str,
    path: str,
) -> bool:
    """Match an HTTP request against a glob or regex URL/Host/Path pattern and optional methods."""
    if methods:
        allowed = {m.strip().upper() for m in methods if m.strip()}
        if allowed and method.upper() not in allowed:
            return False

    pat = pattern.strip()
    if not pat:
        return False

    if is_regex:
        try:
            return re.search(pat, url, re.IGNORECASE) is not None
        except re.error:
            return False

    low_pat = pat.lower()
    low_url = url.lower()
    low_host = host.lower()
    low_path = path.lower()
    path_no_query = low_path.split("?", 1)[0]

    # Full URL glob (e.g. https://api.example.com/v1/*) — match scheme, host[:port], and path separately
    # so `*` in the host component cannot cross `/` into the path.
    if "://" in low_pat:
        pat_scheme, pat_rest = low_pat.split("://", 1)
        if "/" in pat_rest:
            pat_netloc, pat_path_rest = pat_rest.split("/", 1)
            pat_path = "/" + pat_path_rest
        else:
            pat_netloc, pat_path = pat_rest, None

        parsed_u = urlsplit(low_url)
        if not fnmatch.fnmatchcase(parsed_u.scheme, pat_scheme):
            return False

        pat_h, pat_p = _split_host_and_port(pat_netloc)
        actual_host = (parsed_u.hostname or low_host).lower()
        if not _host_glob_match(actual_host, pat_h):
            return False
        default_port = 443 if parsed_u.scheme == "https" else 80
        actual_port = parsed_u.port or default_port
        if pat_p is not None:
            if not fnmatch.fnmatchcase(str(actual_port), pat_p):
                return False
        else:
            # Full URL rules without an explicit `:port` match the scheme's default port only
            # (use `:*` explicitly to match any port).
            expected_default = 443 if pat_scheme == "https" else (80 if pat_scheme == "http" else default_port)
            if actual_port != expected_default:
                return False

        if pat_path is None:
            return True
        return fnmatch.fnmatchcase(low_path, pat_path) or fnmatch.fnmatchcase(path_no_query, pat_path)

    # Path-only glob (e.g. /api/v1/users*)
    if low_pat.startswith("/"):
        return fnmatch.fnmatchcase(low_path, low_pat) or fnmatch.fnmatchcase(path_no_query, low_pat)

    # Host + path glob (e.g. api.example.com/v1/* or *.example.com/api/*)
    if "/" in low_pat:
        pat_host, pat_path = low_pat.split("/", 1)
        pat_path = "/" + pat_path
        host_ok = _host_glob_match(low_host, pat_host)
        if not host_ok:
            return False
        return fnmatch.fnmatchcase(low_path, pat_path) or fnmatch.fnmatchcase(path_no_query, pat_path)

    # Host-only glob (e.g. *.example.com or api.example.com)
    return _host_glob_match(low_host, low_pat)


def _host_glob_match(host: str, pat_host: str) -> bool:
    if pat_host == "*":
        return True
    if pat_host.startswith("*."):
        suffix = pat_host[2:]
        if host == suffix or host.endswith("." + suffix):
            return True
    return fnmatch.fnmatchcase(host, pat_host)


def compute_remote_target_url(rule: MapRemoteRule, original_url: str) -> str:
    """Rewrite `original_url` to the target specified by `rule`."""
    target_raw = rule.target_url.strip()
    if "://" not in target_raw:
        target_raw = "http://" + target_raw
    orig = urlsplit(original_url)
    target = urlsplit(target_raw)

    new_scheme = target.scheme or orig.scheme
    new_netloc = target.netloc or orig.netloc
    target_path = target.path or ""

    if not rule.preserve_path:
        new_path = target_path or "/"
        return urlunsplit((new_scheme, new_netloc, new_path, target.query, ""))

    # Determine prefix from pattern so `/api/*` -> `http://localhost:8080/v2` maps `/api/users` -> `/v2/users`
    remainder_path = orig.path or "/"
    pat = rule.url_pattern.strip()
    if not rule.is_regex and pat:
        pat_path = ""
        if "://" in pat:
            pat_path = urlsplit(pat).path
        elif pat.startswith("/"):
            pat_path = pat.split("?", 1)[0]
        elif "/" in pat:
            pat_path = "/" + pat.split("/", 1)[1].split("?", 1)[0]

        if pat_path:
            prefix = pat_path.split("*", 1)[0].split("?", 1)[0]
            if prefix and prefix != "/" and orig.path.lower().startswith(prefix.lower()):
                tail = orig.path[len(prefix) :]
                if not tail.startswith("/"):
                    tail = "/" + tail
                remainder_path = tail

    base_path = target_path.rstrip("/")
    if base_path:
        joined_path = base_path + (remainder_path if remainder_path.startswith("/") else "/" + remainder_path)
    else:
        joined_path = remainder_path or "/"

    new_query = target.query if target.query else orig.query
    return urlunsplit((new_scheme, new_netloc, joined_path, new_query, ""))


@dataclass(slots=True)
class MapLocalRule:
    id: str
    name: str
    url_pattern: str
    enabled: bool = True
    is_regex: bool = False
    methods: list[str] = field(default_factory=list)
    status_code: int = 200
    content_type: str = "application/json; charset=utf-8"
    headers: list[list[str]] = field(default_factory=list)
    source_type: SourceType = "inline"
    body_text: str = ""
    file_path: str = ""
    ephemeral: bool = False
    source: str = "user"
    created_at_ms: int | None = None
    expires_at_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "url_pattern": self.url_pattern,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
            "methods": list(self.methods),
            "status_code": self.status_code,
            "content_type": self.content_type,
            "headers": [list(h) for h in self.headers],
            "source_type": self.source_type,
            "body_text": self.body_text,
            "file_path": self.file_path,
            "ephemeral": self.ephemeral,
            "source": self.source,
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> MapLocalRule | None:
        if not isinstance(raw, dict):
            return None
        pat = str(raw.get("url_pattern", "")).strip()
        if not pat:
            return None
        rid = str(raw.get("id") or f"ml-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or pat).strip() or pat
        methods = [str(m).strip().upper() for m in raw.get("methods", []) if str(m).strip()]
        headers_raw = raw.get("headers", [])
        headers: list[list[str]] = []
        if isinstance(headers_raw, list):
            for item in headers_raw:
                if isinstance(item, (list, tuple)) and len(item) >= 2 and str(item[0]).strip():
                    headers.append([str(item[0]).strip(), str(item[1])])
        status_code = int(raw.get("status_code", 200))
        if not (100 <= status_code <= 599):
            status_code = 200
        source_type: SourceType = "file" if raw.get("source_type") == "file" else "inline"
        return cls(
            id=rid,
            name=name,
            url_pattern=pat,
            enabled=bool(raw.get("enabled", True)),
            is_regex=bool(raw.get("is_regex", False)),
            methods=methods,
            status_code=status_code,
            content_type=str(raw.get("content_type") or "application/json; charset=utf-8").strip(),
            headers=headers,
            source_type=source_type,
            body_text=str(raw.get("body_text") or ""),
            file_path=str(raw.get("file_path") or "").strip(),
        )


@dataclass(slots=True)
class MapRemoteRule:
    id: str
    name: str
    url_pattern: str
    target_url: str
    enabled: bool = True
    is_regex: bool = False
    methods: list[str] = field(default_factory=list)
    preserve_path: bool = True
    preserve_host_header: bool = False
    ephemeral: bool = False
    source: str = "user"
    created_at_ms: int | None = None
    expires_at_ms: int | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "url_pattern": self.url_pattern,
            "target_url": self.target_url,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
            "methods": list(self.methods),
            "preserve_path": self.preserve_path,
            "preserve_host_header": self.preserve_host_header,
            "ephemeral": self.ephemeral,
            "source": self.source,
            "created_at_ms": self.created_at_ms,
            "expires_at_ms": self.expires_at_ms,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> MapRemoteRule | None:
        if not isinstance(raw, dict):
            return None
        pat = str(raw.get("url_pattern", "")).strip()
        target = str(raw.get("target_url", "")).strip()
        if not pat or not target:
            return None
        rid = str(raw.get("id") or f"mr-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or f"{pat} -> {target}").strip()
        methods = [str(m).strip().upper() for m in raw.get("methods", []) if str(m).strip()]
        return cls(
            id=rid,
            name=name,
            url_pattern=pat,
            target_url=target,
            enabled=bool(raw.get("enabled", True)),
            is_regex=bool(raw.get("is_regex", False)),
            methods=methods,
            preserve_path=bool(raw.get("preserve_path", True)),
            preserve_host_header=bool(raw.get("preserve_host_header", False)),
        )


class RewriteRuleStore:
    """Thread-safe, hot-reloadable Map Local & Map Remote rule store persisted as JSON.

    Supports an in-memory ephemeral overlay (never persisted to disk, cleared on exit,
    optional TTL) that takes precedence over persisted rules.
    """

    def __init__(self, path: Path, *, protected_paths: list[Path] | None = None) -> None:
        self._path = path
        self._protected_paths: list[Path] = [
            p.expanduser().resolve(strict=False) for p in (protected_paths or [])
        ]
        self._lock = threading.RLock()
        self._map_local_enabled: bool = True
        self._map_remote_enabled: bool = True
        self._map_local_rules: list[MapLocalRule] = []
        self._map_remote_rules: list[MapRemoteRule] = []
        self._ephemeral_local_rules: list[MapLocalRule] = []
        self._ephemeral_remote_rules: list[MapRemoteRule] = []
        self._load()

    def _is_protected_file_path(self, raw_path: str) -> bool:
        if not raw_path or not self._protected_paths:
            return False
        try:
            resolved = Path(raw_path).expanduser().resolve(strict=False)
        except OSError:
            return True

        case_insensitive = sys.platform in ("darwin", "win32")
        cand_str = str(resolved)
        cand_fold = cand_str.casefold() if case_insensitive else cand_str
        sep = os.sep

        for protected in self._protected_paths:
            if resolved == protected or resolved.is_relative_to(protected):
                return True
            if case_insensitive:
                prot_fold = str(protected).casefold().rstrip(sep)
                if cand_fold == prot_fold or cand_fold.startswith(prot_fold + sep):
                    return True
            # Handle hardlinks / case-insensitive mounts / alias paths via OS inode identity
            if protected.exists():
                for candidate in (resolved, *resolved.parents):
                    try:
                        if candidate.exists() and os.path.samefile(candidate, protected):
                            return True
                    except OSError:
                        continue
        return False

    def _validate_map_local_file_path(self, rule: MapLocalRule) -> None:
        if rule.source_type == "file" and rule.file_path and self._is_protected_file_path(rule.file_path):
            raise ValueError(
                "Map Local file path cannot reference GlassProxy certificate keys or runtime secret files."
            )

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        if not isinstance(data, dict):
            return
        self._map_local_enabled = bool(data.get("map_local_enabled", True))
        self._map_remote_enabled = bool(data.get("map_remote_enabled", True))
        self._map_local_rules = [
            r for item in data.get("map_local_rules", []) if (r := MapLocalRule.from_dict(item)) is not None
        ]
        self._map_remote_rules = [
            r for item in data.get("map_remote_rules", []) if (r := MapRemoteRule.from_dict(item)) is not None
        ]

    def _prune_expired_locked(self, now_ms: int | None = None) -> bool:
        now = int(time.time() * 1000) if now_ms is None else now_ms
        before_l = len(self._ephemeral_local_rules)
        before_r = len(self._ephemeral_remote_rules)
        self._ephemeral_local_rules = [
            r for r in self._ephemeral_local_rules if r.expires_at_ms is None or r.expires_at_ms > now
        ]
        self._ephemeral_remote_rules = [
            r for r in self._ephemeral_remote_rules if r.expires_at_ms is None or r.expires_at_ms > now
        ]
        return len(self._ephemeral_local_rules) != before_l or len(self._ephemeral_remote_rules) != before_r

    def prune_expired(self) -> bool:
        with self._lock:
            return self._prune_expired_locked()

    def ephemeral_count(self) -> int:
        with self._lock:
            self._prune_expired_locked()
            return len(self._ephemeral_local_rules) + len(self._ephemeral_remote_rules)

    def _persisted_payload_locked(self) -> dict[str, Any]:
        return {
            "map_local_enabled": self._map_local_enabled,
            "map_remote_enabled": self._map_remote_enabled,
            "map_local_rules": [r.to_dict() for r in self._map_local_rules],
            "map_remote_rules": [r.to_dict() for r in self._map_remote_rules],
        }

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(self._persisted_payload_locked(), indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._path)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            self._prune_expired_locked()
            return {
                "map_local_enabled": self._map_local_enabled,
                "map_remote_enabled": self._map_remote_enabled,
                "map_local_rules": [
                    *[r.to_dict() for r in self._ephemeral_local_rules],
                    *[r.to_dict() for r in self._map_local_rules],
                ],
                "map_remote_rules": [
                    *[r.to_dict() for r in self._ephemeral_remote_rules],
                    *[r.to_dict() for r in self._map_remote_rules],
                ],
                "ephemeral_count": len(self._ephemeral_local_rules) + len(self._ephemeral_remote_rules),
            }

    def list_ephemeral(self) -> dict[str, Any]:
        with self._lock:
            self._prune_expired_locked()
            return {
                "map_local_rules": [r.to_dict() for r in self._ephemeral_local_rules],
                "map_remote_rules": [r.to_dict() for r in self._ephemeral_remote_rules],
                "count": len(self._ephemeral_local_rules) + len(self._ephemeral_remote_rules),
            }

    def add_ephemeral_rule(
        self,
        *,
        kind: str,
        payload: dict[str, Any],
        source: str = "agent",
        ttl_seconds: int | None = None,
    ) -> tuple[dict[str, Any], dict[str, Any]]:
        norm_kind = kind.strip().lower()
        if norm_kind not in ("map_local", "map_remote"):
            raise ValueError("kind must be 'map_local' or 'map_remote'")
        if ttl_seconds is not None and (isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int) or ttl_seconds <= 0):
            raise ValueError("ttl_seconds must be a positive integer")
        if ttl_seconds is not None and ttl_seconds > 86400:
            raise ValueError("ttl_seconds cannot exceed 86400 (24 hours)")

        now_ms = int(time.time() * 1000)
        expires_at_ms = now_ms + ttl_seconds * 1000 if ttl_seconds is not None else None
        norm_source = source if source in ("agent", "cli", "user") else "agent"

        if norm_kind == "map_local":
            rule_data = dict(payload)
            rule_data.setdefault("id", f"eml-{uuid.uuid4().hex[:10]}")
            rule = MapLocalRule.from_dict(rule_data)
            if rule is None:
                raise ValueError("Ephemeral Map Local rule requires a non-empty url_pattern")
            if rule.is_regex:
                try:
                    re.compile(rule.url_pattern)
                except re.error as exc:
                    raise ValueError(f"Map Local rule '{rule.name}' has invalid regex: {exc}") from exc
            self._validate_map_local_file_path(rule)
            rule.ephemeral = True
            rule.source = norm_source
            rule.created_at_ms = now_ms
            rule.expires_at_ms = expires_at_ms
            with self._lock:
                self._prune_expired_locked(now_ms)
                self._ephemeral_local_rules = [r for r in self._ephemeral_local_rules if r.id != rule.id]
                self._ephemeral_local_rules.insert(0, rule)
                return rule.to_dict(), self.snapshot()

        rule_data = dict(payload)
        rule_data.setdefault("id", f"emr-{uuid.uuid4().hex[:10]}")
        rule_remote = MapRemoteRule.from_dict(rule_data)
        if rule_remote is None:
            raise ValueError("Ephemeral Map Remote rule requires non-empty url_pattern and target_url")
        if rule_remote.is_regex:
            try:
                re.compile(rule_remote.url_pattern)
            except re.error as exc:
                raise ValueError(f"Map Remote rule '{rule_remote.name}' has invalid regex: {exc}") from exc
        rule_remote.ephemeral = True
        rule_remote.source = norm_source
        rule_remote.created_at_ms = now_ms
        rule_remote.expires_at_ms = expires_at_ms
        with self._lock:
            self._prune_expired_locked(now_ms)
            self._ephemeral_remote_rules = [r for r in self._ephemeral_remote_rules if r.id != rule_remote.id]
            self._ephemeral_remote_rules.insert(0, rule_remote)
            return rule_remote.to_dict(), self.snapshot()

    def remove_ephemeral(self, rule_id: str) -> tuple[bool, dict[str, Any]]:
        target = rule_id.strip()
        with self._lock:
            self._prune_expired_locked()
            before_l = len(self._ephemeral_local_rules)
            before_r = len(self._ephemeral_remote_rules)
            self._ephemeral_local_rules = [r for r in self._ephemeral_local_rules if r.id != target]
            self._ephemeral_remote_rules = [r for r in self._ephemeral_remote_rules if r.id != target]
            removed = len(self._ephemeral_local_rules) != before_l or len(self._ephemeral_remote_rules) != before_r
            return removed, self.snapshot()

    def clear_ephemeral(self) -> tuple[int, dict[str, Any]]:
        with self._lock:
            self._prune_expired_locked()
            count = len(self._ephemeral_local_rules) + len(self._ephemeral_remote_rules)
            self._ephemeral_local_rules = []
            self._ephemeral_remote_rules = []
            return count, self.snapshot()

    def replace(
        self,
        *,
        map_local_enabled: bool,
        map_remote_enabled: bool,
        map_local_rules: list[Any],
        map_remote_rules: list[Any],
    ) -> dict[str, Any]:
        parsed_local: list[MapLocalRule] = []
        for idx, item in enumerate(map_local_rules):
            if isinstance(item, dict) and item.get("ephemeral") is True:
                continue
            rule = MapLocalRule.from_dict(item)
            if rule is None:
                raise ValueError(f"Map Local rule #{idx + 1} requires a non-empty url_pattern")
            if rule.is_regex:
                try:
                    re.compile(rule.url_pattern)
                except re.error as exc:
                    raise ValueError(f"Map Local rule '{rule.name}' has invalid regex: {exc}") from exc
            self._validate_map_local_file_path(rule)
            parsed_local.append(rule)

        parsed_remote: list[MapRemoteRule] = []
        for idx, item in enumerate(map_remote_rules):
            if isinstance(item, dict) and item.get("ephemeral") is True:
                continue
            rule = MapRemoteRule.from_dict(item)
            if rule is None:
                raise ValueError(f"Map Remote rule #{idx + 1} requires non-empty url_pattern and target_url")
            if rule.is_regex:
                try:
                    re.compile(rule.url_pattern)
                except re.error as exc:
                    raise ValueError(f"Map Remote rule '{rule.name}' has invalid regex: {exc}") from exc
            parsed_remote.append(rule)

        with self._lock:
            self._map_local_enabled = bool(map_local_enabled)
            self._map_remote_enabled = bool(map_remote_enabled)
            self._map_local_rules = parsed_local
            self._map_remote_rules = parsed_remote
            self._save_locked()
            return self.snapshot()

    def match_map_remote(self, *, method: str, url: str, host: str, path: str) -> MapRemoteRule | None:
        with self._lock:
            self._prune_expired_locked()
            for rule in self._ephemeral_remote_rules:
                if rule.enabled and url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods,
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return rule
            if not self._map_remote_enabled:
                return None
            for rule in self._map_remote_rules:
                if rule.enabled and url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods,
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return rule
            return None

    def match_map_local(self, *, method: str, url: str, host: str, path: str) -> MapLocalRule | None:
        with self._lock:
            self._prune_expired_locked()
            for rule in self._ephemeral_local_rules:
                if rule.enabled and url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods,
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return rule
            if not self._map_local_enabled:
                return None
            for rule in self._map_local_rules:
                if rule.enabled and url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods,
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return rule
            return None

    def build_map_local_response(
        self,
        rule: MapLocalRule,
        *,
        request_method: str = "GET",
        keep_head_body_for_encoding: bool = False,
    ) -> tuple[int, bytes, list[tuple[str, str]]]:
        """Read local file or inline body and return `(status_code, body_bytes, headers_list)`."""
        headers: list[tuple[str, str]] = []
        has_ct = any(k.lower() == "content-type" for k, _ in rule.headers)
        if rule.content_type and not has_ct:
            headers.append(("Content-Type", rule.content_type))
        for k, v in rule.headers:
            headers.append((k, v))
        if not any(k.lower() == "x-glassproxy-map-local" for k, _ in headers):
            headers.append(("X-GlassProxy-Map-Local", rule.name))

        status_code = rule.status_code
        if rule.source_type == "file" and rule.file_path:
            if self._is_protected_file_path(rule.file_path):
                logger.warning("Blocked Map Local read of protected GlassProxy path: %s", rule.file_path)
                status_code = 403
                body = b"GlassProxy Map Local error: access to GlassProxy private certificate or runtime files is forbidden"
                headers = [
                    ("Content-Type", "text/plain; charset=utf-8"),
                    ("X-GlassProxy-Map-Local", rule.name),
                ]
            else:
                file_p = Path(rule.file_path).expanduser()
                try:
                    if not file_p.is_file():
                        raise FileNotFoundError("not a regular file")
                    with file_p.open("rb") as fh:
                        body = fh.read(MAX_MAP_LOCAL_FILE_BYTES + 1)
                    if len(body) > MAX_MAP_LOCAL_FILE_BYTES:
                        logger.warning("Map Local file exceeds %d byte cap: %s", MAX_MAP_LOCAL_FILE_BYTES, file_p)
                        status_code = 502
                        body = b"GlassProxy Map Local error: local file exceeds 20 MiB size limit"
                        headers = [
                            ("Content-Type", "text/plain; charset=utf-8"),
                            ("X-GlassProxy-Map-Local", rule.name),
                        ]
                except OSError as exc:
                    logger.warning("Map Local failed reading '%s': %s", file_p, exc)
                    status_code = 502
                    body = f"GlassProxy Map Local error: unable to read local file for rule '{rule.name}'".encode("utf-8")
                    headers = [
                        ("Content-Type", "text/plain; charset=utf-8"),
                        ("X-GlassProxy-Map-Local", rule.name),
                    ]
        else:
            body = rule.body_text.encode("utf-8")

        is_no_body_status = status_code in (204, 304) or (100 <= status_code < 200)
        if is_no_body_status:
            body = b""
            if status_code == 204 or (100 <= status_code < 200):
                headers = [(k, v) for k, v in headers if k.lower() not in ("content-length", "transfer-encoding")]
        elif request_method.upper() == "HEAD" and not keep_head_body_for_encoding:
            if not any(k.lower() == "content-length" for k, _ in headers):
                headers.append(("Content-Length", str(len(body))))
            body = b""
        return status_code, body, headers
