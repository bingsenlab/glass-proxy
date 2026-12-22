"""Map Local, Map Remote, in-place Rewrite, and No Caching rule engine with atomic JSON persistence."""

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
ModifyScope = Literal["request", "response"]
ModifyActionType = Literal[
    "header_set",
    "header_remove",
    "query_set",
    "query_remove",
    "status_set",
    "body_replace",
]
NoCachingScope = Literal["all", "patterns"]

MAX_MAP_LOCAL_FILE_BYTES = 20 * 1024 * 1024  # 20 MiB cap
MAX_BODY_REPLACE_BYTES = 5 * 1024 * 1024  # 5 MiB cap for in-place text body replace
MAX_NO_CACHING_PATTERNS = 200

VALID_MODIFY_SCOPES: frozenset[str] = frozenset({"request", "response"})
VALID_MODIFY_ACTION_TYPES: frozenset[str] = frozenset(
    {
        "header_set",
        "header_remove",
        "query_set",
        "query_remove",
        "status_set",
        "body_replace",
    }
)
NO_CACHE_REQUEST_REMOVE_HEADERS: tuple[str, ...] = (
    "If-None-Match",
    "If-Modified-Since",
    "If-Unmodified-Since",
    "If-Range",
)
NO_CACHE_RESPONSE_REMOVE_HEADERS: tuple[str, ...] = (
    "ETag",
    "Last-Modified",
    "Expires",
)

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_FORBIDDEN_MODIFY_HEADERS: frozenset[str] = frozenset({"content-length", "transfer-encoding"})
_BINARY_MEDIA_PREFIXES = ("image/", "video/", "audio/", "font/")
_BINARY_MEDIA_TYPES: frozenset[str] = frozenset(
    {
        "application/octet-stream",
        "application/pdf",
        "application/zip",
        "application/gzip",
        "application/x-gzip",
        "application/x-tar",
        "application/x-7z-compressed",
        "application/x-rar-compressed",
        "application/wasm",
        "application/protobuf",
        "application/x-protobuf",
        "application/vnd.google.protobuf",
        "application/x-google-protobuf",
        "application/grpc",
        "application/grpc+proto",
        "application/msgpack",
        "application/cbor",
    }
)


def is_binary_content_type(content_type: str | None) -> bool:
    """Return True if a Content-Type header clearly denotes a binary payload unsuitable for text replacement."""
    if not content_type:
        return False
    media = content_type.split(";", 1)[0].strip().lower()
    if not media or media == "image/svg+xml":
        return False
    if media in _BINARY_MEDIA_TYPES or "protobuf" in media or media.startswith("application/grpc"):
        return True
    return any(media.startswith(prefix) for prefix in _BINARY_MEDIA_PREFIXES)


def _validate_utf8_text(value: str, context: str, field_name: str) -> None:
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError(f"{context} field '{field_name}' contains invalid Unicode surrogate characters") from exc


def _validate_regex_template(compiled: re.Pattern[str], replace_str: str, context: str) -> None:
    """Validate regex replacement template syntax, group references & UTF-8 encodability at save/import time."""
    _validate_utf8_text(replace_str, context, "replace")
    parser = getattr(re, "_parser", None)
    if parser is not None and hasattr(parser, "parse_template"):
        try:
            parser.parse_template(replace_str, compiled)
        except (re.error, IndexError, ValueError) as exc:
            raise ValueError(f"{context} has invalid regex replacement template: {exc}") from exc


def _parse_regex_template_parts(
    compiled: re.Pattern[str],
    replace_str: str,
) -> tuple[int, list[int]] | None:
    """Pre-parse regex replacement template into `(literal_utf8_bytes, group_indices)` for zero-alloc size projection."""
    parser = getattr(re, "_parser", None)
    if parser is None or not hasattr(parser, "parse_template"):
        return None
    parts = parser.parse_template(replace_str, compiled)
    literal_bytes = 0
    group_indices: list[int] = []
    for item in parts:
        if isinstance(item, int):
            group_indices.append(item)
        elif isinstance(item, str):
            literal_bytes += len(item.encode("utf-8"))
        else:
            return None
    return literal_bytes, group_indices


def apply_body_replace_text(
    text: str,
    *,
    match: str,
    replace: str,
    is_regex: bool,
    replace_all: bool,
    max_output_bytes: int = MAX_BODY_REPLACE_BYTES,
) -> tuple[str, bool]:
    """Apply bounded literal or regex replacement to decoded UTF-8 body text.

    Aborts BEFORE allocating oversized strings if the resulting UTF-8 size would exceed
    `max_output_bytes`. Returns `(new_text, changed)`.
    """
    if not match:
        return text, False
    if is_regex:
        try:
            compiled = re.compile(match)
            template_spec = _parse_regex_template_parts(compiled, replace)
        except (re.error, IndexError, ValueError, UnicodeEncodeError) as exc:
            logger.warning("Skipped body_replace with invalid regex/template '%s': %s", match, exc)
            return text, False

        out_chunks: list[str] = []
        total_bytes = 0
        last_end = 0
        matched_any = False
        try:
            for m in compiled.finditer(text):
                prefix = text[last_end : m.start()]
                if prefix:
                    total_bytes += len(prefix.encode("utf-8"))
                    if total_bytes > max_output_bytes:
                        logger.warning("Skipped body_replace because output exceeded %d bytes", max_output_bytes)
                        return text, False
                    out_chunks.append(prefix)

                # Project expanded UTF-8 byte length BEFORE calling m.expand(replace) so a single
                # match referencing large capture groups many times (e.g. `\1` * 128) cannot spike RAM.
                if template_spec is not None:
                    lit_bytes, grp_indices = template_spec
                    est_bytes = lit_bytes
                    grp_cache: dict[int, int] = {}
                    for g_idx in grp_indices:
                        g_len = grp_cache.get(g_idx)
                        if g_len is None:
                            g_val = m.group(g_idx)
                            g_len = len(g_val.encode("utf-8")) if g_val else 0
                            grp_cache[g_idx] = g_len
                        est_bytes += g_len
                        if total_bytes + est_bytes > max_output_bytes:
                            logger.warning("Skipped body_replace because output exceeded %d bytes", max_output_bytes)
                            return text, False
                    if total_bytes + est_bytes > max_output_bytes:
                        logger.warning("Skipped body_replace because output exceeded %d bytes", max_output_bytes)
                        return text, False
                    expanded = m.expand(replace)
                    total_bytes += est_bytes
                    if expanded:
                        out_chunks.append(expanded)
                else:
                    expanded = m.expand(replace)
                    if expanded:
                        total_bytes += len(expanded.encode("utf-8"))
                        if total_bytes > max_output_bytes:
                            logger.warning("Skipped body_replace because output exceeded %d bytes", max_output_bytes)
                            return text, False
                        out_chunks.append(expanded)

                last_end = m.end()
                matched_any = True
                if not replace_all:
                    break
        except (re.error, IndexError, UnicodeEncodeError) as exc:
            logger.warning("Skipped body_replace with invalid regex/replacement '%s': %s", match, exc)
            return text, False

        if not matched_any:
            return text, False
        tail = text[last_end:]
        if tail:
            try:
                total_bytes += len(tail.encode("utf-8"))
            except UnicodeEncodeError:
                return text, False
            if total_bytes > max_output_bytes:
                logger.warning("Skipped body_replace because output exceeded %d bytes", max_output_bytes)
                return text, False
            out_chunks.append(tail)
        new_text = "".join(out_chunks)
        return (new_text, new_text != text)

    if match not in text:
        return text, False
    try:
        orig_bytes = len(text.encode("utf-8"))
        match_bytes = len(match.encode("utf-8"))
        replace_bytes = len(replace.encode("utf-8"))
    except UnicodeEncodeError as exc:
        logger.warning("Skipped body_replace with non-UTF-8 literal replacement: %s", exc)
        return text, False
    if replace_bytes > match_bytes:
        occurrences = text.count(match) if replace_all else 1
        projected_bytes = orig_bytes + occurrences * (replace_bytes - match_bytes)
        if projected_bytes > max_output_bytes:
            logger.warning(
                "Skipped body_replace because projected output (%d bytes) exceeds %d byte cap",
                projected_bytes,
                max_output_bytes,
            )
            return text, False
    new_text = text.replace(match, replace) if replace_all else text.replace(match, replace, 1)
    if len(new_text.encode("utf-8")) > max_output_bytes:
        return text, False
    return (new_text, new_text != text)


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
    def from_dict(cls, raw: Any, *, strict: bool = False, idx: int = 0) -> MapLocalRule | None:
        if not isinstance(raw, dict):
            if strict:
                raise ValueError(f"Map Local rule #{idx + 1} must be a JSON object")
            return None
        raw_pat = raw.get("url_pattern")
        if strict and not isinstance(raw_pat, str):
            raise ValueError(f"Map Local rule #{idx + 1} requires a string url_pattern")
        pat = (raw_pat if isinstance(raw_pat, str) else "").strip()
        if not pat:
            if strict:
                raise ValueError(f"Map Local rule #{idx + 1} requires a non-empty url_pattern")
            return None
        rid = str(raw.get("id") or f"ml-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or pat).strip() or pat
        enabled_raw = raw.get("enabled", True)
        if strict and not isinstance(enabled_raw, bool):
            raise ValueError(f"Map Local rule '{name}' field 'enabled' must be a boolean")
        is_regex_raw = raw.get("is_regex", False)
        if strict and not isinstance(is_regex_raw, bool):
            raise ValueError(f"Map Local rule '{name}' field 'is_regex' must be a boolean")
        methods_raw = raw.get("methods", [])
        if strict and not isinstance(methods_raw, list):
            raise ValueError(f"Map Local rule '{name}' field 'methods' must be an array")
        methods = [str(m).strip().upper() for m in (methods_raw if isinstance(methods_raw, list) else []) if str(m).strip()]
        headers_raw = raw.get("headers", [])
        if strict and not isinstance(headers_raw, list):
            raise ValueError(f"Map Local rule '{name}' field 'headers' must be an array")
        headers: list[list[str]] = []
        if isinstance(headers_raw, list):
            for item in headers_raw:
                if isinstance(item, (list, tuple)) and len(item) >= 2 and str(item[0]).strip():
                    headers.append([str(item[0]).strip(), str(item[1])])
        status_raw = raw.get("status_code", 200)
        if strict and (isinstance(status_raw, bool) or not isinstance(status_raw, int) or not (200 <= status_raw <= 599)):
            raise ValueError(f"Map Local rule '{name}' field 'status_code' must be an integer between 200 and 599")
        status_code = int(status_raw) if not isinstance(status_raw, bool) else 200
        if not (200 <= status_code <= 599):
            status_code = 200
        source_type: SourceType = "file" if raw.get("source_type") == "file" else "inline"
        return cls(
            id=rid,
            name=name,
            url_pattern=pat,
            enabled=bool(enabled_raw),
            is_regex=bool(is_regex_raw),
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
    def from_dict(cls, raw: Any, *, strict: bool = False, idx: int = 0) -> MapRemoteRule | None:
        if not isinstance(raw, dict):
            if strict:
                raise ValueError(f"Map Remote rule #{idx + 1} must be a JSON object")
            return None
        raw_pat = raw.get("url_pattern")
        raw_target = raw.get("target_url")
        if strict and (not isinstance(raw_pat, str) or not isinstance(raw_target, str)):
            raise ValueError(f"Map Remote rule #{idx + 1} requires string url_pattern and target_url")
        pat = (raw_pat if isinstance(raw_pat, str) else "").strip()
        target = (raw_target if isinstance(raw_target, str) else "").strip()
        if not pat or not target:
            if strict:
                raise ValueError(f"Map Remote rule #{idx + 1} requires non-empty url_pattern and target_url")
            return None
        rid = str(raw.get("id") or f"mr-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or f"{pat} -> {target}").strip()
        for bool_field, default_val in (
            ("enabled", True),
            ("is_regex", False),
            ("preserve_path", True),
            ("preserve_host_header", False),
        ):
            val = raw.get(bool_field, default_val)
            if strict and not isinstance(val, bool):
                raise ValueError(f"Map Remote rule '{name}' field '{bool_field}' must be a boolean")
        methods_raw = raw.get("methods", [])
        if strict and not isinstance(methods_raw, list):
            raise ValueError(f"Map Remote rule '{name}' field 'methods' must be an array")
        methods = [str(m).strip().upper() for m in (methods_raw if isinstance(methods_raw, list) else []) if str(m).strip()]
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


@dataclass(slots=True)
class ModifyAction:
    scope: ModifyScope
    type: ModifyActionType
    name: str = ""
    value: str = ""
    status_code: int = 200
    match: str = ""
    replace: str = ""
    is_regex: bool = False
    replace_all: bool = True

    def to_dict(self) -> dict[str, Any]:
        return {
            "scope": self.scope,
            "type": self.type,
            "name": self.name,
            "value": self.value,
            "status_code": self.status_code,
            "match": self.match,
            "replace": self.replace,
            "is_regex": self.is_regex,
            "replace_all": self.replace_all,
        }

    @classmethod
    def from_dict(cls, raw: Any, *, strict: bool = False, context: str = "action") -> ModifyAction | None:
        if not isinstance(raw, dict):
            if strict:
                raise ValueError(f"{context} must be a JSON object")
            return None

        scope_raw = str(raw.get("scope", "")).strip().lower()
        if scope_raw not in VALID_MODIFY_SCOPES:
            if strict:
                raise ValueError(f"{context} has invalid scope '{scope_raw}'; expected 'request' or 'response'")
            return None
        scope: ModifyScope = "request" if scope_raw == "request" else "response"

        type_raw = str(raw.get("type", "")).strip().lower()
        if type_raw not in VALID_MODIFY_ACTION_TYPES:
            if strict:
                raise ValueError(f"{context} has invalid type '{type_raw}'")
            return None
        action_type: ModifyActionType = type_raw  # type: ignore[assignment]

        if action_type in ("query_set", "query_remove") and scope != "request":
            if strict:
                raise ValueError(f"{context} of type '{action_type}' is only valid for scope 'request'")
            return None
        if action_type == "status_set" and scope != "response":
            if strict:
                raise ValueError(f"{context} of type 'status_set' is only valid for scope 'response'")
            return None

        name = str(raw.get("name") or "").strip()
        value = str(raw.get("value") if raw.get("value") is not None else "")
        match_str = str(raw.get("match") if raw.get("match") is not None else "")
        replace_str = str(raw.get("replace") if raw.get("replace") is not None else "")

        is_regex_raw = raw.get("is_regex", False)
        if strict and not isinstance(is_regex_raw, bool):
            raise ValueError(f"{context} field 'is_regex' must be a boolean")
        is_regex = bool(is_regex_raw)

        replace_all_raw = raw.get("replace_all", True)
        if strict and not isinstance(replace_all_raw, bool):
            raise ValueError(f"{context} field 'replace_all' must be a boolean")
        replace_all = bool(replace_all_raw)

        status_raw = raw.get("status_code", 200)
        status_code = 200
        if action_type == "status_set":
            if isinstance(status_raw, bool) or not isinstance(status_raw, int) or not (200 <= status_raw <= 599):
                if strict:
                    raise ValueError(f"{context} requires an integer final status_code between 200 and 599")
                return None
            status_code = status_raw
        elif not isinstance(status_raw, bool) and isinstance(status_raw, int) and 200 <= status_raw <= 599:
            status_code = status_raw

        if action_type in ("header_set", "header_remove"):
            if not name or not _HEADER_NAME_RE.match(name):
                if strict:
                    raise ValueError(f"{context} requires a valid HTTP header name")
                return None
            if name.lower() in _FORBIDDEN_MODIFY_HEADERS:
                if strict:
                    raise ValueError(
                        f"{context} cannot directly modify HTTP framing header '{name}' "
                        f"(managed automatically by GlassProxy)"
                    )
                return None
            if action_type == "header_set" and ("\r" in value or "\n" in value):
                if strict:
                    raise ValueError(f"{context} header value cannot contain CR/LF characters")
                return None
            # Canonicalize: clear irrelevant fields so switching action types never retains stale secrets.
            match_str = ""
            replace_str = ""
            is_regex = False
            replace_all = True
            status_code = 200
            if action_type == "header_remove":
                value = ""
        elif action_type in ("query_set", "query_remove"):
            if not name:
                if strict:
                    raise ValueError(f"{context} requires a non-empty query parameter name")
                return None
            match_str = ""
            replace_str = ""
            is_regex = False
            replace_all = True
            status_code = 200
            if action_type == "query_remove":
                value = ""
        elif action_type == "status_set":
            name = ""
            value = ""
            match_str = ""
            replace_str = ""
            is_regex = False
            replace_all = True
        elif action_type == "body_replace":
            if match_str == "":
                if strict:
                    raise ValueError(f"{context} requires a non-empty match pattern")
                return None
            try:
                _validate_utf8_text(match_str, context, "match")
                _validate_utf8_text(replace_str, context, "replace")
            except ValueError:
                if strict:
                    raise
                return None
            if is_regex:
                try:
                    compiled = re.compile(match_str)
                except re.error as exc:
                    if strict:
                        raise ValueError(f"{context} has invalid regex '{match_str}': {exc}") from exc
                    return None
                try:
                    _validate_regex_template(compiled, replace_str, context)
                except ValueError:
                    if strict:
                        raise
                    return None
            name = ""
            value = ""
            status_code = 200

        return cls(
            scope=scope,
            type=action_type,
            name=name,
            value=value,
            status_code=status_code,
            match=match_str,
            replace=replace_str,
            is_regex=is_regex,
            replace_all=replace_all,
        )


@dataclass(slots=True)
class ModifyRule:
    id: str
    name: str
    url_pattern: str
    enabled: bool = True
    is_regex: bool = False
    methods: list[str] = field(default_factory=list)
    actions: list[ModifyAction] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "url_pattern": self.url_pattern,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
            "methods": list(self.methods),
            "actions": [a.to_dict() for a in self.actions],
        }

    @classmethod
    def from_dict(cls, raw: Any, *, strict: bool = False, idx: int = 0) -> ModifyRule | None:
        if not isinstance(raw, dict):
            if strict:
                raise ValueError(f"Rewrite rule #{idx + 1} must be a JSON object")
            return None
        raw_pat = raw.get("url_pattern")
        if strict and not isinstance(raw_pat, str):
            raise ValueError(f"Rewrite rule #{idx + 1} requires a string url_pattern")
        pat = (raw_pat if isinstance(raw_pat, str) else "").strip()
        if not pat:
            if strict:
                raise ValueError(f"Rewrite rule #{idx + 1} requires a non-empty url_pattern")
            return None
        rid = str(raw.get("id") or f"rw-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or pat).strip() or pat
        enabled_raw = raw.get("enabled", True)
        if strict and not isinstance(enabled_raw, bool):
            raise ValueError(f"Rewrite rule '{name}' field 'enabled' must be a boolean")
        enabled = bool(enabled_raw)
        is_regex_raw = raw.get("is_regex", False)
        if strict and not isinstance(is_regex_raw, bool):
            raise ValueError(f"Rewrite rule '{name}' field 'is_regex' must be a boolean")
        is_regex = bool(is_regex_raw)
        if is_regex:
            try:
                re.compile(pat)
            except re.error as exc:
                if strict:
                    raise ValueError(f"Rewrite rule '{name}' has invalid regex: {exc}") from exc
                return None

        methods_raw = raw.get("methods", [])
        if strict and not isinstance(methods_raw, list):
            raise ValueError(f"Rewrite rule '{name}' field 'methods' must be an array")
        methods = [str(m).strip().upper() for m in (methods_raw if isinstance(methods_raw, list) else []) if str(m).strip()]

        actions_raw = raw.get("actions", [])
        if strict and not isinstance(actions_raw, list):
            raise ValueError(f"Rewrite rule '{name}' field 'actions' must be an array")
        actions: list[ModifyAction] = []
        if isinstance(actions_raw, list):
            for a_idx, a_raw in enumerate(actions_raw):
                act = ModifyAction.from_dict(
                    a_raw,
                    strict=strict,
                    context=f"Rewrite rule '{name}' action #{a_idx + 1}",
                )
                if act is not None:
                    actions.append(act)

        return cls(
            id=rid,
            name=name,
            url_pattern=pat,
            enabled=enabled,
            is_regex=is_regex,
            methods=methods,
            actions=actions,
        )


@dataclass(slots=True)
class NoCachingConfig:
    enabled: bool = False
    scope: NoCachingScope = "all"
    patterns: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "scope": self.scope,
            "patterns": list(self.patterns),
        }

    def matches(self, *, method: str, url: str, host: str, path: str) -> bool:
        if not self.enabled:
            return False
        if self.scope == "all":
            return True
        for pat in self.patterns:
            if url_matches_rule(
                pattern=pat,
                is_regex=False,
                methods=[],
                method=method,
                url=url,
                host=host,
                path=path,
            ):
                return True
        return False

    @classmethod
    def from_dict(cls, raw: Any, *, strict: bool = False) -> NoCachingConfig:
        if not isinstance(raw, dict):
            if strict:
                raise ValueError("no_caching must be a JSON object")
            return cls()

        enabled_raw = raw.get("enabled", False)
        if strict and not isinstance(enabled_raw, bool):
            raise ValueError("no_caching.enabled must be a boolean")
        enabled = bool(enabled_raw)

        scope_raw = raw.get("scope", "all")
        if strict and (not isinstance(scope_raw, str) or scope_raw.strip().lower() not in ("all", "patterns")):
            raise ValueError("no_caching.scope must be 'all' or 'patterns'")
        scope_norm = str(scope_raw or "all").strip().lower()
        scope: NoCachingScope = "patterns" if scope_norm == "patterns" else "all"

        patterns_raw = raw.get("patterns", [])
        if strict and not isinstance(patterns_raw, list):
            raise ValueError("no_caching.patterns must be an array of strings")
        patterns: list[str] = []
        seen: set[str] = set()
        if isinstance(patterns_raw, list):
            for item in patterns_raw:
                if strict and not isinstance(item, str):
                    raise ValueError("no_caching.patterns entries must be strings")
                cleaned = str(item).strip()
                if not cleaned or cleaned in seen:
                    continue
                seen.add(cleaned)
                patterns.append(cleaned)
                if len(patterns) > MAX_NO_CACHING_PATTERNS:
                    if strict:
                        raise ValueError(f"no_caching.patterns cannot exceed {MAX_NO_CACHING_PATTERNS} entries")
                    patterns = patterns[:MAX_NO_CACHING_PATTERNS]
                    break

        return cls(enabled=enabled, scope=scope, patterns=patterns)


class RewriteRuleStore:
    """Thread-safe, hot-reloadable Map Local, Map Remote, Rewrite & No Caching rule store persisted as JSON.

    Supports an in-memory ephemeral overlay (never persisted to disk, cleared on exit,
    optional TTL) that takes precedence over persisted Map Local / Map Remote rules.
    """

    def __init__(self, path: Path, *, protected_paths: list[Path] | None = None) -> None:
        self._path = path
        self._protected_paths: list[Path] = [
            p.expanduser().resolve(strict=False) for p in (protected_paths or [])
        ]
        self._lock = threading.RLock()
        self._map_local_enabled: bool = True
        self._map_remote_enabled: bool = True
        self._modify_enabled: bool = True
        self._map_local_rules: list[MapLocalRule] = []
        self._map_remote_rules: list[MapRemoteRule] = []
        self._modify_rules: list[ModifyRule] = []
        self._no_caching: NoCachingConfig = NoCachingConfig()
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
        self._modify_enabled = bool(data.get("modify_enabled", True))
        self._map_local_rules = [
            r for item in data.get("map_local_rules", []) if (r := MapLocalRule.from_dict(item)) is not None
        ]
        self._map_remote_rules = [
            r for item in data.get("map_remote_rules", []) if (r := MapRemoteRule.from_dict(item)) is not None
        ]
        self._modify_rules = [
            r
            for item in data.get("modify_rules", [])
            if (r := ModifyRule.from_dict(item, strict=False)) is not None
        ]
        self._no_caching = NoCachingConfig.from_dict(data.get("no_caching"), strict=False)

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
            "modify_enabled": self._modify_enabled,
            "map_local_rules": [r.to_dict() for r in self._map_local_rules],
            "map_remote_rules": [r.to_dict() for r in self._map_remote_rules],
            "modify_rules": [r.to_dict() for r in self._modify_rules],
            "no_caching": self._no_caching.to_dict(),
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
                "modify_enabled": self._modify_enabled,
                "map_local_rules": [
                    *[r.to_dict() for r in self._ephemeral_local_rules],
                    *[r.to_dict() for r in self._map_local_rules],
                ],
                "map_remote_rules": [
                    *[r.to_dict() for r in self._ephemeral_remote_rules],
                    *[r.to_dict() for r in self._map_remote_rules],
                ],
                "modify_rules": [r.to_dict() for r in self._modify_rules],
                "no_caching": self._no_caching.to_dict(),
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
            rule = MapLocalRule.from_dict(rule_data, strict=True)
            assert rule is not None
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
        rule_remote = MapRemoteRule.from_dict(rule_data, strict=True)
        assert rule_remote is not None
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

    def _parse_replace_inputs(
        self,
        *,
        map_local_rules: list[Any] | None = None,
        map_remote_rules: list[Any] | None = None,
        modify_rules: list[Any] | None = None,
        no_caching: dict[str, Any] | None = None,
    ) -> tuple[
        list[MapLocalRule] | None,
        list[MapRemoteRule] | None,
        list[ModifyRule] | None,
        NoCachingConfig | None,
    ]:
        parsed_local: list[MapLocalRule] | None = None
        if map_local_rules is not None:
            parsed_local = []
            for idx, item in enumerate(map_local_rules):
                if isinstance(item, dict) and item.get("ephemeral") is True:
                    continue
                rule = MapLocalRule.from_dict(item, strict=True, idx=idx)
                assert rule is not None
                if rule.is_regex:
                    try:
                        re.compile(rule.url_pattern)
                    except re.error as exc:
                        raise ValueError(f"Map Local rule '{rule.name}' has invalid regex: {exc}") from exc
                self._validate_map_local_file_path(rule)
                parsed_local.append(rule)

        parsed_remote: list[MapRemoteRule] | None = None
        if map_remote_rules is not None:
            parsed_remote = []
            for idx, item in enumerate(map_remote_rules):
                if isinstance(item, dict) and item.get("ephemeral") is True:
                    continue
                rule = MapRemoteRule.from_dict(item, strict=True, idx=idx)
                assert rule is not None
                if rule.is_regex:
                    try:
                        re.compile(rule.url_pattern)
                    except re.error as exc:
                        raise ValueError(f"Map Remote rule '{rule.name}' has invalid regex: {exc}") from exc
                parsed_remote.append(rule)

        parsed_modify: list[ModifyRule] | None = None
        if modify_rules is not None:
            parsed_modify = []
            for idx, item in enumerate(modify_rules):
                m_rule = ModifyRule.from_dict(item, strict=True, idx=idx)
                assert m_rule is not None
                parsed_modify.append(m_rule)

        parsed_no_caching: NoCachingConfig | None = None
        if no_caching is not None:
            parsed_no_caching = NoCachingConfig.from_dict(no_caching, strict=True)

        return parsed_local, parsed_remote, parsed_modify, parsed_no_caching

    def validate_replace(
        self,
        *,
        map_local_rules: list[Any] | None = None,
        map_remote_rules: list[Any] | None = None,
        modify_rules: list[Any] | None = None,
        no_caching: dict[str, Any] | None = None,
    ) -> None:
        """Read-only strict validation of candidate rule payloads without mutating store state."""
        self._parse_replace_inputs(
            map_local_rules=map_local_rules,
            map_remote_rules=map_remote_rules,
            modify_rules=modify_rules,
            no_caching=no_caching,
        )

    def replace(
        self,
        *,
        map_local_enabled: bool | None = None,
        map_remote_enabled: bool | None = None,
        map_local_rules: list[Any] | None = None,
        map_remote_rules: list[Any] | None = None,
        modify_enabled: bool | None = None,
        modify_rules: list[Any] | None = None,
        no_caching: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        parsed_local, parsed_remote, parsed_modify, parsed_no_caching = self._parse_replace_inputs(
            map_local_rules=map_local_rules,
            map_remote_rules=map_remote_rules,
            modify_rules=modify_rules,
            no_caching=no_caching,
        )

        with self._lock:
            prev_local_enabled = self._map_local_enabled
            prev_remote_enabled = self._map_remote_enabled
            prev_local_rules = self._map_local_rules
            prev_remote_rules = self._map_remote_rules
            prev_modify_enabled = self._modify_enabled
            prev_modify_rules = self._modify_rules
            prev_no_caching = self._no_caching
            if map_local_enabled is not None:
                self._map_local_enabled = bool(map_local_enabled)
            if map_remote_enabled is not None:
                self._map_remote_enabled = bool(map_remote_enabled)
            if parsed_local is not None:
                self._map_local_rules = parsed_local
            if parsed_remote is not None:
                self._map_remote_rules = parsed_remote
            if modify_enabled is not None:
                self._modify_enabled = bool(modify_enabled)
            if parsed_modify is not None:
                self._modify_rules = parsed_modify
            if parsed_no_caching is not None:
                self._no_caching = parsed_no_caching
            try:
                self._save_locked()
            except Exception:
                self._map_local_enabled = prev_local_enabled
                self._map_remote_enabled = prev_remote_enabled
                self._map_local_rules = prev_local_rules
                self._map_remote_rules = prev_remote_rules
                self._modify_enabled = prev_modify_enabled
                self._modify_rules = prev_modify_rules
                self._no_caching = prev_no_caching
                raise
            return self.snapshot()

    def update_no_caching(
        self,
        *,
        enabled: bool,
        scope: str | None = None,
        patterns: list[str] | None = None,
    ) -> dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ValueError("no_caching.enabled must be a boolean")
        with self._lock:
            raw: dict[str, Any] = {
                "enabled": enabled,
                "scope": self._no_caching.scope if scope is None else scope,
                "patterns": list(self._no_caching.patterns) if patterns is None else patterns,
            }
            parsed = NoCachingConfig.from_dict(raw, strict=True)
            prev_no_caching = self._no_caching
            self._no_caching = parsed
            try:
                self._save_locked()
            except Exception:
                self._no_caching = prev_no_caching
                raise
            return self.snapshot()

    def should_disable_cache(self, *, method: str, url: str, host: str, path: str) -> bool:
        with self._lock:
            return self._no_caching.matches(method=method, url=url, host=host, path=path)

    def match_modify_rules(
        self,
        *,
        scope: ModifyScope,
        method: str,
        url: str,
        host: str,
        path: str,
    ) -> list[ModifyRule]:
        return self.match_modify_rules_any(
            scope=scope,
            contexts=((method, url, host, path),),
        )

    def match_modify_rules_any(
        self,
        *,
        scope: ModifyScope,
        contexts: tuple[tuple[str, str, str, str], ...] | list[tuple[str, str, str, str]],
    ) -> list[ModifyRule]:
        with self._lock:
            if not self._modify_enabled:
                return []
            matched: list[ModifyRule] = []
            for rule in self._modify_rules:
                if not rule.enabled:
                    continue
                if not any(act.scope == scope for act in rule.actions):
                    continue
                for method, url, host, path in contexts:
                    if url_matches_rule(
                        pattern=rule.url_pattern,
                        is_regex=rule.is_regex,
                        methods=rule.methods,
                        method=method,
                        url=url,
                        host=host,
                        path=path,
                    ):
                        matched.append(rule)
                        break
            return matched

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
