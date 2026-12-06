"""Unified sensitive-data redaction and token-budget outlining for CLI/Agent and HAR exports."""

from __future__ import annotations

import json
import re
from typing import Any
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

ALWAYS_STRIP_HEADERS = frozenset({"proxy-authorization", "proxy-authenticate"})

SENSITIVE_HEADERS = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "x-api-key",
        "x-auth-token",
        "x-access-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-secret-key",
        "api-key",
    }
)

SENSITIVE_QUERY_KEYS = frozenset(
    {
        "token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "client_secret",
        "password",
        "passwd",
        "pwd",
        "sig",
        "signature",
        "session",
        "session_id",
        "auth",
        "credential",
    }
)

SENSITIVE_JSON_KEYS = frozenset(
    {
        "password",
        "passwd",
        "pwd",
        "secret",
        "client_secret",
        "private_key",
        "access_token",
        "refresh_token",
        "id_token",
        "session_token",
        "api_key",
        "apikey",
        "authorization",
        "cookie",
        "credit_card",
        "card_number",
        "cvv",
        "token",
    }
)

_SENSITIVE_QUERY_KEYS_COMPACT = frozenset(k.replace("_", "") for k in SENSITIVE_QUERY_KEYS)
_SENSITIVE_JSON_KEYS_COMPACT = frozenset(k.replace("_", "") for k in SENSITIVE_JSON_KEYS)
_AUTH_SCHEMES = frozenset({"bearer", "basic", "token", "digest", "aws4-hmac-sha256", "apikey"})
_DIAGNOSTIC_KEYS = ("code", "error", "error_code", "message", "msg", "detail", "status", "ok", "success")
_KEY_NORMALIZE_RE = re.compile(r"[^a-z0-9]+")
# Linear-time fallback matcher for truncated or malformed JSON bodies so oversized
# payloads (>2 MiB / >256 KiB) still redact sensitive fields instead of failing open.
_JSON_FALLBACK_KV_RE = re.compile(
    r'"([^"\\\r\n]{1,128})"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)


def normalize_secret_key(name: str) -> str:
    return _KEY_NORMALIZE_RE.sub("_", name.strip().lower()).strip("_")


def is_sensitive_header(name: str) -> bool:
    return name.strip().lower() in SENSITIVE_HEADERS


def is_sensitive_query_key(name: str) -> bool:
    norm = normalize_secret_key(name)
    return norm in SENSITIVE_QUERY_KEYS or norm.replace("_", "") in _SENSITIVE_QUERY_KEYS_COMPACT


def is_sensitive_json_key(name: str) -> bool:
    norm = normalize_secret_key(name)
    return norm in SENSITIVE_JSON_KEYS or norm.replace("_", "") in _SENSITIVE_JSON_KEYS_COMPACT


def _placeholder(value: str, *, include_length: bool = True) -> str:
    if not include_length:
        return "[REDACTED]"
    return f"[REDACTED len={len(value)}]"


def redact_header_value(
    name: str,
    value: str,
    *,
    reveal_headers: set[str] | None = None,
    include_length: bool = True,
) -> str:
    kl = name.strip().lower()
    if reveal_headers and kl in reveal_headers:
        return value
    if kl not in SENSITIVE_HEADERS:
        return value
    if include_length and kl == "authorization":
        parts = value.strip().split(None, 1)
        if len(parts) == 2 and parts[0].lower() in _AUTH_SCHEMES:
            return f"{parts[0]} {_placeholder(parts[1], include_length=True)}"
    return _placeholder(value, include_length=include_length)


def redact_headers(
    pairs: list[list[str]],
    *,
    reveal_headers: set[str] | None = None,
    include_length: bool = True,
    strip_proxy_headers: bool = False,
) -> list[list[str]]:
    revealed = {h.strip().lower() for h in reveal_headers} if reveal_headers else None
    out: list[list[str]] = []
    for item in pairs:
        if len(item) < 2:
            continue
        k = str(item[0])
        v = str(item[1])
        if strip_proxy_headers and k.strip().lower() in ALWAYS_STRIP_HEADERS:
            continue
        out.append([k, redact_header_value(k, v, reveal_headers=revealed, include_length=include_length)])
    return out


def _redact_query_string(query: str, *, include_length: bool = True) -> str:
    if not query:
        return query
    pairs = parse_qsl(query, keep_blank_values=True)
    changed = False
    redacted_pairs: list[tuple[str, str]] = []
    for k, v in pairs:
        if v and is_sensitive_query_key(k):
            redacted_pairs.append((k, _placeholder(v, include_length=include_length)))
            changed = True
        else:
            redacted_pairs.append((k, v))
    if not changed:
        return query
    return urlencode(redacted_pairs, doseq=True)


def redact_url(url: str, *, include_length: bool = True) -> str:
    if not url or "?" not in url:
        return url
    try:
        parsed = urlsplit(url)
    except ValueError:
        return url
    new_query = _redact_query_string(parsed.query, include_length=include_length)
    if new_query == parsed.query:
        return url
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path, new_query, parsed.fragment))


def redact_path(path: str, *, include_length: bool = True) -> str:
    if not path or "?" not in path:
        return path
    base, query = path.split("?", 1)
    new_query = _redact_query_string(query, include_length=include_length)
    if new_query == query:
        return path
    return f"{base}?{new_query}"


def redact_query_params(
    pairs: list[Any],
    *,
    include_length: bool = True,
) -> list[list[str]]:
    out: list[list[str]] = []
    for pair in pairs:
        if not isinstance(pair, (list, tuple)) or len(pair) < 2:
            continue
        k = str(pair[0])
        v = str(pair[1])
        if v and is_sensitive_query_key(k):
            out.append([k, _placeholder(v, include_length=include_length)])
        else:
            out.append([k, v])
    return out


def _redact_json_text_fallback(text: str, *, include_length: bool = True) -> str:
    def _replace(match: re.Match[str]) -> str:
        key = match.group(1)
        raw_val = match.group(2)
        if not is_sensitive_json_key(key):
            return match.group(0)
        if raw_val.startswith('"') and raw_val.endswith('"'):
            inner = raw_val[1:-1]
            if not inner:
                return match.group(0)
            masked = _placeholder(inner, include_length=include_length)
        else:
            masked = _placeholder(raw_val, include_length=include_length)
        return f'"{key}": "{masked}"'

    return _JSON_FALLBACK_KV_RE.sub(_replace, text)


def redact_json_value(obj: Any, *, include_length: bool = True, _depth: int = 0) -> Any:
    if _depth > 32:
        return obj
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            key_str = str(k)
            if is_sensitive_json_key(key_str) and (
                (isinstance(v, str) and bool(v))
                or (isinstance(v, (int, float)) and not isinstance(v, bool))
            ):
                out[key_str] = _placeholder(str(v), include_length=include_length)
            else:
                out[key_str] = redact_json_value(v, include_length=include_length, _depth=_depth + 1)
        return out
    if isinstance(obj, list):
        return [redact_json_value(item, include_length=include_length, _depth=_depth + 1) for item in obj]
    return obj


def redact_body_text(text: str, content_type: str | None, *, include_length: bool = True) -> str:
    if not text:
        return text
    ct = (content_type or "").lower()
    stripped = text.lstrip()
    if "json" in ct or stripped.startswith(("{", "[")):
        try:
            parsed = json.loads(text)
            redacted = redact_json_value(parsed, include_length=include_length)
            return json.dumps(redacted, ensure_ascii=False, indent=2)
        except Exception:  # noqa: BLE001
            return _redact_json_text_fallback(text, include_length=include_length)
    if "application/x-www-form-urlencoded" in ct:
        return _redact_query_string(text, include_length=include_length)
    return text


def redact_event_record(event: dict[str, Any], *, include_length: bool = True) -> dict[str, Any]:
    out = dict(event)
    if out.get("is_binary"):
        return out
    for field in ("payload_text", "preview_text"):
        val = out.get(field)
        if isinstance(val, str) and val:
            out[field] = redact_body_text(val, None, include_length=include_length)
    return out


def redact_attachments_analysis(analysis: dict[str, Any], *, include_length: bool = True) -> dict[str, Any]:
    out = dict(analysis)
    raw_fields = out.get("fields")
    if isinstance(raw_fields, list):
        redacted_fields: list[Any] = []
        for field in raw_fields:
            if not isinstance(field, dict):
                redacted_fields.append(field)
                continue
            item = dict(field)
            name = str(item.get("name") or "")
            val = item.get("value")
            if isinstance(val, str) and val:
                if is_sensitive_json_key(name) or is_sensitive_query_key(name):
                    item["value"] = _placeholder(val, include_length=include_length)
                else:
                    item["value"] = redact_body_text(val, item.get("content_type"), include_length=include_length)
            redacted_fields.append(item)
        out["fields"] = redacted_fields

    raw_atts = out.get("attachments")
    if isinstance(raw_atts, list):
        redacted_atts: list[Any] = []
        for att in raw_atts:
            if not isinstance(att, dict):
                redacted_atts.append(att)
                continue
            item = dict(att)
            preview = item.get("text_preview")
            if isinstance(preview, str) and preview:
                item["text_preview"] = redact_body_text(preview, item.get("content_type"), include_length=include_length)
            redacted_atts.append(item)
        out["attachments"] = redacted_atts

    out["redacted"] = True
    return out


def redact_flow_summary(summary: dict[str, Any]) -> dict[str, Any]:
    out = dict(summary)
    if isinstance(out.get("url"), str):
        out["url"] = redact_url(out["url"])
    if isinstance(out.get("path"), str):
        out["path"] = redact_path(out["path"])
    return out


def redact_flow_detail(
    detail: dict[str, Any],
    *,
    reveal_headers: set[str] | None = None,
) -> dict[str, Any]:
    out = dict(detail)
    if isinstance(out.get("url"), str):
        out["url"] = redact_url(out["url"])
    if isinstance(out.get("path"), str):
        out["path"] = redact_path(out["path"])
    if isinstance(out.get("req_headers"), list):
        out["req_headers"] = redact_headers(out["req_headers"], reveal_headers=reveal_headers)
    if isinstance(out.get("res_headers"), list):
        out["res_headers"] = redact_headers(out["res_headers"], reveal_headers=reveal_headers)
    if isinstance(out.get("query_params"), list):
        out["query_params"] = redact_query_params(out["query_params"])
    return out


def build_json_outline(raw_bytes: bytes, content_type: str | None, *, redact: bool = True, max_keys: int = 32) -> dict[str, Any] | None:
    """Build a compact diagnostic JSON outline for oversized payloads."""
    if not raw_bytes:
        return None
    ct = (content_type or "").lower()
    stripped = raw_bytes.lstrip()
    if "json" not in ct and not stripped.startswith((b"{", b"[")):
        return None
    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None

    if redact:
        parsed = redact_json_value(parsed)

    if isinstance(parsed, dict):
        keys = list(parsed.keys())
        diagnostics: dict[str, Any] = {}
        for diag_k in _DIAGNOSTIC_KEYS:
            for actual_k, actual_v in parsed.items():
                if str(actual_k).lower() == diag_k:
                    if isinstance(actual_v, (str, int, float, bool)) or actual_v is None:
                        val = actual_v
                        if isinstance(val, str) and len(val) > 256:
                            val = val[:256] + "..."
                        diagnostics[str(actual_k)] = val
                    elif isinstance(actual_v, dict):
                        diagnostics[str(actual_k)] = {
                            str(sk): sv
                            for sk, sv in list(actual_v.items())[:8]
                            if isinstance(sv, (str, int, float, bool)) or sv is None
                        }
                    break
        return {
            "root_type": "object",
            "key_count": len(keys),
            "keys": [str(k) for k in keys[:max_keys]],
            "diagnostics": diagnostics,
        }
    if isinstance(parsed, list):
        sample_keys: list[str] = []
        if parsed and isinstance(parsed[0], dict):
            sample_keys = [str(k) for k in list(parsed[0].keys())[:max_keys]]
        return {
            "root_type": "array",
            "length": len(parsed),
            "item_keys": sample_keys,
        }
    return {"root_type": type(parsed).__name__}
