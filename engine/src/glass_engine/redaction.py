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
_BINARY_CONTENT_TYPE_SUBSTRS = (
    "protobuf",
    "grpc",
    "octet-stream",
    "msgpack",
    "cbor",
)
_URL_HEADERS = frozenset(
    {
        "location",
        "referer",
        "content-location",
        "x-original-url",
        "x-rewrite-url",
    }
)
_MULTIPART_BOUNDARY_RE = re.compile(r'boundary=(?:"([^"]+)"|([^\s;]+))', re.IGNORECASE)
_DISPOSITION_NAME_RE = re.compile(r'(?:^|[;\s])name=(?:"((?:[^"\\]|\\.)*)"|([^\s;]+))', re.IGNORECASE)
_DISPOSITION_FILENAME_RE = re.compile(r'(?:^|[;\s])filename\*?=', re.IGNORECASE)
_JSON_FALLBACK_KV_RE = re.compile(
    r'"([^"\\\r\n]{1,128})"\s*:\s*("(?:[^"\\]|\\.)*"|-?\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)'
)
# Matches a sensitive JSON string value truncated at the end of a preview without its closing quote
# (including escaped characters such as `\n` or `\"`, and even a trailing dangling `\`).
_JSON_TRUNCATED_STR_RE = re.compile(
    r'"([^"\\\r\n]{1,128})"\s*:\s*"((?:[^"\\]|\\.)*\\?)$',
    re.DOTALL,
)


def is_binary_content_type(content_type: str | None) -> bool:
    ct = (content_type or "").lower()
    return any(tok in ct for tok in _BINARY_CONTENT_TYPE_SUBSTRS)


def is_binary_for_redaction(is_binary: bool, content_type: str | None) -> bool:
    """Single source of truth for whether a payload must be treated as opaque binary when redacting."""
    return bool(is_binary) or is_binary_content_type(content_type)


def redact_urls_in_text(text: str, *, include_length: bool = True) -> str:
    """Case-insensitive linear-time scanner that redacts sensitive query params inside HTTP(S) URLs.

    Preserves unquoted apostrophes inside URL paths (e.g. `https://api.test/O'Neil?access_token=...`)
    while still respecting single-quoted wrappers like `'https://api.test/a?token=...'`.
    """
    if not text:
        return text
    low = text.lower()
    if "http://" not in low and "https://" not in low:
        return text

    n = len(text)
    out: list[str] = []
    idx = 0
    while idx < n:
        p_http = low.find("http://", idx)
        p_https = low.find("https://", idx)
        if p_http == -1 and p_https == -1:
            out.append(text[idx:])
            break
        if p_http == -1:
            pos = p_https
        elif p_https == -1:
            pos = p_http
        else:
            pos = min(p_http, p_https)

        out.append(text[idx:pos])
        prev_ch = text[pos - 1] if pos > 0 else ""
        in_single_quote = prev_ch == "'"
        in_parens = prev_ch == "("

        end = pos
        while end < n:
            ch = text[end]
            if ch.isspace() or ch in '"<>':
                break
            if in_single_quote and ch == "'":
                nxt = text[end + 1] if end + 1 < n else ""
                if not nxt or nxt.isspace() or nxt in ")]},;:.":
                    break
            if in_parens and ch == ")":
                nxt = text[end + 1] if end + 1 < n else ""
                if not nxt or nxt.isspace() or nxt in "'\",;:.":
                    break
            end += 1

        out.append(redact_url(text[pos:end], include_length=include_length))
        idx = end

    return "".join(out)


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
    if kl in _URL_HEADERS:
        return redact_url(value, include_length=include_length)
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


def redact_header_mapping(
    mapping: dict[str, Any],
    *,
    reveal_headers: set[str] | None = None,
    include_length: bool = True,
) -> dict[str, Any]:
    revealed = {h.strip().lower() for h in reveal_headers} if reveal_headers else None
    out: dict[str, Any] = {}
    for k, v in mapping.items():
        ks = str(k)
        if isinstance(v, list):
            out[ks] = [
                redact_header_value(ks, str(item), reveal_headers=revealed, include_length=include_length)
                for item in v
            ]
        else:
            out[ks] = redact_header_value(ks, str(v), reveal_headers=revealed, include_length=include_length)
    return out


def redact_blind_protobuf_value(
    obj: Any,
    *,
    reveal_headers: set[str] | None = None,
    include_length: bool = True,
    _depth: int = 0,
) -> Any:
    """Redact unschematized (blind wire) Protobuf values whose field names are unknown wire numbers."""
    if _depth > 32:
        return obj
    if isinstance(obj, dict):
        out: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks == "trailers" and isinstance(v, dict):
                out[ks] = redact_header_mapping(v, reveal_headers=reveal_headers, include_length=include_length)
            elif ks in ("wire_type", "type", "field_number", "kind", "encoding", "format"):
                out[ks] = v
            elif isinstance(v, str) and v:
                out[ks] = _placeholder(v, include_length=include_length)
            else:
                out[ks] = redact_blind_protobuf_value(
                    v,
                    reveal_headers=reveal_headers,
                    include_length=include_length,
                    _depth=_depth + 1,
                )
        return out
    if isinstance(obj, list):
        return [
            redact_blind_protobuf_value(
                item,
                reveal_headers=reveal_headers,
                include_length=include_length,
                _depth=_depth + 1,
            )
            for item in obj
        ]
    if isinstance(obj, str) and obj:
        return _placeholder(obj, include_length=include_length)
    return obj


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

    def _replace_truncated(match: re.Match[str]) -> str:
        key = match.group(1)
        partial_val = match.group(2)
        if not is_sensitive_json_key(key) or not partial_val:
            return match.group(0)
        masked = _placeholder(partial_val, include_length=include_length)
        return f'"{key}": "{masked}"'

    out = _JSON_FALLBACK_KV_RE.sub(_replace, text)
    return _JSON_TRUNCATED_STR_RE.sub(_replace_truncated, out)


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


def _parse_and_redact_multipart_headers(
    header_block: str,
    *,
    include_length: bool = True,
) -> tuple[str, bool, list[str], str | None]:
    """Parse MIME part headers line by line:
    - Extract `filename` / `name` ONLY from `Content-Disposition` headers (never `Content-Type`)
    - Redact all part headers using `redact_header_value` so part-level credentials never leak
    """
    if not header_block:
        return "", False, [], None

    eol = "\r\n" if "\r\n" in header_block else "\n"
    leading_prefix = ""
    rest = header_block
    nl_idx = rest.find("\n")
    if nl_idx != -1:
        first_line = rest[:nl_idx].rstrip("\r")
        if ":" not in first_line:
            leading_prefix = rest[: nl_idx + 1]
            rest = rest[nl_idx + 1 :]
    elif ":" not in rest:
        return header_block, False, [], None

    raw_lines = rest.splitlines()
    logical_lines: list[str] = []
    for line in raw_lines:
        if line and line[0] in (" ", "\t") and logical_lines:
            logical_lines[-1] = f"{logical_lines[-1]} {line.strip()}"
        else:
            logical_lines.append(line)

    is_file = False
    field_names: list[str] = []
    part_content_type: str | None = None
    redacted_lines: list[str] = []

    for line in logical_lines:
        if not line:
            redacted_lines.append(line)
            continue
        if ":" not in line:
            redacted_lines.append("[REDACTED_HEADER_LINE]")
            continue
        raw_name, raw_val = line.split(":", 1)
        name_clean = raw_name.strip()
        val_clean = raw_val.strip()
        low_name = name_clean.lower()

        if low_name == "content-disposition":
            if _DISPOSITION_FILENAME_RE.search(val_clean):
                is_file = True
            for m in _DISPOSITION_NAME_RE.finditer(val_clean):
                fname = m.group(1) if m.group(1) is not None else (m.group(2) or "")
                if fname:
                    field_names.append(fname)
        elif low_name == "content-type" and val_clean:
            part_content_type = val_clean

        redacted_val = redact_header_value(name_clean, val_clean, include_length=include_length)
        redacted_lines.append(f"{raw_name}: {redacted_val}")

    rebuilt_headers = leading_prefix + eol.join(redacted_lines)
    return rebuilt_headers, is_file, field_names, part_content_type


def _redact_multipart_body(text: str, content_type: str | None, *, include_length: bool = True) -> str:
    boundary: str | None = None
    if content_type:
        m = _MULTIPART_BOUNDARY_RE.search(content_type)
        if m:
            boundary = m.group(1) or m.group(2)
    if not boundary:
        first_line = text.splitlines()[0].strip() if text else ""
        if first_line.startswith("--") and len(first_line) > 2:
            boundary = first_line[2:].rstrip("-")
    if not boundary:
        return f"[REDACTED_MULTIPART len={len(text)}]"

    delim = f"--{boundary}"
    if delim not in text:
        return f"[REDACTED_MULTIPART len={len(text)}]"

    segments = text.split(delim)
    rebuilt: list[str] = [segments[0]]
    for seg in segments[1:]:
        if seg.startswith("--"):
            rebuilt.append(seg)
            continue
        sep = "\r\n\r\n" if "\r\n\r\n" in seg else ("\n\n" if "\n\n" in seg else None)
        if sep is None:
            rebuilt.append(seg)
            continue
        header_block, body_block = seg.split(sep, 1)
        trailing = ""
        if body_block.endswith("\r\n"):
            body_val = body_block[:-2]
            trailing = "\r\n"
        elif body_block.endswith("\n"):
            body_val = body_block[:-1]
            trailing = "\n"
        else:
            body_val = body_block

        redacted_headers, is_file, field_names, part_ct = _parse_and_redact_multipart_headers(
            header_block,
            include_length=include_length,
        )
        has_sensitive_name = any(
            is_sensitive_json_key(fn) or is_sensitive_query_key(fn) for fn in field_names
        )
        if is_file or is_binary_content_type(part_ct):
            redacted_val = f"[REDACTED_ATTACHMENT len={len(body_val)}]"
        elif has_sensitive_name:
            redacted_val = _placeholder(body_val, include_length=include_length) if body_val else body_val
        else:
            redacted_val = redact_body_text(body_val, part_ct, include_length=include_length)
        rebuilt.append(f"{redacted_headers}{sep}{redacted_val}{trailing}")

    return delim.join(rebuilt)


def redact_body_text(text: str, content_type: str | None, *, include_length: bool = True) -> str:
    if not text:
        return text
    if is_binary_content_type(content_type):
        return f"<REDACTED_BINARY len={len(text.encode('utf-8'))} bytes>"
    ct = (content_type or "").lower()
    if "multipart/form-data" in ct:
        return _redact_multipart_body(text, content_type, include_length=include_length)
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
            if isinstance(item.get("headers"), list):
                item["headers"] = redact_headers(item["headers"])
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
                item["text_preview"] = f"[REDACTED_ATTACHMENT len={len(preview)}]"
            if isinstance(item.get("headers"), list):
                item["headers"] = redact_headers(item["headers"])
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
    if isinstance(out.get("error_message"), str) and out["error_message"]:
        out["error_message"] = redact_urls_in_text(out["error_message"])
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
                        nested: dict[str, Any] = {}
                        for sk, sv in list(actual_v.items())[:8]:
                            if isinstance(sv, (str, int, float, bool)) or sv is None:
                                nested[str(sk)] = (
                                    (sv[:256] + "...") if isinstance(sv, str) and len(sv) > 256 else sv
                                )
                        diagnostics[str(actual_k)] = nested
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
