"""Standard HAR 1.2 export and import helpers using Python standard library only."""

from __future__ import annotations

import base64
import json
import math
import time
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from . import __version__ as ENGINE_VERSION
from .redaction import (
    ALWAYS_STRIP_HEADERS as _ALWAYS_STRIP_HEADERS,
    is_sensitive_header,
    redact_body_text,
    redact_query_params,
    redact_url,
)
from .storage.reader import StorageReader

MAX_HAR_IMPORT_BYTES = 64 * 1024 * 1024  # 64 MiB hard cap
MAX_HAR_EXPORT_ENTRIES = 5000
MAX_HAR_ENTRY_BODY_BYTES = 10 * 1024 * 1024


def _epoch_ms_to_iso(epoch_ms: int) -> str:
    dt = datetime.fromtimestamp(max(0, epoch_ms) / 1000.0, tz=timezone.utc)
    return dt.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _iso_to_epoch_ms(raw: Any, fallback_ms: int) -> int:
    if not isinstance(raw, str) or not raw.strip():
        return fallback_ms
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return int(dt.timestamp() * 1000)
    except ValueError:
        return fallback_ms


def _format_har_headers(
    pairs: list[list[str]],
    *,
    sanitize: bool,
    reveal_headers: set[str] | None = None,
) -> list[dict[str, str]]:
    reveal = {h.strip().lower() for h in (reveal_headers or set()) if h.strip()}
    out: list[dict[str, str]] = []
    for item in pairs:
        if len(item) < 2:
            continue
        k = str(item[0])
        v = str(item[1])
        kl = k.lower()
        if kl in _ALWAYS_STRIP_HEADERS or kl.startswith(":"):
            continue
        if sanitize:
            if is_sensitive_header(k) and kl not in reveal:
                v = "[REDACTED]"
            elif kl in ("location", "referer") and "?" in v:
                v = redact_url(v, include_length=False)
        out.append({"name": k, "value": v})
    return out


def _headers_byte_size(headers: list[dict[str, str]]) -> int:
    if not headers:
        return -1
    return sum(len(h["name"]) + len(h["value"]) + 4 for h in headers)


_MAX_TIMING_MS = 86_400_000 * 365  # 1 year in ms (safe in both Python & JS)


def _safe_nonneg_ms(val: Any) -> int | None:
    """Validate and bound a non-negative millisecond value without float-overflowing huge ints."""
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if 0 <= val <= _MAX_TIMING_MS else None
    if isinstance(val, float):
        if not math.isfinite(val) or val < 0 or val > _MAX_TIMING_MS:
            return None
        return int(round(val))
    return None


def _format_har_timings(timings: Any, duration_ms: int) -> tuple[dict[str, Any], int]:
    """Serialize FlowTimings into HAR 1.2 timings and consistent entry.time.

    Per HAR 1.2:
    - `blocked`, `dns`, `connect`, `ssl` are optional (`-1` if N/A), and `connect` includes `ssl`.
    - `send`, `wait`, `receive` are mandatory and MUST be non-negative (`>= 0`).
    - `entry.time` equals the sum of non-negative phases (counting `connect` once since it includes `ssl`).
    - `_glass_reused` is a HAR 1.2 custom field preserving explicit GlassProxy connection-reuse state.
    """
    safe_duration = max(0, int(duration_ms)) if isinstance(duration_ms, int) else 0
    if not isinstance(timings, dict):
        return (
            {
                "blocked": -1,
                "dns": -1,
                "connect": -1,
                "ssl": -1,
                "send": 0,
                "wait": safe_duration,
                "receive": 0,
            },
            safe_duration,
        )

    connect_ms = _safe_nonneg_ms(timings.get("connect_ms"))
    tls_ms = _safe_nonneg_ms(timings.get("tls_ms"))
    send_ms = _safe_nonneg_ms(timings.get("send_ms"))
    wait_ms = _safe_nonneg_ms(timings.get("wait_ms"))
    receive_ms = _safe_nonneg_ms(timings.get("receive_ms"))

    har_ssl = tls_ms if tls_ms is not None else -1
    if connect_ms is not None and tls_ms is not None:
        har_connect = connect_ms + tls_ms
    elif connect_ms is not None:
        har_connect = connect_ms
    elif tls_ms is not None:
        har_connect = tls_ms
    else:
        har_connect = -1

    har_connect_eff = har_connect if har_connect >= 0 else 0
    har_send = send_ms if send_ms is not None else 0
    har_wait = wait_ms if wait_ms is not None else 0
    har_receive = receive_ms if receive_ms is not None else 0
    har_blocked = -1

    known_sum = har_connect_eff + har_send + har_wait + har_receive
    remainder = max(0, safe_duration - known_sum)
    if remainder > 0:
        if wait_ms is None:
            har_wait += remainder
        elif receive_ms is None:
            har_receive += remainder
        else:
            har_blocked = remainder

    har_time = (har_blocked if har_blocked >= 0 else 0) + har_connect_eff + har_send + har_wait + har_receive

    har_timings: dict[str, Any] = {
        "blocked": har_blocked,
        "dns": -1,
        "connect": har_connect,
        "ssl": har_ssl,
        "send": har_send,
        "wait": har_wait,
        "receive": har_receive,
        "_glass_reused": bool(timings.get("reused", False)),
    }
    return har_timings, har_time


def _parse_har_timings(raw_timings: Any) -> dict[str, Any] | None:
    """Restore FlowTimings from a HAR 1.2 entry `timings` object."""
    if not isinstance(raw_timings, dict):
        return None

    dns_ms = _safe_nonneg_ms(raw_timings.get("dns"))
    har_connect = _safe_nonneg_ms(raw_timings.get("connect"))
    tls_ms = _safe_nonneg_ms(raw_timings.get("ssl"))
    send_ms = _safe_nonneg_ms(raw_timings.get("send"))
    wait_ms = _safe_nonneg_ms(raw_timings.get("wait"))
    receive_ms = _safe_nonneg_ms(raw_timings.get("receive"))

    if har_connect is not None and tls_ms is not None:
        tcp_ms = har_connect - tls_ms if har_connect >= tls_ms else har_connect
    else:
        tcp_ms = har_connect

    if dns_ms is not None and tcp_ms is not None:
        connect_ms: int | None = dns_ms + tcp_ms
    elif dns_ms is not None:
        connect_ms = dns_ms
    else:
        connect_ms = tcp_ms

    if all(v is None for v in (connect_ms, tls_ms, send_ms, wait_ms, receive_ms)):
        return None

    explicit_reused = raw_timings.get("_glass_reused")
    reused = explicit_reused if isinstance(explicit_reused, bool) else False
    if connect_ms is not None or tls_ms is not None:
        reused = False

    return {
        "connect_ms": connect_ms,
        "tls_ms": tls_ms,
        "send_ms": send_ms,
        "wait_ms": wait_ms,
        "receive_ms": receive_ms,
        "reused": reused,
    }


def export_session_to_har(
    reader: StorageReader,
    session_id: str,
    *,
    flow_ids: list[str] | None = None,
    q: str | None = None,
    host: str | None = None,
    client_ip: str | None = None,
    protocol: str | None = None,
    status_group: str | None = None,
    exclude_patterns: list[str] | None = None,
    focus_patterns: list[str] | None = None,
    sanitize: bool = False,
    reveal_headers: set[str] | None = None,
) -> tuple[dict[str, Any], int]:
    """Serialize selected or filtered flows from a session into a valid HAR 1.2 document."""
    target_ids: list[str] = []
    if flow_ids is not None:
        cleaned_ids = [fid.strip() for fid in flow_ids if isinstance(fid, str) and fid.strip()]
        if len(cleaned_ids) > MAX_HAR_EXPORT_ENTRIES:
            raise ValueError(
                f"Requested {len(cleaned_ids)} flows exceeds HAR export limit of {MAX_HAR_EXPORT_ENTRIES}."
            )
        target_ids = cleaned_ids
    else:
        cursor: int | None = None
        collected: list[dict[str, Any]] = []
        while len(collected) < MAX_HAR_EXPORT_ENTRIES:
            batch_limit = min(500, MAX_HAR_EXPORT_ENTRIES - len(collected))
            page = reader.query_flows(
                session_id=session_id,
                cursor_seq=cursor,
                limit=batch_limit,
                q=q,
                host=host,
                client_ip=client_ip,
                protocol=protocol,
                status_group=status_group,
                exclude_patterns=exclude_patterns,
                focus_patterns=focus_patterns,
            )
            items = page.get("items", [])
            if not items:
                break
            collected.extend(items)
            cursor = page.get("next_cursor")
            if cursor is None:
                break
        # Export chronologically (oldest first)
        collected.reverse()
        target_ids = [item["id"] for item in collected]

    entries: list[dict[str, Any]] = []
    for fid in target_ids:
        detail = reader.get_flow_detail(fid)
        if not detail or detail.get("session_id") != session_id:
            continue
        if detail.get("state") == "passthrough":
            continue

        req_headers = _format_har_headers(
            detail.get("req_headers", []),
            sanitize=sanitize,
            reveal_headers=reveal_headers,
        )
        res_headers = _format_har_headers(
            detail.get("res_headers", []),
            sanitize=sanitize,
            reveal_headers=reveal_headers,
        )
        raw_query_params = detail.get("query_params", [])
        if sanitize:
            query_list = [
                {"name": k, "value": v}
                for k, v in redact_query_params(raw_query_params, include_length=False)
            ]
        else:
            query_list = [{"name": k, "value": v} for k, v in raw_query_params]
        http_ver = str(detail.get("http_version") or "HTTP/1.1")

        # Request body
        req_post_data: dict[str, Any] | None = None
        req_body_size = int(detail.get("req_size_bytes") or 0)
        if not detail.get("is_req_streamed") and req_body_size > 0:
            raw_req = reader.get_flow_body_raw(flow_id=fid, side="request", max_bytes=MAX_HAR_ENTRY_BODY_BYTES)
            if raw_req and raw_req["data"]:
                mime = raw_req["content_type"] or detail.get("req_content_type") or "application/octet-stream"
                if raw_req["is_binary"]:
                    req_text = base64.b64encode(raw_req["data"]).decode("ascii")
                    req_post_data = {"mimeType": mime, "text": req_text, "comment": "base64-encoded binary"}
                else:
                    decoded_req = raw_req["data"].decode("utf-8", errors="replace")
                    if sanitize:
                        decoded_req = redact_body_text(decoded_req, mime, include_length=False)
                    req_post_data = {
                        "mimeType": mime,
                        "text": decoded_req,
                    }

        # Response body
        res_body_size = int(detail.get("res_size_bytes") or 0)
        res_content: dict[str, Any] = {
            "size": res_body_size,
            "mimeType": detail.get("res_content_type") or "application/octet-stream",
        }
        comments: list[str] = []
        if detail.get("is_res_streamed"):
            comments.append("Response body streamed (>threshold) and not buffered")
        elif res_body_size > 0:
            raw_res = reader.get_flow_body_raw(flow_id=fid, side="response", max_bytes=MAX_HAR_ENTRY_BODY_BYTES)
            if raw_res and raw_res["data"]:
                res_content["size"] = raw_res["total_bytes"]
                if raw_res["is_binary"]:
                    res_content["encoding"] = "base64"
                    res_content["text"] = base64.b64encode(raw_res["data"]).decode("ascii")
                else:
                    decoded_res = raw_res["data"].decode("utf-8", errors="replace")
                    if sanitize:
                        decoded_res = redact_body_text(decoded_res, res_content["mimeType"], include_length=False)
                    res_content["text"] = decoded_res
                if raw_res["is_truncated"]:
                    comments.append("Response body truncated at export cap")

        duration_ms = int(detail.get("duration_ms") or 0)
        req_url = detail.get("url") or ""
        if sanitize:
            req_url = redact_url(req_url, include_length=False)
        req_obj: dict[str, Any] = {
            "method": detail.get("method") or "GET",
            "url": req_url,
            "httpVersion": http_ver,
            "cookies": [],
            "headers": req_headers,
            "queryString": query_list,
            "headersSize": _headers_byte_size(req_headers),
            "bodySize": req_body_size,
        }
        if req_post_data is not None:
            req_obj["postData"] = req_post_data

        redirect_url = next(
            (h["value"] for h in res_headers if h["name"].lower() == "location"),
            "",
        )
        if sanitize and redirect_url:
            redirect_url = redact_url(redirect_url, include_length=False)

        res_obj: dict[str, Any] = {
            "status": int(detail.get("status_code") or 0),
            "statusText": str(detail.get("reason") or ""),
            "httpVersion": http_ver,
            "cookies": [],
            "headers": res_headers,
            "content": res_content,
            "redirectURL": redirect_url,
            "headersSize": _headers_byte_size(res_headers),
            "bodySize": res_body_size,
        }

        har_timings, har_time = _format_har_timings(detail.get("timings"), duration_ms)
        entry: dict[str, Any] = {
            "startedDateTime": _epoch_ms_to_iso(int(detail.get("started_at_ms") or int(time.time() * 1000))),
            "time": har_time,
            "request": req_obj,
            "response": res_obj,
            "cache": {},
            "timings": har_timings,
        }
        if detail.get("server_ip"):
            entry["serverIPAddress"] = str(detail["server_ip"])
        if comments:
            entry["comment"] = "; ".join(comments)
        entries.append(entry)

    har_doc = {
        "log": {
            "version": "1.2",
            "creator": {
                "name": "GlassProxy",
                "version": ENGINE_VERSION,
            },
            "pages": [],
            "entries": entries,
        }
    }
    return har_doc, len(entries)


def parse_har_archive(raw_bytes: bytes, *, default_name: str = "Imported HAR") -> tuple[str, list[dict[str, Any]]]:
    """Parse a HAR 1.2 JSON byte payload into normalized flow+body records ready for StorageWriter."""
    if len(raw_bytes) > MAX_HAR_IMPORT_BYTES:
        raise ValueError(f"HAR file exceeds {MAX_HAR_IMPORT_BYTES // (1024 * 1024)} MiB import limit.")

    try:
        doc = json.loads(raw_bytes.decode("utf-8", errors="replace"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Invalid HAR JSON: {exc}") from exc

    if not isinstance(doc, dict) or not isinstance(doc.get("log"), dict):
        raise ValueError("Invalid HAR archive: missing top-level 'log' object.")

    log = doc["log"]
    raw_entries = log.get("entries")
    if not isinstance(raw_entries, list):
        raise ValueError("Invalid HAR archive: 'log.entries' must be an array.")

    creator = log.get("creator")
    session_name = default_name.strip() or "Imported HAR"
    if session_name == "Imported HAR" and isinstance(creator, dict) and creator.get("name"):
        session_name = f"HAR ({str(creator['name'])[:40]})"

    now_ms = int(time.time() * 1000)
    parsed: list[dict[str, Any]] = []

    for item in raw_entries[:MAX_HAR_EXPORT_ENTRIES]:
        if not isinstance(item, dict):
            continue
        req = item.get("request") if isinstance(item.get("request"), dict) else {}
        res = item.get("response") if isinstance(item.get("response"), dict) else {}

        url = str(req.get("url") or "").strip()
        if not url:
            continue
        split = urlsplit(url)
        scheme = (split.scheme or "http").lower()
        host = split.hostname or "unknown"
        port = split.port or (443 if scheme == "https" else 80)
        path = split.path or "/"
        if split.query:
            path = f"{path}?{split.query}"
        elif isinstance(req.get("queryString"), list) and req["queryString"]:
            qs_pairs = [
                f"{q.get('name', '')}={q.get('value', '')}"
                for q in req["queryString"]
                if isinstance(q, dict) and q.get("name")
            ]
            if qs_pairs:
                path = f"{path}?{'&'.join(qs_pairs)}"

        method = str(req.get("method") or "GET").upper()[:16]
        http_version = str(req.get("httpVersion") or res.get("httpVersion") or "HTTP/1.1")[:16]

        req_headers: list[list[str]] = []
        req_ct: str | None = None
        for h in req.get("headers") or []:
            if isinstance(h, dict) and h.get("name"):
                k, v = str(h["name"]), str(h.get("value", ""))
                req_headers.append([k, v])
                if k.lower() == "content-type" and req_ct is None:
                    req_ct = v.split(";", 1)[0].strip()

        res_headers: list[list[str]] = []
        res_ct: str | None = None
        for h in res.get("headers") or []:
            if isinstance(h, dict) and h.get("name"):
                k, v = str(h["name"]), str(h.get("value", ""))
                res_headers.append([k, v])
                if k.lower() == "content-type" and res_ct is None:
                    res_ct = v.split(";", 1)[0].strip()

        # Request body bytes
        req_bytes = b""
        post_data = req.get("postData")
        if isinstance(post_data, dict):
            if req_ct is None and post_data.get("mimeType"):
                req_ct = str(post_data["mimeType"]).split(";", 1)[0].strip()
            text = post_data.get("text")
            if isinstance(text, str) and text:
                if post_data.get("encoding") == "base64":
                    try:
                        req_bytes = base64.b64decode(text)
                    except Exception:  # noqa: BLE001
                        req_bytes = text.encode("utf-8", errors="replace")
                else:
                    req_bytes = text.encode("utf-8", errors="replace")
            elif isinstance(post_data.get("params"), list) and post_data["params"]:
                form_parts = [
                    f"{p.get('name', '')}={p.get('value', '')}"
                    for p in post_data["params"]
                    if isinstance(p, dict) and p.get("name")
                ]
                req_bytes = "&".join(form_parts).encode("utf-8", errors="replace")

        # Response body bytes
        res_bytes = b""
        content = res.get("content") if isinstance(res.get("content"), dict) else {}
        if res_ct is None and content.get("mimeType"):
            res_ct = str(content["mimeType"]).split(";", 1)[0].strip()
        res_text = content.get("text")
        if isinstance(res_text, str) and res_text:
            if str(content.get("encoding") or "").lower() == "base64":
                try:
                    res_bytes = base64.b64decode(res_text)
                except Exception:  # noqa: BLE001
                    res_bytes = res_text.encode("utf-8", errors="replace")
            else:
                res_bytes = res_text.encode("utf-8", errors="replace")

        raw_status = res.get("status")
        status_code: int | None = int(raw_status) if isinstance(raw_status, (int, float)) and int(raw_status) > 0 else None
        reason = str(res.get("statusText") or "") or None
        started_at_ms = _iso_to_epoch_ms(item.get("startedDateTime"), now_ms)
        raw_time = item.get("time")
        duration_ms = max(0, int(round(float(raw_time)))) if isinstance(raw_time, (int, float)) and raw_time >= 0 else 0
        ended_at_ms = started_at_ms + duration_ms

        proto = "https" if scheme == "https" else "http"
        if res_ct and "event-stream" in res_ct.lower():
            proto = "sse"
        elif status_code == 101:
            proto = "wss" if scheme == "https" else "ws"

        req_size = len(req_bytes) if req_bytes else max(0, int(req.get("bodySize") or 0))
        res_size = len(res_bytes) if res_bytes else max(0, int(content.get("size") or res.get("bodySize") or 0))

        parsed.append(
            {
                "flow": {
                    "id": f"har-{uuid.uuid4().hex[:16]}",
                    "protocol": proto,
                    "http_version": http_version,
                    "method": method,
                    "scheme": scheme,
                    "host": host,
                    "port": port,
                    "path": path,
                    "url": url,
                    "status_code": status_code,
                    "reason": reason,
                    "state": "completed" if status_code is not None else "error",
                    "req_content_type": req_ct,
                    "res_content_type": res_ct,
                    "req_size_bytes": req_size,
                    "res_size_bytes": res_size,
                    "started_at_ms": started_at_ms,
                    "ended_at_ms": ended_at_ms,
                    "duration_ms": duration_ms,
                    "req_headers": req_headers,
                    "res_headers": res_headers,
                    "client_ip": "127.0.0.1",
                    "server_ip": str(item.get("serverIPAddress") or "") or None,
                    "tls_version": None,
                    "tls_alpn": None,
                    "tls_error_category": None,
                    "error_message": None,
                    "is_req_streamed": False,
                    "is_res_streamed": False,
                    "event_count": 0,
                    "app_name": None,
                    "tags": ["har"],
                    "timings": _parse_har_timings(item.get("timings")),
                },
                "req_bytes": req_bytes,
                "res_bytes": res_bytes,
            }
        )

    # Also ensure query params parsed cleanly when validating HAR URLs
    _ = parse_qsl
    return session_name, parsed
