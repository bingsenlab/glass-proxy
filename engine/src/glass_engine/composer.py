"""HTTP(S) request composer & replay engine that persists composed flows into the active session."""

from __future__ import annotations

import asyncio
import base64
import errno
import ipaddress
import socket
import time
import uuid
from typing import Any, Callable
from urllib.parse import urljoin, urlsplit

import aiohttp

from .control.ws_hub import WsHub
from .storage.reader import StorageReader
from .storage.writer import StorageWriter

_HOP_BY_HOP_HEADERS = frozenset({
    "host",
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "upgrade",
    ":authority",
    ":method",
    ":path",
    ":scheme",
})

_CROSS_ORIGIN_STRIP_HEADERS = frozenset({
    "authorization",
    "cookie",
    "proxy-authorization",
    "x-api-key",
    "x-auth-token",
})

_MAX_RESPONSE_CAPTURE_BYTES = 5 * 1024 * 1024  # 5 MiB safety cap
_MAX_REDIRECTS = 10


def _origin_tuple(url: str) -> tuple[str, str, int]:
    p = urlsplit(url)
    scheme = (p.scheme or "http").lower()
    host = (p.hostname or "").lower()
    port = p.port or (443 if scheme == "https" else 80)
    return scheme, host, port


_LOCAL_IP_PROBE_CACHE: dict[str, tuple[float, bool]] = {}


def _normalize_ip_str(raw_ip: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    cleaned = raw_ip.strip().strip("[]").split("%", 1)[0]
    if not cleaned:
        return None
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        try:
            addr = ipaddress.IPv4Address(socket.inet_aton(cleaned))
        except OSError:
            return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr


def _is_loopback_or_unspecified_ip(raw_ip: str) -> bool:
    addr = _normalize_ip_str(raw_ip)
    if addr is None:
        return False
    return addr.is_loopback or addr.is_unspecified


_NON_LOCAL_BIND_ERRNOS = frozenset(
    e
    for e in (
        getattr(errno, "EADDRNOTAVAIL", None),
        getattr(errno, "WSAEADDRNOTAVAIL", None),
        10049,  # Windows WSAEADDRNOTAVAIL
    )
    if e is not None
)


def _is_os_local_interface_ip(addr: ipaddress.IPv4Address | ipaddress.IPv6Address, raw_ip: str) -> bool:
    """Authoritative OS-kernel check: returns True iff `addr` is assigned to ANY local interface
    (primary NIC, secondary NIC, alias, VPN/TUN, bridge) by attempting an ephemeral UDP bind(0).

    Only `EADDRNOTAVAIL` / `WSAEADDRNOTAVAIL` proves an IP is not bound to a local interface and is
    cached as `False`. Any transient or unexpected `OSError` (e.g. `EMFILE`, `ENOBUFS`, `EACCES`)
    fails closed (`True`) WITHOUT caching so recovery is immediate.
    """
    key = str(addr)
    now = time.monotonic()
    cached = _LOCAL_IP_PROBE_CACHE.get(key)
    if cached is not None and (now - cached[0]) < 5.0:
        return cached[1]
    if len(_LOCAL_IP_PROBE_CACHE) > 256:
        _LOCAL_IP_PROBE_CACHE.clear()

    fam = socket.AF_INET6 if isinstance(addr, ipaddress.IPv6Address) else socket.AF_INET
    bind_target = raw_ip.strip().strip("[]") if "%" in raw_ip else key
    try:
        with socket.socket(fam, socket.SOCK_DGRAM) as s:
            s.bind((bind_target, 0))
            _LOCAL_IP_PROBE_CACHE[key] = (now, True)
            return True
    except OSError as exc:
        if exc.errno in _NON_LOCAL_BIND_ERRNOS:
            _LOCAL_IP_PROBE_CACHE[key] = (now, False)
            return False
        # Fail closed without poisoning the cache on transient FD/permission/buffer errors.
        return True


def is_blocked_self_ip(raw_ip: str, *, include_own_lan: bool = False) -> bool:
    addr = _normalize_ip_str(raw_ip)
    if addr is None:
        return False
    if addr.is_loopback or addr.is_unspecified:
        return True
    if include_own_lan and _is_os_local_interface_ip(addr, raw_ip):
        return True
    return False


async def _assert_not_control_plane(
    host: str,
    port: int,
    control_port: int,
    extra_blocked_ports: tuple[int, ...] = (),
) -> None:
    extra_set = {p for p in extra_blocked_ports if p > 0}
    blocked_ports = ({control_port} if control_port > 0 else set()) | extra_set
    if not blocked_ports or port not in blocked_ports:
        return
    is_mcp_port = port in extra_set
    low = host.strip().lower().strip("[]").rstrip(".")
    own_hostnames: set[str] = {"localhost", "localhost.localdomain", "0.0.0.0", "::"}
    if is_mcp_port:
        try:
            hn = socket.gethostname().strip().lower().rstrip(".")
            if hn:
                own_hostnames.add(hn)
                own_hostnames.add(f"{hn}.local")
                if hn.endswith(".local"):
                    own_hostnames.add(hn.removesuffix(".local"))
        except OSError:
            pass
    if (
        low in own_hostnames
        or low.endswith(".localhost")
        or is_blocked_self_ip(low, include_own_lan=is_mcp_port)
    ):
        raise ValueError("Refusing to send request to GlassProxy's own control plane or MCP server.")
    try:
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(low, port, type=socket.SOCK_STREAM)
        for _family, _type, _proto, _canon, sockaddr in infos:
            if sockaddr and is_blocked_self_ip(str(sockaddr[0]), include_own_lan=is_mcp_port):
                raise ValueError("Refusing to send request to GlassProxy's own control plane or MCP server.")
    except OSError:
        pass


def _parse_upstream_auth(auth_str: str | None) -> aiohttp.BasicAuth | None:
    if not auth_str or ":" not in auth_str:
        return None
    user, pwd = auth_str.split(":", 1)
    return aiohttp.BasicAuth(user, pwd)


def _record_to_summary(rec: dict[str, Any]) -> dict[str, Any]:
    return {
        "seq_id": rec["seq_id"],
        "id": rec["id"],
        "protocol": rec["protocol"],
        "http_version": rec["http_version"],
        "method": rec["method"],
        "scheme": rec["scheme"],
        "host": rec["host"],
        "port": rec["port"],
        "path": rec["path"],
        "url": rec["url"],
        "status_code": rec["status_code"],
        "state": rec["state"],
        "req_content_type": rec["req_content_type"],
        "res_content_type": rec["res_content_type"],
        "req_size_bytes": rec["req_size_bytes"],
        "res_size_bytes": rec["res_size_bytes"],
        "started_at_ms": rec["started_at_ms"],
        "duration_ms": rec["duration_ms"],
        "client_ip": rec["client_ip"],
        "tls_error_category": rec["tls_error_category"],
        "is_req_streamed": rec["is_req_streamed"],
        "is_res_streamed": rec["is_res_streamed"],
        "event_count": rec["event_count"],
        "tags": rec.get("tags", []),
        "timings": rec.get("timings"),
    }


async def execute_composed_request(
    *,
    session_id: str,
    writer: StorageWriter,
    ws_hub: WsHub,
    method: str,
    url: str,
    headers: list[list[str]] | None = None,
    body_text: str | None = None,
    body_base64: str | None = None,
    follow_redirects: bool = False,
    verify_ssl: bool = True,
    timeout_s: float = 30.0,
    upstream_proxy: str | None = None,
    upstream_auth: str | None = None,
    tags: list[str] | None = None,
    control_port: int = 0,
    extra_blocked_ports: tuple[int, ...] = (),
    get_active_session_id: Callable[[], str] | None = None,
) -> dict[str, Any]:
    """Send an HTTP/HTTPS request via aiohttp and record it cleanly in the active capture session."""
    clean_method = method.strip().upper() or "GET"
    clean_url = url.strip()
    if "://" not in clean_url:
        clean_url = "https://" + clean_url
    parsed = urlsplit(clean_url)
    scheme = (parsed.scheme or "http").lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported URL scheme '{scheme}'; use http:// or https://")
    host = parsed.hostname
    if not host:
        raise ValueError("URL must include a valid host")
    port = parsed.port or (443 if scheme == "https" else 80)
    await _assert_not_control_plane(host, port, control_port, extra_blocked_ports)
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    if body_base64 is not None:
        try:
            req_bytes = base64.b64decode(body_base64, validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Invalid body_base64 payload: {exc}") from exc
    elif body_text is not None:
        req_bytes = body_text.encode("utf-8")
    else:
        req_bytes = b""

    clean_headers: list[list[str]] = []
    send_headers: list[tuple[str, str]] = []
    req_content_type: str | None = None
    for item in headers or []:
        if not isinstance(item, (list, tuple)) or len(item) < 2:
            continue
        k = str(item[0]).strip()
        v = str(item[1])
        if not k:
            continue
        clean_headers.append([k, v])
        low_k = k.lower()
        if low_k == "content-type":
            req_content_type = v.strip()
        if low_k not in _HOP_BY_HOP_HEADERS:
            send_headers.append((k, v))

    flow_id = f"replay-{uuid.uuid4().hex[:16]}"
    seq_id = writer.alloc_seq_id()
    started_ms = int(time.time() * 1000)
    flow_tags = list(dict.fromkeys(["replay", *(tags or [])]))

    pending_rec: dict[str, Any] = {
        "seq_id": seq_id,
        "id": flow_id,
        "session_id": session_id,
        "protocol": "https" if scheme == "https" else "http",
        "http_version": "HTTP/1.1",
        "method": clean_method,
        "scheme": scheme,
        "host": host,
        "port": port,
        "path": path,
        "url": clean_url,
        "status_code": None,
        "reason": None,
        "state": "pending",
        "req_content_type": req_content_type,
        "res_content_type": None,
        "req_size_bytes": len(req_bytes),
        "res_size_bytes": 0,
        "started_at_ms": started_ms,
        "ended_at_ms": None,
        "duration_ms": None,
        "req_headers": clean_headers,
        "res_headers": [],
        "client_ip": "127.0.0.1",
        "server_ip": None,
        "tls_version": None,
        "tls_alpn": None,
        "tls_error_category": None,
        "error_message": None,
        "is_req_streamed": False,
        "is_res_streamed": False,
        "event_count": 0,
        "app_name": "Composer",
        "tags": flow_tags,
        "timings": None,
    }
    writer.enqueue_upsert_flow(pending_rec)
    ws_hub.publish_flow_upsert(_record_to_summary(pending_rec))
    if req_bytes:
        writer.enqueue_upsert_body(
            session_id=session_id,
            seq_id=seq_id,
            flow_id=flow_id,
            side="request",
            encoding=None,
            content_type=req_content_type,
            decoded_bytes=req_bytes,
            raw_size_bytes=len(req_bytes),
            is_truncated=False,
        )

    def _session_still_active() -> bool:
        return get_active_session_id is None or get_active_session_id() == session_id

    t0 = time.monotonic()
    total_timeout_s = max(1.0, min(timeout_s, 120.0))
    deadline = t0 + total_timeout_s
    connector = aiohttp.TCPConnector(ssl=None if verify_ssl else False)
    proxy_auth_obj = _parse_upstream_auth(upstream_auth)
    try:
        async with aiohttp.ClientSession(connector=connector, auto_decompress=True) as client:
            cur_method = clean_method
            cur_url = clean_url
            cur_headers = list(send_headers)
            cur_body: bytes | None = req_bytes if req_bytes else None
            orig_origin = _origin_tuple(clean_url)

            final_status = 0
            final_reason = ""
            res_headers: list[list[str]] = []
            res_ct: str | None = None
            res_enc: str | None = None
            res_bytes = b""
            truncated = False

            for hop in range(_MAX_REDIRECTS + 1):
                remaining_s = deadline - time.monotonic()
                if remaining_s <= 0:
                    raise TimeoutError(f"Request timed out after {total_timeout_s:.1f}s")
                hop_timeout = aiohttp.ClientTimeout(total=remaining_s)
                async with client.request(
                    cur_method,
                    cur_url,
                    headers=cur_headers,
                    data=cur_body,
                    allow_redirects=False,
                    timeout=hop_timeout,
                    proxy=upstream_proxy,
                    proxy_auth=proxy_auth_obj,
                ) as resp:
                    location = resp.headers.get("Location")
                    if follow_redirects and resp.status in (301, 302, 303, 307, 308) and location:
                        if hop >= _MAX_REDIRECTS:
                            raise ValueError(f"Too many redirects (exceeded maximum of {_MAX_REDIRECTS})")
                        next_url = urljoin(cur_url, location)
                        next_parsed = urlsplit(next_url)
                        if next_parsed.scheme.lower() not in ("http", "https") or not next_parsed.hostname:
                            raise ValueError(f"Unsupported redirect target URL: {next_url}")
                        next_port = next_parsed.port or (443 if next_parsed.scheme.lower() == "https" else 80)
                        await _assert_not_control_plane(
                            next_parsed.hostname, next_port, control_port, extra_blocked_ports
                        )
                        if _origin_tuple(next_url) != orig_origin:
                            cur_headers = [
                                (k, v) for k, v in cur_headers if k.lower() not in _CROSS_ORIGIN_STRIP_HEADERS
                            ]
                        # RFC 9110 §15.4.4: 303 switches method to GET unless method is HEAD;
                        # 301/302 switch POST to GET.
                        if (resp.status == 303 and cur_method != "HEAD") or (
                            resp.status in (301, 302) and cur_method == "POST"
                        ):
                            cur_method = "GET"
                            cur_body = None
                            cur_headers = [
                                (k, v)
                                for k, v in cur_headers
                                if k.lower() not in ("content-type", "content-length", "content-encoding")
                            ]
                        elif resp.status == 303 and cur_method == "HEAD":
                            cur_body = None
                        cur_url = next_url
                        continue

                    chunks: list[bytes] = []
                    total_read = 0
                    truncated = False
                    async for chunk in resp.content.iter_chunked(65536):
                        if total_read + len(chunk) > _MAX_RESPONSE_CAPTURE_BYTES:
                            remaining = _MAX_RESPONSE_CAPTURE_BYTES - total_read
                            if remaining > 0:
                                chunks.append(chunk[:remaining])
                                total_read += remaining
                            truncated = True
                            break
                        chunks.append(chunk)
                        total_read += len(chunk)
                    res_bytes = b"".join(chunks)
                    final_status = resp.status
                    final_reason = resp.reason or ""
                    res_headers = [[k, v] for k, v in resp.headers.items()]
                    res_ct = resp.headers.get("Content-Type")
                    res_enc = resp.headers.get("Content-Encoding")
                    break

            ended_ms = int(time.time() * 1000)
            duration_ms = max(0, int((time.monotonic() - t0) * 1000))

            done_rec = {
                **pending_rec,
                "status_code": final_status,
                "reason": final_reason,
                "state": "completed",
                "res_content_type": res_ct.strip() if res_ct else None,
                "res_size_bytes": len(res_bytes),
                "ended_at_ms": ended_ms,
                "duration_ms": duration_ms,
                "res_headers": res_headers,
                "is_res_streamed": truncated,
            }
            if _session_still_active():
                writer.enqueue_upsert_flow(done_rec)
                writer.enqueue_upsert_body(
                    session_id=session_id,
                    seq_id=seq_id,
                    flow_id=flow_id,
                    side="response",
                    encoding=res_enc,
                    content_type=done_rec["res_content_type"],
                    decoded_bytes=res_bytes,
                    raw_size_bytes=len(res_bytes),
                    is_truncated=truncated,
                )
                await writer.flush()
                if _session_still_active():
                    ws_hub.publish_flow_upsert(_record_to_summary(done_rec))

            is_binary = b"\x00" in res_bytes[:4096]
            body_preview = (
                f"<{len(res_bytes)} bytes binary>"
                if is_binary
                else res_bytes[:262144].decode("utf-8", errors="replace")
            )
            return {
                "flow_id": flow_id,
                "seq_id": seq_id,
                "status_code": final_status,
                "reason": final_reason,
                "duration_ms": duration_ms,
                "res_headers": res_headers,
                "res_content_type": done_rec["res_content_type"],
                "res_size_bytes": len(res_bytes),
                "is_binary": is_binary,
                "body_text": body_preview,
                "error": None,
            }
    except Exception as exc:  # noqa: BLE001
        ended_ms = int(time.time() * 1000)
        duration_ms = max(0, int((time.monotonic() - t0) * 1000))
        err_msg = str(exc) or exc.__class__.__name__
        err_rec = {
            **pending_rec,
            "state": "error",
            "ended_at_ms": ended_ms,
            "duration_ms": duration_ms,
            "error_message": err_msg,
        }
        if _session_still_active():
            writer.enqueue_upsert_flow(err_rec)
            await writer.flush()
            if _session_still_active():
                ws_hub.publish_flow_upsert(_record_to_summary(err_rec))
        return {
            "flow_id": flow_id,
            "seq_id": seq_id,
            "status_code": None,
            "reason": None,
            "duration_ms": duration_ms,
            "res_headers": [],
            "res_content_type": None,
            "res_size_bytes": 0,
            "is_binary": False,
            "body_text": "",
            "error": err_msg,
        }


async def repeat_existing_flow(
    *,
    flow_id: str,
    session_id: str,
    reader: StorageReader,
    writer: StorageWriter,
    ws_hub: WsHub,
    upstream_proxy: str | None = None,
    upstream_auth: str | None = None,
    extra_tags: list[str] | None = None,
    control_port: int = 0,
    extra_blocked_ports: tuple[int, ...] = (),
    get_active_session_id: Callable[[], str] | None = None,
) -> dict[str, Any]:
    """Repeat a previously captured flow verbatim through the composer."""
    detail = reader.get_flow_detail(flow_id)
    if detail is None:
        raise KeyError(f"Flow '{flow_id}' not found")
    if detail.get("state") == "passthrough":
        raise ValueError("Cannot repeat an encrypted SSL pass-through tunnel; enable SSL Proxying first.")
    if detail.get("is_req_streamed"):
        raise ValueError("Cannot repeat a streamed request (>5 MiB) because the original request body was not buffered.")

    raw_body = reader.get_flow_body_raw(flow_id=flow_id, side="request")
    if raw_body is None and int(detail.get("req_size_bytes") or 0) > 0:
        raise ValueError("Cannot repeat this flow yet because its request body has not been captured (it may be paused or in flight).")
    if raw_body and raw_body.get("is_truncated"):
        raise ValueError("Cannot repeat a flow whose stored request body is truncated.")
    body_b64 = base64.b64encode(raw_body["data"]).decode("ascii") if raw_body and raw_body["data"] else None
    # Only strip Content-Encoding when the stored body was decompressed from a captured Content-Encoding;
    # Composer-originated requests store verbatim wire bytes with encoding=None, so preserve their header.
    stored_was_decoded = bool(raw_body and raw_body.get("encoding"))
    replay_headers = (
        [h for h in detail["req_headers"] if h[0].lower() != "content-encoding"]
        if stored_was_decoded
        else list(detail["req_headers"])
    )
    return await execute_composed_request(
        session_id=session_id,
        writer=writer,
        ws_hub=ws_hub,
        method=detail["method"],
        url=detail["url"],
        headers=replay_headers,
        body_base64=body_b64,
        follow_redirects=False,
        upstream_proxy=upstream_proxy,
        upstream_auth=upstream_auth,
        tags=["replay", *(extra_tags or [])],
        control_port=control_port,
        extra_blocked_ports=extra_blocked_ports,
        get_active_session_id=get_active_session_id,
    )
