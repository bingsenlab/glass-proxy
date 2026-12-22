"""Core mitmproxy addon capturing HTTP/HTTPS, WebSocket, and streaming SSE traffic."""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import math
import socket
import sys
import time
import uuid
import zlib
from pathlib import Path
from typing import Any, Callable

import brotli
from aioquic.buffer import Buffer as QuicBuffer, BufferReadError
from aioquic.quic.packet import PACKET_TYPE_INITIAL, pull_quic_header
from mitmproxy import connection as mitm_connection
from mitmproxy import flow as mitm_flow
from mitmproxy import http, tls
from mitmproxy.net.http import status_codes as mitm_status_codes
from mitmproxy.proxy import events as proxy_events
from mitmproxy.proxy import layer, layers, mode_specs, server_hooks
from mitmproxy.proxy.layers import http as http_layer
from mitmproxy.proxy.layers import quic as quic_layer
from mitmproxy.proxy.layers import tls as tls_layer
from mitmproxy.proxy.layers.quic._stream_layers import SUPPORTED_QUIC_VERSIONS_SERVER

if sys.version_info >= (3, 14):
    from compression import zstd as _zstd  # type: ignore[import-not-found]
else:
    from backports import zstd as _zstd

# Non-HTTP/HTTPS binary/server-first protocol ports that must bypass HTTP/TLS sniffing as raw TCP
RAW_TCP_PASSTHROUGH_PORTS = frozenset({
    22,     # SSH / git+ssh
    25,     # SMTP
    53,     # DNS
    143,    # IMAP
    465,    # SMTPS
    585,    # IMAPS legacy
    587,    # SMTP submission
    853,    # DNS over TLS (DoT)
    993,    # IMAPS
    995,    # POP3S
    3306,   # MySQL
    5222,   # XMPP
    5223,   # Apple Push Notification service (APNs)
    5228,   # Google FCM / MCS
    5432,   # PostgreSQL
    6379,   # Redis
    27017,  # MongoDB
    62078,  # Apple usbmuxd / iOS device lockdown
})

from .breakpoints import BreakpointManager
from .composer import is_blocked_self_ip
from .config import PREVIEW_CHAR_LIMIT
from .control.ws_hub import WsHub
from .host_mapping import HostMappingStore
from .network_profile import NetworkProfileStore
from .onboarding import (
    ONBOARDING_HOSTS,
    build_ios_mobileconfig,
    compute_android_subject_hash_old,
    load_authoritative_public_cert_pem,
    render_onboarding_html,
)
from .rewrite_rules import (
    MAX_BODY_REPLACE_BYTES,
    NO_CACHE_REQUEST_REMOVE_HEADERS,
    NO_CACHE_RESPONSE_REMOVE_HEADERS,
    ModifyAction,
    ModifyRule,
    RewriteRuleStore,
    apply_body_replace_text,
    compute_remote_target_url,
    is_binary_content_type,
)
from .sse_parser import SSEParser
from .ssl_rules import SslRuleStore
from .storage.writer import StorageWriter, _sanitize_opt_text, _sanitize_text
from .ws_decode import try_auto_decode_ws_frame


_MAX_DECODED_BODY_BYTES = 10 * 1024 * 1024  # 10 MiB decompression cap
_MAX_BUFFERED_RULE_REQUEST_BYTES = 25 * 1024 * 1024  # 25 MiB safety cap for Map Local / Request Breakpoint uploads


def _is_bodyless_status(status_code: int) -> bool:
    return status_code in (204, 304) or (100 <= status_code < 200)


def _install_per_flow_stream_guard() -> None:
    """Install minimal per-flow mitmproxy HttpStream guards:
    1. Hold Map Local / Request Breakpoint uploads out of upstream streaming (up to 25 MiB cap).
    2. When a Rewrite `status_set` rule rewrites a response to a bodyless status (204 / 304),
       immediately cancel any remaining upstream response body and emit a complete end_stream=True
       final response to the client (preventing ReceiveBuffer OOM, SSE hangs, and H2 length errors).
    """
    orig = http_layer.HttpStream.check_body_size
    if getattr(orig, "_glass_guarded", False):
        return

    def _guarded_check_body_size(self: Any, request: bool) -> Any:
        flow_obj = getattr(self, "flow", None)
        if request and flow_obj is not None and flow_obj.metadata.get("glass_no_request_stream"):
            buf_len = len(getattr(self, "request_body_buf", b""))
            if buf_len > _MAX_BUFFERED_RULE_REQUEST_BYTES:
                err_msg = (
                    f"Request body exceeds GlassProxy buffered rule limit "
                    f"({_MAX_BUFFERED_RULE_REQUEST_BYTES // (1024 * 1024)} MiB)."
                )
                flow_obj.error = mitm_flow.Error(err_msg)
                yield http_layer.HttpErrorHook(flow_obj)
                yield http_layer.SendHttp(
                    http_layer.ResponseProtocolError(
                        self.stream_id, err_msg, http_layer.ErrorCode.REQUEST_TOO_LARGE
                    ),
                    self.context.client,
                )
                self.client_state = self.state_errored
                flow_obj.live = False
                return True
            return False
        if not request and flow_obj is not None and flow_obj.metadata.get("glass_strip_response_body"):
            buf = getattr(self, "response_body_buf", None)
            if buf is not None and hasattr(buf, "clear"):
                buf.clear()
            return False
        return (yield from orig(self, request))

    orig_wait_res_headers = http_layer.HttpStream.state_wait_for_response_headers

    @http_layer.expect(http_layer.ResponseHeaders)
    def _guarded_state_wait_for_response_headers(self: Any, event: Any) -> Any:
        self.flow.response = event.response

        if not event.end_stream and (yield from self.check_body_size(False)):
            return
        if (yield from self.check_invalid(False)):
            return

        yield http_layer.HttpResponseHeadersHook(self.flow)
        if (yield from self.check_killed(True)):
            return

        if self.flow.metadata.get("glass_strip_response_body"):
            self.flow.response.stream = False
            self.flow.response.data.content = b""
            self.flow.response.trailers = None
            buf = getattr(self, "response_body_buf", None)
            if buf is not None and hasattr(buf, "clear"):
                buf.clear()
            if not event.end_stream:
                self.flow.metadata["glass_response_cancelled"] = True
                yield http_layer.SendHttp(
                    http_layer.RequestProtocolError(
                        self.stream_id,
                        "Upstream response body cancelled after bodyless status rewrite",
                        http_layer.ErrorCode.CANCEL,
                    ),
                    self.context.server,
                )
                yield from self.send_response(already_streamed=False)
                return
            # When event.end_stream is already True (e.g. 200 Content-Length: 0), mitmproxy
            # immediately delivers a queued ResponseEndOfMessage; let state_consume_response_body
            # consume it and emit send_response() once without hitting state_done twice.
            self.server_state = self.state_consume_response_body
            return

        if self.flow.response.stream and not event.end_stream:
            yield from self.start_response_stream()
        else:
            self.server_state = self.state_consume_response_body

    orig_handle_event = http_layer.HttpStream._handle_event

    @http_layer.expect(proxy_events.Start, http_layer.HttpEvent)
    def _guarded_handle_event(self: Any, event: Any) -> Any:
        flow_obj = getattr(self, "flow", None)
        if (
            flow_obj is not None
            and flow_obj.metadata.get("glass_response_cancelled")
            and self.server_state == self.state_done
            and isinstance(
                event,
                (
                    http_layer.ResponseData,
                    http_layer.ResponseTrailers,
                    http_layer.ResponseEndOfMessage,
                    http_layer.ResponseProtocolError,
                ),
            )
        ):
            return
        yield from orig_handle_event(self, event)

    _guarded_check_body_size._glass_guarded = True  # type: ignore[attr-defined]
    _guarded_state_wait_for_response_headers._glass_guarded = True  # type: ignore[attr-defined]
    _guarded_handle_event._glass_guarded = True  # type: ignore[attr-defined]
    http_layer.HttpStream.check_body_size = _guarded_check_body_size  # type: ignore[method-assign]
    http_layer.HttpStream.state_wait_for_response_headers = _guarded_state_wait_for_response_headers  # type: ignore[method-assign]
    http_layer.HttpStream._handle_event = _guarded_handle_event  # type: ignore[method-assign]


def _handoff_quic_layer_to_raw_udp(layer_self: Any, datagrams: list[bytes]) -> Any:
    """Attach `UDPLayer(ignore=True)` as `child_layer` and replay buffered datagrams untouched."""
    layer_self.conn = layer_self.tunnel_connection = mitm_connection.Client(
        peername=("ignore-conn", 0),
        sockname=("ignore-conn", 0),
        transport_protocol="udp",
        state=mitm_connection.ConnectionState.OPEN,
    )
    parent_layer = layer_self.context.layers[layer_self.context.layers.index(layer_self) - 1]
    if isinstance(parent_layer, quic_layer.ServerQuicLayer):
        parent_layer.conn = parent_layer.tunnel_connection = mitm_connection.Server(address=None)
        parent_layer.wait_for_clienthello = False
    layer_self.child_layer = layers.UDPLayer(layer_self.context, ignore=True)
    # TunnelLayer already queued the initial Start() while ESTABLISHING; avoid duplicating it.
    if not any(isinstance(ev, proxy_events.Start) for ev in layer_self._event_queue):
        yield from layer_self.event_to_child(proxy_events.Start())
    for dgm in datagrams:
        yield from layer_self.event_to_child(proxy_events.DataReceived(layer_self.context.client, dgm))
    layer_self.handshake_datagram_buf.clear()
    return True, None


def _install_mitmproxy_quic_ignore_guard() -> None:
    """Fix mitmproxy 12.3.x ClientQuicLayer crash on `ignore_connection=True` and pre-TLS parse failures.

    1. Upstream `ClientQuicLayer.receive_handshake_data` overwrites `parent_layer.handle_event` and
       `parent_layer._handle_event` with a fresh `UDPLayer(ignore=True)` without updating outer
       `NextLayer._handle`, which still points to the original `ServerQuicLayer.handle_event`. When
       `OpenConnectionCompleted` returns, `ServerQuicLayer.handle_event` dispatches it to `UDPLayer.start`,
       raising `AssertionError: Unexpected event type at UDPLayer.start: Expected Start, got Reply(...)`.
    2. If a UDP packet passes cheap QUIC Initial header checks in `next_layer` yet fails ClientHello
       decryption/parsing BEFORE `self.tls` starts, falling back to `UDPLayer(ignore=True)` here avoids
       killing non-TLS / proprietary QUIC flows while keeping valid HTTP/3 flows to a single ClientHello parse.
    """
    orig = quic_layer.ClientQuicLayer.receive_handshake_data
    if getattr(orig, "_glass_quic_ignore_guarded", False):
        return

    def _guarded_receive_handshake_data(self: Any, data: bytes) -> Any:
        pre_tls = self.tls is None
        prior_datagrams = list(self.handshake_datagram_buf) if pre_tls else []
        gen = orig(self, data)
        send_val: Any = None
        try:
            while True:
                cmd = gen.send(send_val)
                if isinstance(cmd, tls_layer.TlsClienthelloHook):
                    reply = yield cmd
                    if cmd.data.ignore_connection:
                        gen.close()
                        return (
                            yield from _handoff_quic_layer_to_raw_udp(
                                self, list(self.handshake_datagram_buf)
                            )
                        )
                    send_val = reply
                else:
                    send_val = yield cmd
        except StopIteration as stop:
            result = stop.value
            if (
                pre_tls
                and self.tls is None
                and isinstance(result, tuple)
                and len(result) == 2
                and result[0] is False
                and result[1] is not None
            ):
                # First-pass ClientHello parse failed before TLS interception began: fall back to raw UDP
                # instead of aborting the connection (also eliminates double ClientHello parsing in next_layer).
                return (
                    yield from _handoff_quic_layer_to_raw_udp(self, [*prior_datagrams, data])
                )
            return result

    setattr(_guarded_receive_handshake_data, "_glass_quic_ignore_guarded", True)
    quic_layer.ClientQuicLayer.receive_handshake_data = _guarded_receive_handshake_data  # type: ignore[method-assign]


def _handoff_tls_layer_to_raw_tcp(layer_self: Any, payload: bytes) -> Any:
    """Fall back from ClientTLSLayer to raw ignored TCPLayer when bytes are not a valid ClientHello."""
    layer_self.conn = layer_self.tunnel_connection = mitm_connection.Client(
        peername=("ignore-conn", 0),
        sockname=("ignore-conn", 0),
    )
    parent_layer = layer_self.context.layers[layer_self.context.layers.index(layer_self) - 1]
    if isinstance(parent_layer, layers.ServerTLSLayer):
        parent_layer.conn = parent_layer.tunnel_connection = mitm_connection.Server(address=None)
    layer_self.child_layer = layers.TCPLayer(layer_self.context, ignore=True)
    if payload:
        yield from layer_self.event_to_child(
            proxy_events.DataReceived(layer_self.context.client, payload)
        )
    layer_self.recv_buffer.clear()
    return True, None


def _install_mitmproxy_tls_fallback_guard() -> None:
    """Fall back to raw ignored TCP when a non-TLS binary stream starts with `0x16 0x03`, regardless of TCP segmentation.

    If a client sends a 5-byte TLS-record-like header in TCP segment 1 and non-ClientHello bytes in
    segment 2, `NextLayer` has already selected `ServerTLSLayer -> ClientTLSLayer`. Intercepting
    pre-ClientHello parse failures (or handshake type != 0x01) inside `ClientTLSLayer.receive_handshake_data`
    replays the exact accumulated bytes over `TCPLayer(ignore=True)` instead of aborting the connection.
    """
    orig = tls_layer.ClientTLSLayer.receive_handshake_data
    if getattr(orig, "_glass_tls_fallback_guarded", False):
        return

    def _guarded_tls_receive_handshake_data(self: Any, data: bytes) -> Any:
        if self.client_hello_parsed or self.is_dtls:
            return (yield from orig(self, data))

        # O(1) zero-copy check on the 6th byte as soon as it arrives across any TCP segmentation.
        buf_len = len(self.recv_buffer)
        if buf_len < 6 <= buf_len + len(data):
            if data[5 - buf_len] != 0x01:
                return (yield from _handoff_tls_layer_to_raw_tcp(self, bytes(self.recv_buffer) + data))

        result = yield from orig(self, data)
        if (
            not self.client_hello_parsed
            and isinstance(result, tuple)
            and len(result) == 2
            and result[0] is False
            and isinstance(result[1], str)
            and result[1].startswith("Cannot parse ClientHello:")
        ):
            # mitmproxy retains accumulated bytes in `self.recv_buffer` on ClientHello parse failure.
            return (yield from _handoff_tls_layer_to_raw_tcp(self, bytes(self.recv_buffer)))
        return result

    setattr(_guarded_tls_receive_handshake_data, "_glass_tls_fallback_guarded", True)
    tls_layer.ClientTLSLayer.receive_handshake_data = _guarded_tls_receive_handshake_data  # type: ignore[method-assign]


def _replace_next_layer(data: layer.NextLayer, replacement: layer.Layer) -> None:
    """Replace `data.layer` while removing discarded intermediate layers from `context.layers`."""
    old = data.layer
    if old is not None and old is not replacement:
        child = getattr(old, "child_layer", None)
        if child is not None and child is not replacement and child in data.context.layers:
            data.context.layers.remove(child)
        if old in data.context.layers:
            data.context.layers.remove(old)
    data.layer = replacement


def _extract_dns_query_name(payload: bytes) -> str | None:
    """Extract the first DNS question QNAME from a raw UDP DNS query without full packet decoding."""
    # Standard DNS header is 12 bytes; QDCOUNT at bytes 4..6 must be >= 1.
    if len(payload) < 13:
        return None
    qdcount = int.from_bytes(payload[4:6], "big")
    if qdcount < 1:
        return None
    labels: list[str] = []
    pos = 12
    while pos < len(payload):
        length = payload[pos]
        if length == 0:
            return ".".join(labels).lower() if labels else None
        # Reject compression pointers or malformed labels in the first question
        if length > 63 or (length & 0xC0) != 0:
            return None
        pos += 1
        if pos + length > len(payload):
            return None
        try:
            labels.append(payload[pos : pos + length].decode("ascii"))
        except UnicodeDecodeError:
            return None
        pos += length
    return None


def _has_supported_quic_initial_header(datagrams: list[bytes]) -> bool:
    """Cheap O(1) header check (no crypto) to reject non-IETF/non-Initial/non-GREASE unsupported UDP:443 packets.

    Preserves RFC 9000 §15 GREASE version-negotiation probes (`0x?a?a?a?a`) so `ClientQuicLayer`
    can complete version negotiation and evaluate SSL rules on the subsequent QUIC v1 Initial.
    """
    if not datagrams:
        return False
    first = datagrams[0]
    # RFC 9000 §14.1: QUIC Initial packets must be >= 1200 bytes; ClientQuicLayer rejects shorter packets.
    if len(first) < 1200:
        return False
    try:
        header = pull_quic_header(QuicBuffer(data=first))
    except (ValueError, TypeError, BufferReadError):
        return False
    if header.packet_type != PACKET_TYPE_INITIAL:
        return False
    if header.version is None:
        return False
    is_grease_probe = (header.version & 0x0F0F0F0F) == 0x0A0A0A0A
    if header.version not in SUPPORTED_QUIC_VERSIONS_SERVER and not is_grease_probe:
        return False
    return True


def _is_loopback_or_unspecified_ip(raw_ip: str) -> bool:
    cleaned = raw_ip.strip().strip("[]").split("%", 1)[0]
    if not cleaned:
        return False
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return addr.is_loopback or addr.is_unspecified


def _decompress_zlib_bounded(
    raw: bytes,
    *,
    wbits: int,
    max_bytes: int,
    multi_member: bool,
) -> tuple[bytes, bool]:
    out_chunks: list[bytes] = []
    total = 0
    truncated = False
    remaining = raw
    while remaining:
        decomp = zlib.decompressobj(wbits)
        pos = 0
        while pos < len(remaining):
            if total >= max_bytes:
                truncated = True
                break
            budget = (max_bytes - total) + 1
            slice_end = min(pos + 65536, len(remaining))
            chunk = decomp.decompress(remaining[pos:slice_end], budget)
            pos = slice_end
            if chunk:
                if total + len(chunk) > max_bytes:
                    out_chunks.append(chunk[: max_bytes - total])
                    total = max_bytes
                    truncated = True
                    break
                out_chunks.append(chunk)
                total += len(chunk)
            if decomp.unconsumed_tail:
                truncated = True
                break
            if decomp.eof:
                remaining = decomp.unused_data + remaining[pos:]
                break
        else:
            if not truncated:
                budget = (max_bytes - total) + 1
                tail = decomp.flush(budget)
                if tail:
                    if total + len(tail) > max_bytes:
                        out_chunks.append(tail[: max_bytes - total])
                        total = max_bytes
                        truncated = True
                    else:
                        out_chunks.append(tail)
                        total += len(tail)
            if not truncated and not decomp.eof:
                raise zlib.error("Truncated compressed stream before EOF")
            remaining = decomp.unused_data if (not truncated and decomp.eof) else b""

        if truncated or not multi_member:
            break
        if remaining and not remaining.startswith(b"\x1f\x8b"):
            break
    return b"".join(out_chunks), truncated


def _decompress_brotli_bounded(raw: bytes, *, max_bytes: int) -> tuple[bytes, bool]:
    decomp = brotli.Decompressor()
    out_chunks: list[bytes] = []
    total = 0
    truncated = False
    pos = 0
    step = 65536
    while True:
        if total >= max_bytes:
            if not decomp.is_finished():
                truncated = True
            break
        limit = min(65536, (max_bytes - total) + 1)
        if decomp.can_accept_more_data() and pos < len(raw):
            slice_end = min(pos + step, len(raw))
            chunk = decomp.process(raw[pos:slice_end], limit)
            pos = slice_end
        else:
            chunk = decomp.process(b"", limit)
        if chunk:
            if total + len(chunk) > max_bytes:
                out_chunks.append(chunk[: max_bytes - total])
                total = max_bytes
                truncated = True
                break
            out_chunks.append(chunk)
            total += len(chunk)
        if decomp.is_finished():
            break
        if not chunk and pos >= len(raw) and decomp.can_accept_more_data():
            raise ValueError("Truncated brotli stream before finish")
    return b"".join(out_chunks), truncated


def _decompress_zstd_bounded(raw: bytes, *, max_bytes: int) -> tuple[bytes, bool]:
    out_chunks: list[bytes] = []
    total = 0
    truncated = False
    remaining = raw
    while remaining:
        decomp = _zstd.ZstdDecompressor()
        pos = 0
        while True:
            if total >= max_bytes:
                if not decomp.eof or pos < len(remaining) or decomp.unused_data:
                    truncated = True
                break
            budget = (max_bytes - total) + 1
            if decomp.needs_input:
                if pos >= len(remaining):
                    if not decomp.eof:
                        raise ValueError("Truncated zstd stream before EOF")
                    break
                slice_end = min(pos + 65536, len(remaining))
                chunk = decomp.decompress(remaining[pos:slice_end], max_length=budget)
                pos = slice_end
            else:
                chunk = decomp.decompress(b"", max_length=budget)
            if chunk:
                if total + len(chunk) > max_bytes:
                    out_chunks.append(chunk[: max_bytes - total])
                    total = max_bytes
                    truncated = True
                    break
                out_chunks.append(chunk)
                total += len(chunk)
            if decomp.eof:
                remaining = decomp.unused_data + remaining[pos:]
                break
        if truncated:
            break
        if pos >= len(remaining) and not decomp.eof:
            break
    return b"".join(out_chunks), truncated


def _decode_single_encoding_bounded(raw: bytes, enc: str, max_bytes: int) -> tuple[bytes, bool]:
    if enc in ("", "identity"):
        if len(raw) > max_bytes:
            return raw[:max_bytes], True
        return raw, False
    if enc in ("gzip", "x-gzip"):
        return _decompress_zlib_bounded(raw, wbits=16 + zlib.MAX_WBITS, max_bytes=max_bytes, multi_member=True)
    if enc == "deflate":
        try:
            return _decompress_zlib_bounded(raw, wbits=zlib.MAX_WBITS, max_bytes=max_bytes, multi_member=False)
        except zlib.error:
            return _decompress_zlib_bounded(raw, wbits=-zlib.MAX_WBITS, max_bytes=max_bytes, multi_member=False)
    if enc == "br":
        return _decompress_brotli_bounded(raw, max_bytes=max_bytes)
    if enc == "zstd":
        return _decompress_zstd_bounded(raw, max_bytes=max_bytes)
    # Unknown encoding: return bounded raw bytes and flag truncated so callers never misinterpret as decoded plaintext.
    return raw[:max_bytes], True


def _strip_bodyless_response(
    resp: http.Response,
    *,
    request_method: str,
    strip_304_content_length: bool = False,
) -> None:
    """Enforce RFC 9110 no-body semantics AFTER Content-Encoding has run in Response.make.

    - 204 / 304 / 1xx carry zero raw_content bytes and no trailers; 204 & 1xx always drop
      Content-Length / Transfer-Encoding; 304 drops Transfer-Encoding (and drops stale
      Content-Length when status was rewritten from a body-carrying response).
    - HEAD carries zero raw_content bytes while preserving the encoded GET Content-Length header.
    """
    status_code = resp.status_code
    if _is_bodyless_status(status_code):
        resp.raw_content = b""
        resp.trailers = None
        resp.headers.pop("transfer-encoding", None)
        if status_code == 204 or (100 <= status_code < 200) or (status_code == 304 and strip_304_content_length):
            resp.headers.pop("content-length", None)
    elif request_method.upper() == "HEAD":
        resp.raw_content = b""


def _extract_headers(headers: http.Headers, *, strip_proxy_auth: bool = False) -> list[list[str]]:
    if strip_proxy_auth:
        return [[k, v] for k, v in headers.items(multi=True) if k.lower() != "proxy-authorization"]
    return [[k, v] for k, v in headers.items(multi=True)]


def _is_strict_binary(data: bytes) -> bool:
    if not data:
        return False
    if b"\x00" in data:
        return True
    try:
        data.decode("utf-8", errors="strict")
        return False
    except UnicodeDecodeError:
        return True


def _normalize_ct(headers: http.Headers) -> str | None:
    ct = headers.get("content-type")
    if not ct:
        return None
    return ct.strip()


def _is_sse_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    return "text/event-stream" in content_type.lower()


def _client_ip(flow: http.HTTPFlow) -> str:
    peer = flow.client_conn.peername
    if peer and len(peer) >= 1:
        raw = str(peer[0])
        if raw.startswith("::ffff:"):
            return raw[len("::ffff:") :]
        return raw
    return "127.0.0.1"


def _server_ip(flow: http.HTTPFlow) -> str | None:
    ip = flow.server_conn.ip_address or flow.server_conn.address
    if ip and len(ip) >= 1:
        return str(ip[0])
    return None


def _tls_info(flow: http.HTTPFlow) -> tuple[str | None, str | None]:
    conn = flow.server_conn
    tls_ver = conn.tls_version
    alpn_raw = conn.alpn
    alpn = alpn_raw.decode("ascii", errors="replace") if isinstance(alpn_raw, bytes) else alpn_raw
    return tls_ver, alpn


def _classify_tls_error(message: str) -> str | None:
    low = message.lower()
    if any(k in low for k in ("unknown ca", "certificate unknown", "bad certificate", "untrusted")):
        return "untrusted_ca"
    if any(k in low for k in ("pinning", "tlsv1 alert", "alert handshake failure", "eof occurred in violation")):
        return "ssl_pinning"
    if any(k in low for k in ("tls", "ssl", "handshake", "certificate")):
        return "protocol_error"
    return None


def _safe_decode_body(
    message: http.Message,
    *,
    max_bytes: int = _MAX_DECODED_BODY_BYTES,
) -> tuple[bytes, int, str | None, bool]:
    raw = message.raw_content
    if raw is None:
        return b"", 0, message.headers.get("content-encoding"), False
    raw_len = len(raw)
    encoding = message.headers.get("content-encoding")
    enc_parts = [p.strip().lower() for p in (encoding or "").split(",") if p.strip()]
    if not enc_parts or enc_parts == ["identity"]:
        if raw_len > max_bytes:
            return raw[:max_bytes], raw_len, encoding, True
        return raw, raw_len, encoding, False

    current = raw
    was_truncated = False
    try:
        # HTTP Content-Encoding chains are decoded in reverse application order.
        for enc in reversed(enc_parts):
            current, step_trunc = _decode_single_encoding_bounded(current, enc, max_bytes)
            if step_trunc:
                was_truncated = True
                break
        return current, raw_len, encoding, was_truncated
    except Exception:  # noqa: BLE001
        # Corrupt or unsupported compressed payload: never allocate unbounded via message.get_content();
        # return bounded raw bytes marked truncated so replay/breakpoint will not corrupt or mis-decode it.
        return raw[:max_bytes], raw_len, encoding, True


def _content_length_hint(headers: http.Headers) -> int:
    val = headers.get("content-length")
    if val and val.isdigit():
        return int(val)
    return 0


def _diff_ms(start: float | None, end: float | None) -> int | None:
    if start is None or end is None:
        return None
    if not (math.isfinite(start) and math.isfinite(end)):
        return None
    return max(0, int(round((end - start) * 1000.0)))


class GlassAddon:
    """mitmproxy addon bridging network traffic to SQLite WAL storage and WebSocket hub."""

    def __init__(
        self,
        *,
        session_id: str,
        writer: StorageWriter,
        ws_hub: WsHub,
        ssl_rules: SslRuleStore | None = None,
        rewrite_rules: RewriteRuleStore | None = None,
        breakpoints: BreakpointManager | None = None,
        host_mapping: HostMappingStore | None = None,
        network_profile: NetworkProfileStore | None = None,
        certs_dir: Path | None = None,
        get_proxy_port: Callable[[], int] | None = None,
        control_port: int = 0,
        on_running: Callable[[], None] | None = None,
    ) -> None:
        self.session_id = session_id
        self.writer = writer
        self.ws_hub = ws_hub
        self.ssl_rules = ssl_rules
        self.rewrite_rules = rewrite_rules
        self.breakpoints = breakpoints
        self.host_mapping = host_mapping
        self.network_profile = network_profile
        self._certs_dir = certs_dir
        self._get_proxy_port = get_proxy_port
        self._control_port = control_port
        self._mcp_port: int = 0
        self.recording = True
        self._on_running = on_running
        self._flow_seq: dict[str, int] = {}
        self._flow_event_seq: dict[str, int] = {}
        self._sse_states: dict[str, dict[str, Any]] = {}
        self._active_ws_flows: dict[str, http.HTTPFlow] = {}
        self._server_conn_first_flow: dict[str, str] = {}
        self._loop: asyncio.AbstractEventLoop | None = None
        _install_per_flow_stream_guard()
        _install_mitmproxy_quic_ignore_guard()
        _install_mitmproxy_tls_fallback_guard()

    def _is_flow_active_session(self, flow: http.HTTPFlow) -> bool:
        return (not flow.metadata.get("glass_ignored")) and flow.metadata.get("glass_session_id") == self.session_id

    def set_mcp_port(self, port: int) -> None:
        self._mcp_port = max(0, int(port))

    def _is_protected_port(self, port: int) -> tuple[bool, bool]:
        """Returns (is_protected, is_mcp_port)."""
        is_ctrl = self._control_port > 0 and port == self._control_port
        is_mcp = self._mcp_port > 0 and port == self._mcp_port
        return (is_ctrl or is_mcp), is_mcp

    def _is_blocked_control_target(self, host: str, port: int) -> bool:
        is_protected, is_mcp = self._is_protected_port(port)
        if not is_protected:
            return False
        h = host.strip().lower().strip("[]").rstrip(".")
        if h in ("localhost", "localhost.localdomain") or h.endswith(".localhost"):
            return True
        if is_mcp:
            try:
                hn = socket.gethostname().strip().lower().rstrip(".")
                if hn and h in (hn, f"{hn}.local", hn.removesuffix(".local")):
                    return True
            except OSError:
                pass
        return is_blocked_self_ip(h, include_own_lan=is_mcp)

    async def server_connect(self, data: server_hooks.ServerConnectionHookData) -> None:
        if not data.server.address:
            return
        host = str(data.server.address[0])
        port = int(data.server.address[1])

        # Apply Host / DNS Mapping BEFORE the control/MCP port check so mapped targets
        # can never bypass control-plane or MCP isolation, while preserving TLS SNI for HTTPS vhosts.
        if self.host_mapping is not None:
            mapped = self.host_mapping.match(host, port)
            if mapped is not None:
                new_host, new_port = mapped
                if data.server.sni is None:
                    data.server.sni = host
                data.server.address = (new_host, new_port)
                host, port = new_host, new_port

        is_protected, is_mcp = self._is_protected_port(port)
        if not is_protected:
            return
        if self._is_blocked_control_target(host, port):
            data.server.error = "Access to GlassProxy local control plane or MCP server via proxy is forbidden"
            return
        # Resolve DNS aliases and pin the validated safe IP in `server_connect` (before TCP connect)
        # so DNS rebinding between `server_connect` and `open_connection` cannot reach internal ports.
        try:
            loop = asyncio.get_running_loop()
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
            first_safe_ip: str | None = None
            for _family, _type, _proto, _canon, sockaddr in infos:
                if not sockaddr:
                    continue
                resolved_ip = str(sockaddr[0])
                if is_blocked_self_ip(resolved_ip, include_own_lan=is_mcp):
                    data.server.error = "Access to GlassProxy local control plane or MCP server via proxy is forbidden"
                    return
                if first_safe_ip is None:
                    first_safe_ip = resolved_ip
            if first_safe_ip is not None and first_safe_ip != host:
                if data.server.sni is None:
                    data.server.sni = host
                data.server.address = (first_safe_ip, port)
        except OSError:
            data.server.error = "Failed to verify hostname targeting protected GlassProxy port"
            return

    def server_connected(self, data: server_hooks.ServerConnectionHookData) -> None:
        if not data.server.peername:
            return
        peer_ip = str(data.server.peername[0])
        peer_port = int(data.server.peername[1])
        is_protected, is_mcp = self._is_protected_port(peer_port)
        if is_protected and is_blocked_self_ip(peer_ip, include_own_lan=is_mcp):
            data.server.error = "Access to GlassProxy local control plane or MCP server via proxy is forbidden"

    def server_disconnected(self, data: server_hooks.ServerConnectionHookData) -> None:
        conn_id = getattr(data.server, "id", None)
        if conn_id:
            self._server_conn_first_flow.pop(conn_id, None)

    def _claim_server_conn_reused(self, flow: http.HTTPFlow) -> tuple[bool, bool]:
        """Track the first flow that established a server_conn so reused Keep-Alive/H2 flows drop connect/TLS."""
        conn = getattr(flow, "server_conn", None)
        if conn is None:
            return False, False
        conn_start = getattr(conn, "timestamp_start", None)
        tcp_setup = getattr(conn, "timestamp_tcp_setup", None)
        tls_setup = getattr(conn, "timestamp_tls_setup", None)
        if conn_start is None and tcp_setup is None and tls_setup is None:
            return False, False
        conn_id = getattr(conn, "id", None)
        if not conn_id:
            return True, False
        owner = self._server_conn_first_flow.get(conn_id)
        if owner is None:
            if len(self._server_conn_first_flow) >= 50_000:
                self._server_conn_first_flow.pop(next(iter(self._server_conn_first_flow)), None)
            self._server_conn_first_flow[conn_id] = flow.id
            return True, False
        return True, owner != flow.id

    def _compute_timings(
        self,
        flow: http.HTTPFlow,
        *,
        state: str,
        ended_at_ms: int | None = None,
    ) -> dict[str, Any] | None:
        has_conn, reused = self._claim_server_conn_reused(flow)
        conn = getattr(flow, "server_conn", None)
        req = flow.request
        res = flow.response

        connect_ms: int | None = None
        tls_ms: int | None = None
        handshake_end: float | None = None
        if has_conn and not reused and conn is not None:
            conn_start = getattr(conn, "timestamp_start", None)
            tcp_setup = getattr(conn, "timestamp_tcp_setup", None)
            tls_setup = getattr(conn, "timestamp_tls_setup", None)
            connect_ms = _diff_ms(conn_start, tcp_setup)
            tls_ms = _diff_ms(tcp_setup, tls_setup)
            if tls_setup is not None and math.isfinite(tls_setup):
                handshake_end = tls_setup
            elif tcp_setup is not None and math.isfinite(tcp_setup):
                handshake_end = tcp_setup

        send_ms = _diff_ms(req.timestamp_start, req.timestamp_end)
        wait_ms: int | None = None
        receive_ms: int | None = None

        if res is not None:
            # In mitmproxy 12.x lazy/non-CONNECT flows, make_server_connection() runs AFTER
            # req.timestamp_end, so TCP+TLS setup sits inside (req.timestamp_end, res.timestamp_start).
            # Advance wait_start past handshake_end when handshake occurred after req.timestamp_end
            # so connect_ms + tls_ms are never double-counted inside wait_ms (TTFB).
            wait_start = req.timestamp_end
            if (
                wait_start is not None
                and math.isfinite(wait_start)
                and handshake_end is not None
                and handshake_end > wait_start
            ):
                wait_start = handshake_end
            wait_ms = _diff_ms(wait_start, res.timestamp_start)
            if state not in ("pending", "paused", "streaming"):
                res_end = res.timestamp_end
                if res_end is None and state == "completed" and ended_at_ms is not None:
                    res_end = ended_at_ms / 1000.0
                receive_ms = _diff_ms(res.timestamp_start, res_end)

        if (
            not reused
            and connect_ms is None
            and tls_ms is None
            and send_ms is None
            and wait_ms is None
            and receive_ms is None
        ):
            return None

        return {
            "connect_ms": connect_ms,
            "tls_ms": tls_ms,
            "send_ms": send_ms,
            "wait_ms": wait_ms,
            "receive_ms": receive_ms,
            "reused": reused,
        }

    def _cleanup_flow_state(self, flow_id: str) -> None:
        self._flow_seq.pop(flow_id, None)
        self._flow_event_seq.pop(flow_id, None)
        self._sse_states.pop(flow_id, None)
        self._active_ws_flows.pop(flow_id, None)

    def get_active_ws_flow(self, flow_id: str) -> http.HTTPFlow | None:
        flow = self._active_ws_flows.get(flow_id)
        if flow is None or flow.websocket is None or flow.websocket.timestamp_end is not None:
            self._active_ws_flows.pop(flow_id, None)
            return None
        return flow

    @staticmethod
    def _add_tag(flow: http.HTTPFlow, tag: str) -> None:
        tags: list[str] = flow.metadata.setdefault("glass_tags", [])
        if tag not in tags:
            tags.append(tag)

    @staticmethod
    def _apply_headers_edit(msg: http.Message, headers_list: list[Any], *, body_changed: bool) -> None:
        msg.headers.clear()
        for pair in headers_list:
            if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                k = str(pair[0]).strip()
                v = str(pair[1])
                if not k:
                    continue
                if body_changed and k.lower() in ("content-length", "transfer-encoding"):
                    continue
                msg.headers.add(k, v)

    @staticmethod
    def _apply_body_edit(msg: http.Message, new_bytes: bytes) -> None:
        try:
            msg.content = new_bytes
        except Exception:  # noqa: BLE001
            # Fallback if existing Content-Encoding header is unsupported/corrupt
            if "content-encoding" in msg.headers:
                del msg.headers["content-encoding"]
            msg.raw_content = new_bytes
            msg.headers["content-length"] = str(len(new_bytes))

    def _apply_request_modifications(self, flow: http.HTTPFlow, mods: dict[str, Any]) -> bool:
        changed = False
        orig_host = flow.request.headers.get("host")
        url_changed = False
        if isinstance(mods.get("method"), str) and mods["method"].strip():
            new_m = mods["method"].strip().upper()
            if new_m != flow.request.method:
                flow.request.method = new_m
                changed = True
        if isinstance(mods.get("url"), str) and mods["url"].strip():
            new_url = mods["url"].strip()
            if new_url != flow.request.pretty_url:
                flow.request.url = new_url
                url_changed = True
                changed = True

        body_changed = ("body_text" in mods and mods["body_text"] is not None) or (
            "body_base64" in mods and mods["body_base64"] is not None
        )
        if isinstance(mods.get("headers"), list):
            new_host_from_url = flow.request.headers.get("host")
            self._apply_headers_edit(flow.request, mods["headers"], body_changed=body_changed)
            if url_changed and new_host_from_url and orig_host and flow.request.headers.get("host") == orig_host:
                flow.request.headers["host"] = new_host_from_url
            changed = True

        if body_changed:
            if mods.get("body_base64") is not None:
                new_bytes = base64.b64decode(str(mods["body_base64"]))
            else:
                new_bytes = str(mods.get("body_text", "")).encode("utf-8")
            self._apply_body_edit(flow.request, new_bytes)
            changed = True
        return changed

    def _apply_response_modifications(self, flow: http.HTTPFlow, mods: dict[str, Any]) -> bool:
        res = flow.response
        if res is None:
            return False
        orig_status = res.status_code
        changed = False
        if isinstance(mods.get("status_code"), int) and 200 <= mods["status_code"] <= 599:
            if mods["status_code"] != res.status_code:
                res.status_code = mods["status_code"]
                changed = True
        if isinstance(mods.get("reason"), str):
            res.reason = mods["reason"]
            changed = True

        client_method = str(flow.metadata.get("glass_client_method") or flow.request.method)
        bodyless_after = _is_bodyless_status(res.status_code) or client_method.upper() == "HEAD"

        body_changed = ("body_text" in mods and mods["body_text"] is not None) or (
            "body_base64" in mods and mods["body_base64"] is not None
        )
        if isinstance(mods.get("headers"), list):
            self._apply_headers_edit(res, mods["headers"], body_changed=(body_changed and not bodyless_after))
            changed = True

        if body_changed and not bodyless_after:
            if mods.get("body_base64") is not None:
                new_bytes = base64.b64decode(str(mods["body_base64"]))
            else:
                new_bytes = str(mods.get("body_text", "")).encode("utf-8")
            self._apply_body_edit(res, new_bytes)
            changed = True

        # Always re-enforce RFC 9110 framing invariants after breakpoint edits so a 204/304 or HEAD
        # response can never gain body bytes, trailers, or illegal Content-Length/Transfer-Encoding.
        _strip_bodyless_response(
            res,
            request_method=client_method,
            strip_304_content_length=(
                res.status_code == 304
                and (orig_status != 304 or bool(flow.metadata.get("glass_strip_response_body")))
            ),
        )
        return changed

    def running(self) -> None:
        try:
            self._loop = asyncio.get_running_loop()
        except RuntimeError:
            self._loop = None
        if self._on_running is not None:
            self._on_running()

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled

    def reset_session_state(self, new_session_id: str) -> None:
        self.session_id = new_session_id
        self._flow_seq.clear()
        self._flow_event_seq.clear()
        self._sse_states.clear()
        self._active_ws_flows.clear()

    def _get_or_alloc_seq(self, flow_id: str) -> int:
        seq = self._flow_seq.get(flow_id)
        if seq is None:
            seq = self.writer.alloc_seq_id()
            self._flow_seq[flow_id] = seq
        return seq

    def _build_record(
        self,
        flow: http.HTTPFlow,
        *,
        state: str,
        protocol: str | None = None,
        ended_at_ms: int | None = None,
        req_size_bytes: int | None = None,
        res_size_bytes: int | None = None,
        is_req_streamed: bool = False,
        is_res_streamed: bool = False,
        tls_error_category: str | None = None,
        error_message: str | None = None,
    ) -> dict[str, Any]:
        req = flow.request
        res = flow.response
        seq_id = self._get_or_alloc_seq(flow.id)

        started_ms = int((req.timestamp_start or time.time()) * 1000)
        duration_ms: int | None = None
        if ended_at_ms is not None:
            duration_ms = max(0, ended_at_ms - started_ms)

        scheme = (req.scheme or "http").lower()
        proto = protocol
        if proto is None:
            if flow.metadata.get("glass_is_sse"):
                proto = "sse"
            elif flow.websocket is not None or (res is not None and res.status_code == 101 and "websocket" in res.headers.get("upgrade", "").lower()):
                proto = "wss" if scheme == "https" else "ws"
            else:
                proto = "https" if scheme == "https" else "http"

        if req_size_bytes is None:
            req_size_bytes = len(req.raw_content) if req.raw_content is not None else _content_length_hint(req.headers)
        if res_size_bytes is None:
            if res is None:
                res_size_bytes = 0
            elif res.raw_content is not None:
                res_size_bytes = len(res.raw_content)
            else:
                res_size_bytes = _content_length_hint(res.headers)

        tls_ver, tls_alpn = _tls_info(flow)
        timings = self._compute_timings(flow, state=state, ended_at_ms=ended_at_ms)
        return {
            "seq_id": seq_id,
            "id": flow.id,
            "session_id": self.session_id,
            "protocol": proto,
            "http_version": req.http_version or "HTTP/1.1",
            "method": _sanitize_text(req.method),
            "scheme": _sanitize_text(scheme),
            "host": _sanitize_text(req.pretty_host or req.host),
            "port": req.port,
            "path": _sanitize_text(req.path),
            "url": _sanitize_text(req.pretty_url),
            "status_code": res.status_code if res is not None else None,
            "reason": _sanitize_opt_text(res.reason) if res is not None else None,
            "state": state,
            "req_content_type": _sanitize_opt_text(_normalize_ct(req.headers)),
            "res_content_type": _sanitize_opt_text(_normalize_ct(res.headers)) if res is not None else None,
            "req_size_bytes": req_size_bytes,
            "res_size_bytes": res_size_bytes,
            "started_at_ms": started_ms,
            "ended_at_ms": ended_at_ms,
            "duration_ms": duration_ms,
            "req_headers": _extract_headers(req.headers, strip_proxy_auth=True),
            "res_headers": _extract_headers(res.headers) if res is not None else [],
            "client_ip": _sanitize_text(_client_ip(flow)),
            "server_ip": _sanitize_opt_text(_server_ip(flow)),
            "tls_version": _sanitize_opt_text(tls_ver),
            "tls_alpn": _sanitize_opt_text(tls_alpn),
            "tls_error_category": tls_error_category,
            "error_message": _sanitize_opt_text(error_message),
            "is_req_streamed": is_req_streamed,
            "is_res_streamed": is_res_streamed,
            "event_count": self._flow_event_seq.get(flow.id, 0),
            "app_name": None,
            "tags": list(flow.metadata.get("glass_tags", [])),
            "timings": timings,
        }

    @staticmethod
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

    def _emit_flow(self, rec: dict[str, Any]) -> None:
        self.writer.enqueue_upsert_flow(rec)
        self.ws_hub.publish_flow_upsert(self._record_to_summary(rec))

    def _maybe_serve_onboarding(self, flow: http.HTTPFlow) -> bool:
        """Intercept http://glass.local (and mitm.it) directly inside proxy for zero-config cert install."""
        if self._certs_dir is None:
            return False
        if (flow.request.scheme or "").lower() != "http":
            return False
        host = (flow.request.pretty_host or flow.request.host or "").lower().strip()
        if host not in ONBOARDING_HOSTS:
            return False

        pem_bytes = load_authoritative_public_cert_pem(self._certs_dir)
        if pem_bytes is None:
            flow.response = http.Response.make(503, b"CA certificate not generated yet", {"Content-Type": "text/plain"})
            return True

        path = (flow.request.path or "/").split("?", 1)[0]
        proxy_port = self._get_proxy_port() if self._get_proxy_port else 8888
        if path == "/glassproxy.mobileconfig":
            body = build_ios_mobileconfig(pem_bytes)
            flow.response = http.Response.make(
                200,
                body,
                {
                    "Content-Type": "application/x-apple-aspen-config",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca.mobileconfig"',
                },
            )
        elif path == "/cert.pem":
            flow.response = http.Response.make(
                200,
                pem_bytes,
                {
                    "Content-Type": "application/x-pem-file",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca-cert.pem"',
                },
            )
        elif path == "/cert.cer":
            flow.response = http.Response.make(
                200,
                pem_bytes,
                {
                    "Content-Type": "application/x-x509-ca-cert",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca-cert.cer"',
                },
            )
        elif path == "/android-system-cert":
            h = compute_android_subject_hash_old(pem_bytes)
            flow.response = http.Response.make(
                200,
                pem_bytes,
                {
                    "Content-Type": "application/x-pem-file",
                    "Content-Disposition": f'attachment; filename="{h}.0"',
                },
            )
        else:
            h = compute_android_subject_hash_old(pem_bytes)
            html = render_onboarding_html(proxy_port, h).encode("utf-8")
            flow.response = http.Response.make(200, html, {"Content-Type": "text/html; charset=utf-8"})

        flow.metadata["glass_ignored"] = True
        flow.metadata["glass_internal"] = True
        return True

    # --- HTTP lifecycle hooks ---

    def http_connect(self, flow: http.HTTPFlow) -> None:
        if self._is_blocked_control_target(flow.request.host, flow.request.port):
            flow.metadata["glass_ignored"] = True
            flow.metadata["glass_internal"] = True
            flow.response = http.Response.make(
                403,
                b"Access to GlassProxy local control plane via proxy is forbidden",
                {"Content-Type": "text/plain; charset=utf-8"},
            )

    def _apply_no_caching_request_if_matched(self, flow: http.HTTPFlow) -> bool:
        if flow.metadata.get("glass_no_cache_req_applied") or self.rewrite_rules is None:
            return False
        flow.metadata["glass_no_cache_req_applied"] = True
        host = flow.request.pretty_host or flow.request.host
        if not self.rewrite_rules.should_disable_cache(
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=host,
            path=flow.request.path,
        ):
            return False
        method_upper = (flow.request.method or "").upper()
        is_safe_read = method_upper in ("GET", "HEAD")
        has_range = "range" in flow.request.headers
        for hdr in NO_CACHE_REQUEST_REMOVE_HEADERS:
            low_hdr = hdr.lower()
            # Preserve optimistic-locking preconditions on write methods (RFC 9110 §13.1)
            # and preserve `If-Range` when an explicit `Range` resumption header is present.
            if not is_safe_read and low_hdr in ("if-none-match", "if-unmodified-since", "if-range"):
                continue
            if has_range and low_hdr == "if-range":
                continue
            flow.request.headers.pop(hdr, None)
        flow.request.headers["Cache-Control"] = "no-cache"
        flow.request.headers["Pragma"] = "no-cache"
        flow.metadata["glass_no_cache_matched"] = True
        self._add_tag(flow, "no-cache")
        return True

    def _apply_modify_request_headers_if_matched(self, flow: http.HTTPFlow) -> bool:
        if flow.metadata.get("glass_modify_req_headers_applied") or self.rewrite_rules is None:
            return False
        flow.metadata["glass_modify_req_headers_applied"] = True
        host = flow.request.pretty_host or flow.request.host
        orig_ctx = (flow.request.method, flow.request.pretty_url, host, flow.request.path)
        flow.metadata["glass_orig_request_match"] = orig_ctx
        # Record original Content-Type before any header_set rule so binary payloads cannot be
        # coerced into text body_replace by a preceding header mutation.
        flow.metadata["glass_orig_req_ct"] = _normalize_ct(flow.request.headers)
        rules = self.rewrite_rules.match_modify_rules(
            scope="request",
            method=orig_ctx[0],
            url=orig_ctx[1],
            host=orig_ctx[2],
            path=orig_ctx[3],
        )
        flow.metadata["glass_modify_req_rules"] = rules
        if not rules:
            return False

        changed = False
        for rule in rules:
            for act in rule.actions:
                if act.scope != "request" or act.type == "body_replace":
                    continue
                if act.type == "header_set":
                    if act.name.lower() == "host":
                        flow.request.host_header = act.value
                    else:
                        flow.request.headers[act.name] = act.value
                    changed = True
                elif act.type == "header_remove":
                    if act.name.lower() == "host":
                        had_host = bool(flow.request.host_header) or ("host" in flow.request.headers)
                        if had_host:
                            flow.request.host_header = None
                            flow.request.headers.pop("host", None)
                            changed = True
                    elif act.name in flow.request.headers:
                        del flow.request.headers[act.name]
                        changed = True
                elif act.type == "query_set":
                    flow.request.query[act.name] = act.value
                    changed = True
                elif act.type == "query_remove":
                    if act.name in flow.request.query:
                        del flow.request.query[act.name]
                        changed = True
        if changed:
            self._add_tag(flow, "rewritten")
        return changed

    def _apply_modify_body_actions(
        self,
        msg: http.Message,
        body_actions: list[ModifyAction],
        *,
        orig_content_type: str | None = None,
    ) -> bool:
        if not body_actions:
            return False
        if bool(msg.stream) or msg.raw_content is None:
            return False
        if len(msg.raw_content) == 0 or len(msg.raw_content) > MAX_BODY_REPLACE_BYTES:
            return False
        if is_binary_content_type(orig_content_type) or is_binary_content_type(_normalize_ct(msg.headers)):
            return False
        decoded, _raw_len, _enc, was_trunc = _safe_decode_body(msg, max_bytes=MAX_BODY_REPLACE_BYTES)
        if was_trunc or not decoded or len(decoded) > MAX_BODY_REPLACE_BYTES or _is_strict_binary(decoded):
            return False
        try:
            current_text = decoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError:
            return False

        any_changed = False
        for act in body_actions:
            next_text, step_changed = apply_body_replace_text(
                current_text,
                match=act.match,
                replace=act.replace,
                is_regex=act.is_regex,
                replace_all=act.replace_all,
                max_output_bytes=MAX_BODY_REPLACE_BYTES,
            )
            if step_changed:
                current_text = next_text
                any_changed = True
        if not any_changed:
            return False
        new_bytes = current_text.encode("utf-8")
        if len(new_bytes) > MAX_BODY_REPLACE_BYTES:
            return False
        self._apply_body_edit(msg, new_bytes)
        return True

    def _apply_modify_request_body_if_matched(self, flow: http.HTTPFlow) -> bool:
        if flow.metadata.get("glass_modify_req_body_applied") or self.rewrite_rules is None:
            return False
        flow.metadata["glass_modify_req_body_applied"] = True
        rules: list[ModifyRule] = flow.metadata.get("glass_modify_req_rules") or []
        if not rules:
            return False
        body_actions = [
            act for rule in rules for act in rule.actions if act.scope == "request" and act.type == "body_replace"
        ]
        orig_ct = flow.metadata.get("glass_orig_req_ct", _normalize_ct(flow.request.headers))
        if self._apply_modify_body_actions(flow.request, body_actions, orig_content_type=orig_ct):
            self._add_tag(flow, "rewritten")
            return True
        return False

    def _match_response_modify_rules(self, flow: http.HTTPFlow) -> list[ModifyRule]:
        if self.rewrite_rules is None:
            return []
        host = flow.request.pretty_host or flow.request.host
        cur_ctx = (flow.request.method, flow.request.pretty_url, host, flow.request.path)
        orig_ctx = flow.metadata.get("glass_orig_request_match")
        contexts = (orig_ctx, cur_ctx) if (orig_ctx and orig_ctx != cur_ctx) else (cur_ctx,)
        return self.rewrite_rules.match_modify_rules_any(scope="response", contexts=contexts)

    def _apply_response_header_rules(self, flow: http.HTTPFlow) -> bool:
        if (
            flow.metadata.get("glass_res_header_rules_applied")
            or flow.metadata.get("glass_internal")
            or self.rewrite_rules is None
        ):
            return False
        res = flow.response
        if res is None:
            return False
        is_ws_upgrade = flow.websocket is not None or (
            res.status_code == 101 and "websocket" in res.headers.get("upgrade", "").lower()
        )
        if is_ws_upgrade:
            return False
        flow.metadata["glass_res_header_rules_applied"] = True

        # Capture original media type & status BEFORE any mutation so SSE/binary safety checks
        # and bodyless<->normal status framing normalization work even when recording is paused.
        orig_ct = _normalize_ct(res.headers)
        flow.metadata["glass_orig_res_ct"] = orig_ct
        if _is_sse_content_type(orig_ct):
            flow.metadata["glass_orig_is_sse"] = True
        orig_status = res.status_code

        changed = False
        host = flow.request.pretty_host or flow.request.host
        disable_cache = bool(flow.metadata.get("glass_no_cache_matched")) or self.rewrite_rules.should_disable_cache(
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=host,
            path=flow.request.path,
        )
        if disable_cache:
            for hdr in NO_CACHE_RESPONSE_REMOVE_HEADERS:
                res.headers.pop(hdr, None)
            res.headers["Cache-Control"] = "no-store, no-cache, must-revalidate"
            self._add_tag(flow, "no-cache")
            changed = True

        res_rules = self._match_response_modify_rules(flow)
        flow.metadata["glass_modify_res_rules"] = res_rules
        status_overridden = False
        if res_rules:
            rw_changed = False
            for rule in res_rules:
                for act in rule.actions:
                    if act.scope != "response" or act.type == "body_replace":
                        continue
                    if act.type == "header_set":
                        res.headers[act.name] = act.value
                        rw_changed = True
                    elif act.type == "header_remove":
                        if act.name in res.headers:
                            del res.headers[act.name]
                            rw_changed = True
                    elif act.type == "status_set":
                        if not (200 <= act.status_code <= 599):
                            continue
                        res.status_code = act.status_code
                        res.reason = mitm_status_codes.RESPONSES.get(act.status_code, "")
                        status_overridden = True
                        rw_changed = True
            if rw_changed:
                self._add_tag(flow, "rewritten")
                changed = True

        client_method = str(flow.metadata.get("glass_client_method") or flow.request.method)
        if status_overridden:
            final_status = res.status_code
            if _is_bodyless_status(final_status):
                flow.metadata["glass_strip_response_body"] = True
                res.stream = False
                _strip_bodyless_response(
                    res,
                    request_method=client_method,
                    strip_304_content_length=True,
                )
            elif _is_bodyless_status(orig_status):
                # Transitioning from bodyless (e.g. 304 carrying representation Content-Length: 6 MiB)
                # to a normal status (e.g. 200): clear stale framing/encoding headers so the client
                # does not hang waiting for bytes the upstream never sent.
                flow.metadata["glass_bodyless_to_normal"] = True
                res.headers.pop("content-length", None)
                res.headers.pop("transfer-encoding", None)
                res.headers.pop("content-encoding", None)
                if client_method.upper() != "HEAD":
                    res.headers["Content-Length"] = "0"
        return changed

    def _apply_response_body_rules(self, flow: http.HTTPFlow) -> bool:
        if (
            flow.metadata.get("glass_res_body_rules_applied")
            or flow.metadata.get("glass_internal")
            or self.rewrite_rules is None
        ):
            return False
        res = flow.response
        if res is None:
            return False
        client_method = str(flow.metadata.get("glass_client_method") or flow.request.method)
        is_ws_upgrade = flow.websocket is not None or (
            res.status_code == 101 and "websocket" in res.headers.get("upgrade", "").lower()
        )
        if flow.metadata.get("glass_strip_response_body"):
            _strip_bodyless_response(
                res,
                request_method=client_method,
                strip_304_content_length=True,
            )
            flow.metadata["glass_res_body_rules_applied"] = True
            return False
        if flow.metadata.get("glass_bodyless_to_normal") and not res.raw_content:
            res.raw_content = b""
            res.headers.pop("transfer-encoding", None)
            if client_method.upper() != "HEAD":
                res.headers["Content-Length"] = "0"
        if is_ws_upgrade or flow.metadata.get("glass_is_sse") or flow.metadata.get("glass_orig_is_sse"):
            return False
        if _is_bodyless_status(res.status_code) or client_method.upper() == "HEAD":
            return False
        flow.metadata["glass_res_body_rules_applied"] = True
        rules: list[ModifyRule] = flow.metadata.get("glass_modify_res_rules") or []
        if not rules:
            return False
        body_actions = [
            act for rule in rules for act in rule.actions if act.scope == "response" and act.type == "body_replace"
        ]
        orig_ct = flow.metadata.get("glass_orig_res_ct", _normalize_ct(res.headers))
        if self._apply_modify_body_actions(res, body_actions, orig_content_type=orig_ct):
            self._add_tag(flow, "rewritten")
            return True
        return False

    async def _try_apply_map_local(self, flow: http.HTTPFlow) -> bool:
        if self.rewrite_rules is None or flow.response is not None:
            return False
        host = flow.request.pretty_host or flow.request.host
        ml_rule = self.rewrite_rules.match_map_local(
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=host,
            path=flow.request.path,
        )
        if ml_rule is None:
            return False
        # Frame the synthesized response according to the method the CLIENT originally sent
        # (e.g. if a Request Breakpoint changed GET <-> HEAD before Map Local matched).
        client_method = str(flow.metadata.get("glass_client_method") or flow.request.method)
        status_code, body_bytes, hdrs = await asyncio.to_thread(
            self.rewrite_rules.build_map_local_response,
            ml_rule,
            request_method=client_method,
            keep_head_body_for_encoding=True,
        )
        resp_headers = http.Headers(
            [(k.encode("latin-1", errors="replace"), v.encode("latin-1", errors="replace")) for k, v in hdrs]
        )
        # Map Local always synthesizes a complete buffered response; strip any user-supplied
        # Transfer-Encoding header so H1 encoders never emit mismatched chunk terminators.
        resp_headers.pop("transfer-encoding", None)
        resp = http.Response.make(status_code, body_bytes, resp_headers)
        _strip_bodyless_response(resp, request_method=client_method)
        flow.response = resp
        self._add_tag(flow, "map_local")
        if getattr(ml_rule, "ephemeral", False) and getattr(ml_rule, "source", "") == "agent":
            self._add_tag(flow, "agent")
        return True

    def _apply_map_remote_if_matched(self, flow: http.HTTPFlow) -> bool:
        if flow.metadata.get("glass_map_remote_applied") or self.rewrite_rules is None:
            return False
        host = flow.request.pretty_host or flow.request.host
        mr_rule = self.rewrite_rules.match_map_remote(
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=host,
            path=flow.request.path,
        )
        if mr_rule is None:
            return False
        old_host_hdr = flow.request.host_header or flow.request.headers.get("host")
        new_url = compute_remote_target_url(mr_rule, flow.request.pretty_url)
        flow.request.url = new_url
        if mr_rule.preserve_host_header and old_host_hdr:
            flow.request.host_header = old_host_hdr
        flow.metadata["glass_map_remote_applied"] = True
        self._add_tag(flow, "map_remote")
        if getattr(mr_rule, "ephemeral", False) and getattr(mr_rule, "source", "") == "agent":
            self._add_tag(flow, "agent")
        return True

    def _forbid_if_control_target(self, flow: http.HTTPFlow) -> bool:
        if self._is_blocked_control_target(flow.request.host, flow.request.port):
            flow.metadata["glass_ignored"] = True
            flow.metadata["glass_internal"] = True
            flow.response = http.Response.make(
                403,
                b"Access to GlassProxy local control plane via proxy is forbidden",
                {"Content-Type": "text/plain; charset=utf-8"},
            )
            return True
        return False

    async def _run_request_breakpoint(self, flow: http.HTTPFlow, bp_rule: Any, *, streamed_headers_only: bool) -> bool:
        """Pause a request at a breakpoint. Returns `True` if flow was aborted (caller should stop)."""
        self._add_tag(flow, "breakpoint")
        host = flow.request.pretty_host or flow.request.host
        if streamed_headers_only:
            decoded = b""
            is_bin = False
            was_trunc = True
        else:
            decoded, _, _, was_trunc = _safe_decode_body(flow.request)
            is_bin = _is_strict_binary(decoded)
        seq_id = self._get_or_alloc_seq(flow.id)
        entry = self.breakpoints.register_paused(
            flow_id=flow.id,
            seq_id=seq_id,
            phase="request",
            rule=bp_rule,
            method=flow.request.method,
            url=flow.request.pretty_url,
            host=host,
            path=flow.request.path,
            status_code=None,
            reason=None,
            headers=_extract_headers(flow.request.headers, strip_proxy_auth=True),
            body_text="" if (is_bin or streamed_headers_only) else decoded.decode("utf-8", errors="replace"),
            body_is_binary=is_bin,
            body_is_truncated=was_trunc,
            body_base64=base64.b64encode(decoded).decode("ascii") if (is_bin and not streamed_headers_only) else None,
            content_type=_normalize_ct(flow.request.headers),
        )
        flow.metadata["glass_req_breakpoint_handled"] = True
        try:
            if self._is_flow_active_session(flow):
                rec = self._build_record(flow, state="paused", is_req_streamed=streamed_headers_only)
                self._emit_flow(rec)
            await self.ws_hub.broadcast_immediate({"type": "breakpoint.paused", "item": entry.to_summary()})
            await entry.event.wait()
        finally:
            self.breakpoints.unregister_paused(flow.id, entry=entry)

        decision = entry.decision or {"action": "resume", "modifications": None}
        action = decision.get("action", "resume")
        await self.ws_hub.broadcast_immediate(
            {
                "type": "breakpoint.resumed",
                "pause_id": entry.pause_id,
                "flow_id": flow.id,
                "phase": "request",
                "action": action,
            }
        )
        if action == "abort":
            # Let mitmproxy's `error()` hook emit the terminal error record and clean up `_flow_seq`
            # exactly once so the same flow never allocates a second seq_id.
            flow.metadata["glass_aborted_reason"] = "Aborted at request breakpoint"
            flow.kill()
            return True

        mods = decision.get("modifications")
        if isinstance(mods, dict) and mods:
            if self._apply_request_modifications(flow, mods):
                self._add_tag(flow, "modified")
                self._forbid_if_control_target(flow)
        return False

    async def requestheaders(self, flow: http.HTTPFlow) -> None:
        flow.metadata.setdefault("glass_client_method", flow.request.method)
        if self._forbid_if_control_target(flow):
            return

        if (flow.request.scheme or "").lower() == "http" and (
            (flow.request.pretty_host or flow.request.host or "").lower().strip() in ONBOARDING_HOSTS
        ):
            flow.metadata["glass_ignored"] = True
            flow.metadata["glass_internal"] = True
            return

        # 1. No Caching (request) -> Rewrite (request headers/query) -> Map Remote
        #    Executed BEFORE any streaming begins so even >5 MiB fixed or chunked uploads
        #    receive modified headers/query and are dispatched solely to the rewritten target.
        self._apply_no_caching_request_if_matched(flow)
        if self._apply_modify_request_headers_if_matched(flow):
            if self._forbid_if_control_target(flow):
                return
        if self._apply_map_remote_if_matched(flow):
            if self._forbid_if_control_target(flow):
                return

        if not self.recording:
            flow.metadata["glass_ignored"] = True
        else:
            flow.metadata["glass_session_id"] = self.session_id

        host = flow.request.pretty_host or flow.request.host
        ml_rule = (
            self.rewrite_rules.match_map_local(
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            )
            if self.rewrite_rules is not None
            else None
        )
        bp_rule = (
            self.breakpoints.match_rule(
                phase="request",
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            )
            if (self.breakpoints is not None and ml_rule is None)
            else None
        )

        # 2. Prevent >5 MiB fixed-length or chunked uploads matching Map Local or Request Breakpoint
        #    from streaming directly to the original upstream before short-circuiting/pausing.
        if ml_rule is not None:
            # Map Local short-circuits before Breakpoint: buffer locally (up to 25 MiB cap) so zero bytes reach upstream.
            flow.request.stream = False
            flow.metadata["glass_no_request_stream"] = True
        elif bp_rule is not None and flow.request.stream:
            # Known >5 MiB upload with a matching Request Breakpoint: pause right here BEFORE
            # `start_request_stream()` opens any upstream connection.
            if self._is_flow_active_session(flow):
                rec = self._build_record(flow, state="pending", is_req_streamed=True)
                self._emit_flow(rec)
            aborted = await self._run_request_breakpoint(flow, bp_rule, streamed_headers_only=True)
            if aborted or flow.response is not None:
                return
            # If user didn't abort, re-check Map Local after potential URL modification:
            host = flow.request.pretty_host or flow.request.host
            if self.rewrite_rules is not None and self.rewrite_rules.match_map_local(
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            ) is not None:
                flow.request.stream = False
                flow.metadata["glass_no_request_stream"] = True
        elif bp_rule is not None:
            # Buffer the request body locally across all incoming chunks (up to 25 MiB cap) so
            # mitmproxy never falls back to upstream streaming mid-upload.
            flow.request.stream = False
            flow.metadata["glass_no_request_stream"] = True

        if not self._is_flow_active_session(flow):
            return
        is_req_streamed = bool(flow.request.stream)
        rec = self._build_record(flow, state="pending", is_req_streamed=is_req_streamed)
        self._emit_flow(rec)

    async def request(self, flow: http.HTTPFlow) -> None:
        if flow.response is not None and (flow.metadata.get("glass_ignored") or flow.metadata.get("glass_internal")):
            return
        if self._maybe_serve_onboarding(flow):
            return

        # 1. No Caching (fallback) -> Rewrite (request headers/query fallback + body_replace) -> Map Remote (fallback)
        self._apply_no_caching_request_if_matched(flow)
        if self._apply_modify_request_headers_if_matched(flow):
            if self._forbid_if_control_target(flow):
                return
        self._apply_modify_request_body_if_matched(flow)
        if self._apply_map_remote_if_matched(flow):
            if self._forbid_if_control_target(flow):
                return

        host = flow.request.pretty_host or flow.request.host

        # Tag if matched by Host/DNS Mapping
        if self.host_mapping is not None and self.host_mapping.match(host, flow.request.port) is not None:
            self._add_tag(flow, "host_mapped")

        # 1.5 Network Throttling / Offline / Chaos injection (per-flow non-blocking async)
        if self.network_profile is not None and flow.response is None:
            drop_reason = self.network_profile.should_drop_offline_or_loss()
            if drop_reason is not None:
                self._add_tag(flow, "throttled")
                flow.metadata["glass_aborted_reason"] = drop_reason
                flow.kill()
                return

            chaos = self.network_profile.match_chaos(
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            )
            if chaos is not None:
                self._add_tag(flow, "chaos")
                if chaos.action == "delay":
                    if chaos.delay_ms > 0:
                        await asyncio.sleep(chaos.delay_ms / 1000.0)
                elif chaos.action == "status":
                    body_b = chaos.body_text.encode("utf-8", errors="replace")
                    flow.response = http.Response.make(
                        chaos.status_code,
                        body_b,
                        {
                            "Content-Type": "application/json; charset=utf-8",
                            "X-GlassProxy-Chaos": chaos.name,
                        },
                    )
                elif chaos.action == "reset":
                    flow.metadata["glass_aborted_reason"] = f"Chaos reset ({chaos.name})"
                    flow.kill()
                    return
                elif chaos.action == "timeout":
                    if chaos.delay_ms > 0:
                        await asyncio.sleep(min(chaos.delay_ms, 30000) / 1000.0)
                    flow.metadata["glass_aborted_reason"] = f"Chaos timeout ({chaos.name})"
                    flow.kill()
                    return

            if flow.response is None:
                req_len = len(flow.request.raw_content or b"")
                delay_s = self.network_profile.compute_request_delay_s(req_len)
                if delay_s > 0:
                    self._add_tag(flow, "throttled")
                    await asyncio.sleep(delay_s)

        # 2. Map Local (short-circuit response with local file or inline payload before Request Breakpoint)
        await self._try_apply_map_local(flow)

        # 3. Request Breakpoint (per-flow async pause; skipped if Map Local or Chaos already short-circuited)
        is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
        if (
            self.breakpoints is not None
            and flow.response is None
            and not is_req_streamed
            and not flow.metadata.get("glass_req_breakpoint_handled")
        ):
            bp_rule = self.breakpoints.match_rule(
                phase="request",
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            )
            if bp_rule is not None:
                prev_method, prev_url = flow.request.method, flow.request.pretty_url
                aborted = await self._run_request_breakpoint(flow, bp_rule, streamed_headers_only=False)
                if aborted or (flow.response is not None and flow.metadata.get("glass_ignored")):
                    return
                # Consistent with >5 MiB streamed breakpoint path: if the user edited the URL or method
                # at the breakpoint, re-check Map Local against the updated target.
                if flow.response is None and (
                    flow.request.method != prev_method or flow.request.pretty_url != prev_url
                ):
                    await self._try_apply_map_local(flow)
                host = flow.request.pretty_host or flow.request.host

        # Re-check session membership AFTER all awaits so cleared-session flows never write into the new session!
        if not self._is_flow_active_session(flow):
            self._claim_server_conn_reused(flow)
            return

        is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
        rec = self._build_record(flow, state="pending", is_req_streamed=is_req_streamed)
        self._emit_flow(rec)

        if is_req_streamed:
            self.writer.enqueue_upsert_body(
                session_id=self.session_id,
                seq_id=rec["seq_id"],
                flow_id=flow.id,
                side="request",
                encoding=flow.request.headers.get("content-encoding"),
                content_type=rec["req_content_type"],
                decoded_bytes=b"",
                raw_size_bytes=rec["req_size_bytes"],
                is_truncated=True,
            )
        else:
            decoded, raw_len, encoding, was_trunc = _safe_decode_body(flow.request)
            if raw_len > 0:
                self.writer.enqueue_upsert_body(
                    session_id=self.session_id,
                    seq_id=rec["seq_id"],
                    flow_id=flow.id,
                    side="request",
                    encoding=encoding,
                    content_type=rec["req_content_type"],
                    decoded_bytes=decoded,
                    raw_size_bytes=raw_len,
                    is_truncated=was_trunc,
                )

    def responseheaders(self, flow: http.HTTPFlow) -> None:
        # Claim server_conn ownership at TTFB (responseheaders) rather than waiting for full body
        # download so concurrent H2 streams don't invert handshake attribution when a smaller stream finishes first.
        self._claim_server_conn_reused(flow)
        # Apply No Caching & Rewrite(response) header/status rules before streaming begins
        # (independent of recording toggle; internal control/onboarding responses are skipped).
        self._apply_response_header_rules(flow)
        res = flow.response
        if flow.metadata.get("glass_ignored") or flow.metadata.get("glass_session_id") != self.session_id:
            if (
                res is not None
                and not flow.metadata.get("glass_strip_response_body")
                and (_is_sse_content_type(_normalize_ct(res.headers)) or bool(flow.metadata.get("glass_orig_is_sse")))
                and not res.stream
            ):
                res.stream = True
            return
        if res is None:
            return

        ct = _normalize_ct(res.headers)
        if (_is_sse_content_type(ct) or bool(flow.metadata.get("glass_orig_is_sse"))) and not flow.metadata.get("glass_strip_response_body"):
            flow.metadata["glass_is_sse"] = True
            parser = SSEParser()
            enc = (res.headers.get("content-encoding") or "").lower().strip()
            decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS) if enc == "gzip" else None
            sse_state: dict[str, Any] = {
                "parser": parser,
                "decompressor": decompressor,
                "bytes": 0,
                "closed": False,
            }
            self._sse_states[flow.id] = sse_state

            is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
            rec = self._build_record(
                flow,
                state="streaming",
                protocol="sse",
                res_size_bytes=0,
                is_req_streamed=is_req_streamed,
                is_res_streamed=False,
            )
            self._emit_flow(rec)

            def _sse_stream_cb(chunk: bytes) -> bytes:
                self._handle_sse_chunk(flow, sse_state, chunk)
                return chunk

            res.stream = _sse_stream_cb
            return

        if res.stream:
            is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
            rec = self._build_record(
                flow,
                state="streaming",
                is_req_streamed=is_req_streamed,
                is_res_streamed=True,
            )
            self._emit_flow(rec)

    def _handle_sse_chunk(self, flow: http.HTTPFlow, sse_state: dict[str, Any], chunk: bytes) -> None:
        if flow.metadata.get("glass_session_id") != self.session_id:
            return
        parser: SSEParser = sse_state["parser"]
        decompressor = sse_state["decompressor"]

        if chunk == b"":
            if sse_state["closed"]:
                return
            sse_state["closed"] = True
            tail = b""
            if decompressor is not None:
                try:
                    tail = decompressor.flush()
                except zlib.error:
                    tail = b""
            events = parser.feed(tail) if tail else []
            events.extend(parser.flush())
            self._record_sse_events(flow, events)
            ended_ms = int(time.time() * 1000)
            is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
            rec = self._build_record(
                flow,
                state="completed",
                protocol="sse",
                ended_at_ms=ended_ms,
                res_size_bytes=sse_state["bytes"],
                is_req_streamed=is_req_streamed,
                is_res_streamed=False,
            )
            self._emit_flow(rec)
            self._cleanup_flow_state(flow.id)
            return

        sse_state["bytes"] += len(chunk)
        decoded_chunk = chunk
        if decompressor is not None:
            try:
                decoded_chunk = decompressor.decompress(chunk)
            except zlib.error:
                decoded_chunk = chunk

        events = parser.feed(decoded_chunk)
        if events:
            self._record_sse_events(flow, events)
            is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
            rec = self._build_record(
                flow,
                state="streaming",
                protocol="sse",
                res_size_bytes=sse_state["bytes"],
                is_req_streamed=is_req_streamed,
                is_res_streamed=False,
            )
            self._emit_flow(rec)

    def _record_sse_events(self, flow: http.HTTPFlow, events: list[Any]) -> None:
        now_ms = int(time.time() * 1000)
        for evt in events:
            seq = self._flow_event_seq.get(flow.id, 0) + 1
            self._flow_event_seq[flow.id] = seq
            data_bytes = evt.data.encode("utf-8", errors="replace")
            self.writer.enqueue_insert_event(
                session_id=self.session_id,
                flow_id=flow.id,
                seq=seq,
                kind="sse",
                direction="in",
                timestamp_ms=now_ms,
                payload_bytes=data_bytes,
                content_type="text/plain",
                sse_event=evt.event,
                sse_id=evt.event_id,
                sse_retry=evt.retry,
            )
            self.ws_hub.publish_flow_event(
                flow.id,
                {
                    "flow_id": flow.id,
                    "seq": seq,
                    "kind": "sse",
                    "direction": "in",
                    "timestamp_ms": now_ms,
                    "sse_event": evt.event,
                    "sse_id": evt.event_id,
                    "sse_retry": evt.retry,
                    "ws_opcode": None,
                    "size_bytes": len(data_bytes),
                    "is_binary": False,
                    "is_preview": len(evt.data) > PREVIEW_CHAR_LIMIT or len(data_bytes) > 65536,
                    "payload_text": evt.data[:PREVIEW_CHAR_LIMIT],
                },
            )

    async def response(self, flow: http.HTTPFlow) -> None:
        res = flow.response
        if res is None:
            return
        if flow.metadata.get("glass_internal"):
            return

        # SSE streams are finalized via stream callback; ensure cleanup if EOF chunk wasn't delivered
        if flow.metadata.get("glass_is_sse"):
            if not self._is_flow_active_session(flow):
                return
            sse_state = self._sse_states.get(flow.id)
            if sse_state is not None and not sse_state["closed"]:
                self._handle_sse_chunk(flow, sse_state, b"")
            return

        # No Caching (response fallback) -> Rewrite (response headers/status fallback + body_replace)
        self._apply_response_header_rules(flow)
        self._apply_response_body_rules(flow)

        is_ws_upgrade = flow.websocket is not None or (
            res.status_code == 101 and "websocket" in res.headers.get("upgrade", "").lower()
        )
        is_res_streamed = bool(res.stream) or res.raw_content is None

        # Downlink bandwidth pacing (non-blocking async sleep)
        if self.network_profile is not None and not is_ws_upgrade:
            res_len = len(res.raw_content or b"") if not is_res_streamed else 0
            down_delay = self.network_profile.compute_response_delay_s(res_len)
            if down_delay > 0:
                self._add_tag(flow, "throttled")
                await asyncio.sleep(down_delay)

        # Response Breakpoint (skip SSE / WS / >5MB streamed bodies)
        if self.breakpoints is not None and not is_ws_upgrade and not is_res_streamed:
            host = flow.request.pretty_host or flow.request.host
            bp_rule = self.breakpoints.match_rule(
                phase="response",
                method=flow.request.method,
                url=flow.request.pretty_url,
                host=host,
                path=flow.request.path,
            )
            if bp_rule is not None:
                self._add_tag(flow, "breakpoint")
                decoded, _, _, was_trunc = _safe_decode_body(res)
                is_bin = _is_strict_binary(decoded)
                seq_id = self._get_or_alloc_seq(flow.id)
                entry = self.breakpoints.register_paused(
                    flow_id=flow.id,
                    seq_id=seq_id,
                    phase="response",
                    rule=bp_rule,
                    method=flow.request.method,
                    url=flow.request.pretty_url,
                    host=host,
                    path=flow.request.path,
                    status_code=res.status_code,
                    reason=res.reason,
                    headers=_extract_headers(res.headers),
                    body_text="" if is_bin else decoded.decode("utf-8", errors="replace"),
                    body_is_binary=is_bin,
                    body_is_truncated=was_trunc,
                    body_base64=base64.b64encode(decoded).decode("ascii") if is_bin else None,
                    content_type=_normalize_ct(res.headers),
                )
                try:
                    if self._is_flow_active_session(flow):
                        rec = self._build_record(flow, state="paused")
                        self._emit_flow(rec)
                    await self.ws_hub.broadcast_immediate({"type": "breakpoint.paused", "item": entry.to_summary()})
                    await entry.event.wait()
                finally:
                    self.breakpoints.unregister_paused(flow.id, entry=entry)

                decision = entry.decision or {"action": "resume", "modifications": None}
                action = decision.get("action", "resume")
                await self.ws_hub.broadcast_immediate(
                    {
                        "type": "breakpoint.resumed",
                        "pause_id": entry.pause_id,
                        "flow_id": flow.id,
                        "phase": "response",
                        "action": action,
                    }
                )
                if action == "abort":
                    flow.metadata["glass_aborted_reason"] = "Aborted at response breakpoint"
                    flow.metadata["glass_terminal_emitted"] = True
                    flow.kill()
                    if self._is_flow_active_session(flow):
                        rec = self._build_record(
                            flow,
                            state="error",
                            ended_at_ms=int(time.time() * 1000),
                            error_message="Aborted at response breakpoint",
                        )
                        self._emit_flow(rec)
                        self._cleanup_flow_state(flow.id)
                    return

                mods = decision.get("modifications")
                if isinstance(mods, dict) and mods:
                    if self._apply_response_modifications(flow, mods):
                        self._add_tag(flow, "modified")

        # Re-check session membership AFTER breakpoint wait so cleared sessions never leak into the new session!
        if not self._is_flow_active_session(flow):
            self._claim_server_conn_reused(flow)
            return

        is_req_streamed = bool(flow.request.stream) or flow.request.raw_content is None
        is_res_streamed = bool(res.stream) or res.raw_content is None

        ended_ms = int((res.timestamp_end or time.time()) * 1000) if not is_ws_upgrade else None
        state = "streaming" if is_ws_upgrade else "completed"
        proto = ("wss" if flow.request.scheme == "https" else "ws") if is_ws_upgrade else None

        rec = self._build_record(
            flow,
            state=state,
            protocol=proto,
            ended_at_ms=ended_ms,
            is_req_streamed=is_req_streamed,
            is_res_streamed=is_res_streamed,
        )
        self._emit_flow(rec)

        if is_res_streamed:
            self.writer.enqueue_upsert_body(
                session_id=self.session_id,
                seq_id=rec["seq_id"],
                flow_id=flow.id,
                side="response",
                encoding=res.headers.get("content-encoding"),
                content_type=rec["res_content_type"],
                decoded_bytes=b"",
                raw_size_bytes=rec["res_size_bytes"],
                is_truncated=True,
            )
        else:
            decoded, raw_len, encoding, was_trunc = _safe_decode_body(res)
            self.writer.enqueue_upsert_body(
                session_id=self.session_id,
                seq_id=rec["seq_id"],
                flow_id=flow.id,
                side="response",
                encoding=encoding,
                content_type=rec["res_content_type"],
                decoded_bytes=decoded,
                raw_size_bytes=raw_len,
                is_truncated=was_trunc,
            )
        if not is_ws_upgrade:
            self._cleanup_flow_state(flow.id)

    def error(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("glass_terminal_emitted") or not self._is_flow_active_session(flow):
            self._cleanup_flow_state(flow.id)
            return
        flow.metadata["glass_terminal_emitted"] = True
        err_msg = flow.metadata.get("glass_aborted_reason") or (
            flow.error.msg if flow.error else "Unknown proxy error"
        )
        tls_cat = _classify_tls_error(err_msg)
        ended_ms = int(time.time() * 1000)
        rec = self._build_record(
            flow,
            state="error",
            ended_at_ms=ended_ms,
            tls_error_category=tls_cat,
            error_message=err_msg,
        )
        self._emit_flow(rec)
        self._cleanup_flow_state(flow.id)

    # --- WebSocket lifecycle hooks ---

    def websocket_start(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("glass_ignored") or flow.metadata.get("glass_session_id") != self.session_id:
            return
        self._active_ws_flows[flow.id] = flow
        proto = "wss" if flow.request.scheme == "https" else "ws"
        rec = self._build_record(flow, state="streaming", protocol=proto)
        self._emit_flow(rec)

    def websocket_message(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("glass_ignored") or flow.metadata.get("glass_session_id") != self.session_id:
            return
        ws = flow.websocket
        if ws is None or not ws.messages:
            return

        msg = ws.messages[-1]
        seq = self._flow_event_seq.get(flow.id, 0) + 1
        self._flow_event_seq[flow.id] = seq
        direction = "out" if msg.from_client else "in"
        ts_ms = int((msg.timestamp or time.time()) * 1000)
        opcode = "text" if msg.is_text else "binary"
        raw = msg.content if isinstance(msg.content, bytes) else bytes(msg.content)

        detected_encoding: str | None = None
        preview_override: str | None = None
        if msg.is_text:
            preview = raw[: PREVIEW_CHAR_LIMIT * 2].decode("utf-8", errors="replace")[:PREVIEW_CHAR_LIMIT]
            is_preview = len(raw) > PREVIEW_CHAR_LIMIT
        else:
            auto_decoded = try_auto_decode_ws_frame(raw)
            if auto_decoded is not None:
                detected_encoding = auto_decoded.encoding
                preview = auto_decoded.text[:PREVIEW_CHAR_LIMIT]
                preview_override = preview
                is_preview = len(raw) > 65536 or len(auto_decoded.text) >= PREVIEW_CHAR_LIMIT
            else:
                preview = f"<{len(raw)} bytes binary>" if len(raw) > 0 else ""
                is_preview = len(raw) > 0

        self.writer.enqueue_insert_event(
            session_id=self.session_id,
            flow_id=flow.id,
            seq=seq,
            kind="ws",
            direction=direction,
            timestamp_ms=ts_ms,
            payload_bytes=raw,
            content_type="text/plain" if msg.is_text else "application/octet-stream",
            ws_opcode=opcode,
            preview_text=preview_override,
            auto_decode_preview=False,
        )
        self.ws_hub.publish_flow_event(
            flow.id,
            {
                "flow_id": flow.id,
                "seq": seq,
                "kind": "ws",
                "direction": direction,
                "timestamp_ms": ts_ms,
                "sse_event": None,
                "sse_id": None,
                "sse_retry": None,
                "ws_opcode": opcode,
                "size_bytes": len(raw),
                "is_binary": not msg.is_text,
                "is_preview": is_preview,
                "detected_encoding": detected_encoding,
                "payload_text": preview,
            },
        )
        proto = "wss" if flow.request.scheme == "https" else "ws"
        rec = self._build_record(flow, state="streaming", protocol=proto)
        self._emit_flow(rec)
        # Prevent mitmproxy's in-memory WebSocket message list from growing without bound
        if len(ws.messages) > 2:
            del ws.messages[:-1]

    def websocket_end(self, flow: http.HTTPFlow) -> None:
        if flow.metadata.get("glass_ignored") or flow.metadata.get("glass_session_id") != self.session_id:
            self._cleanup_flow_state(flow.id)
            return
        proto = "wss" if flow.request.scheme == "https" else "ws"
        ended_ms = int(time.time() * 1000)
        rec = self._build_record(flow, state="completed", protocol=proto, ended_at_ms=ended_ms)
        self._emit_flow(rec)
        self._cleanup_flow_state(flow.id)

    # --- Non-HTTP/TLS/QUIC protocol protection (prevent SSH/DB/gQUIC/DNS breakage) ---

    def next_layer(self, data: layer.NextLayer) -> None:
        transport = getattr(data.context.client, "transport_protocol", "tcp")

        if transport == "udp":
            # 1. Preserve mitmproxy's built-in DNSLayer for:
            #    (a) WireGuard's built-in DNS resolver (10.0.0.53:53), AND
            #    (b) UDP:53 queries whose QNAME matches `ssl_rules` (so `StripDnsHttpsRecords` strips ECH
            #        for domains the user actively decrypts, even via external DNS such as 8.8.8.8:53).
            #    All other UDP:53/5353 (e.g. non-decrypted domains over Surge Fake-IP DNS 198.18.0.2:53
            #    or external DNS) pass through raw via `UDPLayer(ignore=True)` untouched.
            if isinstance(data.layer, layers.DNSLayer):
                proxy_mode = getattr(data.context.client, "proxy_mode", None)
                server_addr = data.context.server.address
                is_wireguard_builtin_dns = (
                    isinstance(proxy_mode, mode_specs.WireGuardMode)
                    and server_addr is not None
                    and len(server_addr) >= 2
                    and str(server_addr[0]) == "10.0.0.53"
                    and int(server_addr[1]) == 53
                )
                if not is_wireguard_builtin_dns:
                    keep_for_ech = False
                    if (
                        self.ssl_rules is not None
                        and server_addr is not None
                        and len(server_addr) >= 2
                        and int(server_addr[1]) == 53
                    ):
                        qname = _extract_dns_query_name(data.data_client())
                        if qname and self.ssl_rules.should_decrypt(qname, 443):
                            keep_for_ech = True
                    if not keep_for_ech:
                        _replace_next_layer(data, layers.UDPLayer(data.context, ignore=True))
                return

            # 2. Protect non-IETF-QUIC (e.g. WeChat gQUIC Q043), 1-RTT short-header QUIC, STUN/WebRTC,
            #    and unsupported QUIC versions on UDP:443/80 via cheap O(1) header checks before
            #    ClientQuicLayer runs (invalid encrypted payloads fall back inside the QUIC guard).
            if isinstance(data.layer, (quic_layer.ServerQuicLayer, quic_layer.ClientQuicLayer)):
                datagrams = [
                    ev.data
                    for ev in data.events
                    if isinstance(ev, proxy_events.DataReceived) and ev.connection == data.context.client
                ]
                if not _has_supported_quic_initial_header(datagrams):
                    _replace_next_layer(data, layers.UDPLayer(data.context, ignore=True))
                return

            # 3. Avoid buffering generic raw UDP flows in RAM (GlassProxy never renders raw UDP flows).
            if isinstance(data.layer, layers.UDPLayer) and data.layer.flow is not None:
                _replace_next_layer(data, layers.UDPLayer(data.context, ignore=True))
            return

        if transport != "tcp":
            return

        server_addr = data.context.server.address
        if server_addr and len(server_addr) >= 2:
            port = int(server_addr[1])
            if port in RAW_TCP_PASSTHROUGH_PORTS and (
                isinstance(
                    data.layer,
                    (type(None), layers.ClientTLSLayer, layers.HttpLayer, layers.ServerTLSLayer, layers.DNSLayer),
                )
                or (isinstance(data.layer, layers.TCPLayer) and data.layer.flow is not None)
            ):
                # Use ignore=True so raw passthrough TCP streams (including server-first IMAP/SMTP/SSH)
                # never buffer historical messages in RAM.
                _replace_next_layer(data, layers.TCPLayer(data.context, ignore=True))
                return

        # O(1) fast-path for non-ClientHello 0x16 0x03 streams; full ClientHello parsing happens
        # once inside `ClientTLSLayer.receive_handshake_data` (protected by `_install_mitmproxy_tls_fallback_guard()`).
        if isinstance(data.layer, (layers.ServerTLSLayer, layers.ClientTLSLayer)):
            client_bytes = data.data_client()
            if len(client_bytes) >= 6 and client_bytes[5] != 0x01:
                _replace_next_layer(data, layers.TCPLayer(data.context, ignore=True))

    # --- TLS selective interception (Proxyman-style SSL Proxying) ---

    def tls_clienthello(self, data: tls.ClientHelloData) -> None:
        if self.ssl_rules is None:
            return
        server_addr = data.context.server.address
        fallback_host = str(server_addr[0]) if server_addr else "unknown"
        port = int(server_addr[1]) if server_addr and len(server_addr) > 1 else 443
        host = (data.client_hello.sni or fallback_host).strip()

        if self.ssl_rules.should_decrypt(host, port):
            return

        # Pass-through untouched TCP stream so Apple/Pinning apps never break
        data.ignore_connection = True

        if not self.recording:
            return

        peer = data.context.client.peername
        client_ip = str(peer[0]) if peer else "127.0.0.1"
        alpn_list = data.client_hello.alpn_protocols or []
        alpn: str | None = None
        if alpn_list:
            first_alpn = alpn_list[0]
            alpn = first_alpn.decode("ascii", errors="replace") if isinstance(first_alpn, bytes) else str(first_alpn)

        now_ms = int(time.time() * 1000)
        flow_id = f"tls-pass-{uuid.uuid4().hex[:16]}"
        seq_id = self.writer.alloc_seq_id()
        url = f"https://{host}/" if port == 443 else f"https://{host}:{port}/"

        rec = {
            "seq_id": seq_id,
            "id": flow_id,
            "session_id": self.session_id,
            "protocol": "https",
            "http_version": "TLS",
            "method": "CONNECT",
            "scheme": "https",
            "host": host,
            "port": port,
            "path": "/",
            "url": url,
            "status_code": None,
            "reason": "SSL Pass-through",
            "state": "passthrough",
            "req_content_type": None,
            "res_content_type": None,
            "req_size_bytes": 0,
            "res_size_bytes": 0,
            "started_at_ms": now_ms,
            "ended_at_ms": now_ms,
            "duration_ms": 0,
            "req_headers": [],
            "res_headers": [],
            "client_ip": client_ip,
            "server_ip": fallback_host if fallback_host != host else None,
            "tls_version": "Encrypted (Pass-through)",
            "tls_alpn": alpn,
            "tls_error_category": None,
            "error_message": None,
            "is_req_streamed": False,
            "is_res_streamed": False,
            "event_count": 0,
            "app_name": None,
            "tags": [],
            "timings": None,
        }
        self._emit_flow(rec)

    # --- TLS client failure diagnostic hook ---

    def tls_failed_client(self, data: tls.TlsData) -> None:
        if not self.recording:
            return
        err = data.conn.error or "Client TLS handshake failed"
        sni = data.conn.sni or (data.context.server.address[0] if data.context.server.address else "unknown")
        port = data.context.server.address[1] if data.context.server.address else 443
        peer = data.conn.peername
        client_ip = str(peer[0]) if peer else "127.0.0.1"
        now_ms = int(time.time() * 1000)
        flow_id = f"tls-err-{uuid.uuid4().hex[:16]}"
        seq_id = self.writer.alloc_seq_id()
        tls_cat = _classify_tls_error(err) or "untrusted_ca"

        rec = {
            "seq_id": seq_id,
            "id": flow_id,
            "session_id": self.session_id,
            "protocol": "https",
            "http_version": "TLS",
            "method": "CONNECT",
            "scheme": "https",
            "host": sni,
            "port": port,
            "path": "/",
            "url": f"https://{sni}:{port}/",
            "status_code": None,
            "reason": None,
            "state": "error",
            "req_content_type": None,
            "res_content_type": None,
            "req_size_bytes": 0,
            "res_size_bytes": 0,
            "started_at_ms": now_ms,
            "ended_at_ms": now_ms,
            "duration_ms": 0,
            "req_headers": [],
            "res_headers": [],
            "client_ip": client_ip,
            "server_ip": None,
            "tls_version": data.conn.tls_version,
            "tls_alpn": None,
            "tls_error_category": tls_cat,
            "error_message": err,
            "is_req_streamed": False,
            "is_res_streamed": False,
            "event_count": 0,
            "app_name": None,
            "tags": [],
            "timings": None,
        }
        self._emit_flow(rec)
