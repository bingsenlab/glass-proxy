"""Tests for 5-stage flow timings collection, SQLite migration, and HAR 1.2 timings round-trip."""

from __future__ import annotations

import json
import math
import sqlite3
import time
from pathlib import Path
from typing import Any

import pytest
from mitmproxy import connection as mitm_connection
from mitmproxy import http
from mitmproxy.proxy import server_hooks

from glass_engine.addon import GlassAddon
from glass_engine.har import export_session_to_har, parse_har_archive
from glass_engine.storage import BlobStore, StorageReader, StorageWriter
from glass_engine.storage.schema import init_db


class _CaptureWsHub:
    def __init__(self) -> None:
        self.upserts: list[dict[str, Any]] = []
        self.events: list[tuple[str, dict[str, Any]]] = []

    def publish_flow_upsert(self, summary: dict[str, Any]) -> None:
        self.upserts.append(summary)

    def publish_flow_event(self, flow_id: str, event: dict[str, Any]) -> None:
        self.events.append((flow_id, event))

    async def broadcast_immediate(self, payload: dict[str, Any]) -> None:
        _ = payload


def _make_http_flow(
    *,
    flow_id: str,
    url: str = "https://api.example.com/v1/orders",
    server_conn: mitm_connection.Server | None = None,
    req_start: float | None = 1700000000.100,
    req_end: float | None = 1700000000.101,
    res_start: float | None = 1700000000.189,
    res_end: float | None = 1700000000.201,
    res_status: int | None = 200,
    res_headers: dict[str, str] | None = None,
) -> http.HTTPFlow:
    client_conn = mitm_connection.Client(
        peername=("127.0.0.1", 54321),
        sockname=("127.0.0.1", 8888),
    )
    if server_conn is None:
        server_conn = mitm_connection.Server(address=("api.example.com", 443))
    flow = http.HTTPFlow(client_conn, server_conn)
    flow.id = flow_id
    flow.request = http.Request.make("GET", url)
    flow.request.timestamp_start = req_start  # type: ignore[assignment]
    flow.request.timestamp_end = req_end
    if res_status is not None:
        flow.response = http.Response.make(
            res_status,
            b'{"ok":true}',
            res_headers or {"Content-Type": "application/json"},
        )
        flow.response.timestamp_start = res_start  # type: ignore[assignment]
        flow.response.timestamp_end = res_end
    return flow


@pytest.mark.asyncio
async def test_https_new_and_reused_connection_timings_and_disconnect_cleanup(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    ws_hub = _CaptureWsHub()
    addon = GlassAddon(session_id="s1", writer=writer, ws_hub=ws_hub)  # type: ignore[arg-type]

    try:
        await writer.create_session("s1", "Timings Test")

        # Shared HTTPS server connection: DNS+TCP = 24ms, TLS = 41ms
        srv = mitm_connection.Server(address=("api.example.com", 443))
        srv.timestamp_start = 1700000000.000
        srv.timestamp_tcp_setup = 1700000000.024
        srv.timestamp_tls_setup = 1700000000.065

        # First flow on new connection goes through full lifecycle (requestheaders -> request -> response)
        f1 = _make_http_flow(
            flow_id="f1-new",
            server_conn=srv,
            req_start=1700000000.070,
            req_end=1700000000.071,   # send_ms = 1
            res_start=1700000000.159, # wait_ms = 88
            res_end=1700000000.171,   # receive_ms = 12
        )
        await addon.requestheaders(f1)
        await addon.request(f1)
        await addon.response(f1)

        # Second flow reuses the same server_conn (Keep-Alive / H2)
        f2 = _make_http_flow(
            flow_id="f2-reused",
            url="https://api.example.com/v1/profile",
            server_conn=srv,
            req_start=1700000000.200,
            req_end=1700000000.203,   # send_ms = 3
            res_start=1700000000.253, # wait_ms = 50
            res_end=1700000000.268,   # receive_ms = 15
        )
        await addon.requestheaders(f2)
        await addon.request(f2)
        await addon.response(f2)

        await writer.flush()

        # Verify SQLite list summaries and details both carry timings
        page = reader.query_flows(session_id="s1")
        by_id = {item["id"]: item for item in page["items"]}
        assert by_id["f1-new"]["timings"] == {
            "connect_ms": 24,
            "tls_ms": 41,
            "send_ms": 1,
            "wait_ms": 88,
            "receive_ms": 12,
            "reused": False,
        }
        assert by_id["f2-reused"]["timings"] == {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 3,
            "wait_ms": 50,
            "receive_ms": 15,
            "reused": True,
        }

        d1 = reader.get_flow_detail("f1-new")
        d2 = reader.get_flow_detail("f2-reused")
        assert d1 is not None and d1["timings"] == by_id["f1-new"]["timings"]
        assert d2 is not None and d2["timings"] == by_id["f2-reused"]["timings"]

        # Verify WS hub live upserts also emitted timings on completion
        last_ws_by_id = {item["id"]: item for item in ws_hub.upserts}
        assert last_ws_by_id["f1-new"]["timings"] == by_id["f1-new"]["timings"]
        assert last_ws_by_id["f2-reused"]["timings"] == by_id["f2-reused"]["timings"]

        # Verify server_disconnected cleans up tracked connection ID
        assert srv.id in addon._server_conn_first_flow
        addon.server_disconnected(
            server_hooks.ServerConnectionHookData(server=srv, client=f1.client_conn)
        )
        assert srv.id not in addon._server_conn_first_flow
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_out_of_order_missing_and_streaming_timings_clamped(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    ws_hub = _CaptureWsHub()
    addon = GlassAddon(session_id="s1", writer=writer, ws_hub=ws_hub)  # type: ignore[arg-type]

    try:
        await writer.create_session("s1", "Edge Cases")

        # 1. Out-of-order / reversed timestamps clamp downwards to 0; non-finite -> None
        srv_bad = mitm_connection.Server(address=("clock.example.com", 443))
        srv_bad.timestamp_start = 1700000010.500
        srv_bad.timestamp_tcp_setup = 1700000010.400  # earlier than start -> 0
        srv_bad.timestamp_tls_setup = math.nan        # non-finite -> None

        f_bad = _make_http_flow(
            flow_id="f-clock",
            server_conn=srv_bad,
            req_start=1700000010.600,
            req_end=1700000010.550,   # negative delta -> 0
            res_start=1700000010.500, # negative delta -> 0
            res_end=1700000010.450,   # negative delta -> 0
        )
        await addon.requestheaders(f_bad)
        await addon.request(f_bad)
        await addon.response(f_bad)

        # 2. Missing timestamps (e.g., synthetic Map Local / no server_conn timestamps, missing req_end)
        srv_none = mitm_connection.Server(address=("local.example.com", 80))
        f_missing = _make_http_flow(
            flow_id="f-missing",
            url="http://local.example.com/mock",
            server_conn=srv_none,
            req_start=1700000020.000,
            req_end=None,
            res_start=1700000020.020,
            res_end=1700000020.035,
        )
        await addon.requestheaders(f_missing)
        await addon.request(f_missing)
        await addon.response(f_missing)

        # 3. In-progress SSE stream keeps receive_ms=None while streaming, populates on completion
        srv_sse = mitm_connection.Server(address=("sse.example.com", 443))
        srv_sse.timestamp_start = 1700000030.000
        srv_sse.timestamp_tcp_setup = 1700000030.010
        srv_sse.timestamp_tls_setup = 1700000030.030
        f_sse = _make_http_flow(
            flow_id="f-sse",
            url="https://sse.example.com/events",
            server_conn=srv_sse,
            req_start=1700000030.040,
            req_end=1700000030.042,
            res_start=1700000030.100,
            res_end=None,
            res_headers={"Content-Type": "text/event-stream"},
        )
        await addon.requestheaders(f_sse)
        await addon.request(f_sse)
        addon.responseheaders(f_sse)

        # 4. In-progress WebSocket upgrade keeps receive_ms=None while streaming
        srv_ws = mitm_connection.Server(address=("ws.example.com", 443))
        srv_ws.timestamp_start = 1700000040.000
        srv_ws.timestamp_tcp_setup = 1700000040.015
        srv_ws.timestamp_tls_setup = 1700000040.040
        f_ws = _make_http_flow(
            flow_id="f-ws",
            url="https://ws.example.com/socket",
            server_conn=srv_ws,
            req_start=1700000040.050,
            req_end=1700000040.051,
            res_start=1700000040.091,
            res_end=1700000040.092,
            res_status=101,
            res_headers={"Upgrade": "websocket", "Connection": "Upgrade"},
        )
        await addon.requestheaders(f_ws)
        await addon.request(f_ws)
        await addon.response(f_ws)

        await writer.flush()

        d_bad = reader.get_flow_detail("f-clock")
        assert d_bad is not None
        assert d_bad["timings"] == {
            "connect_ms": 0,
            "tls_ms": None,
            "send_ms": 0,
            "wait_ms": 0,
            "receive_ms": 0,
            "reused": False,
        }

        d_missing = reader.get_flow_detail("f-missing")
        assert d_missing is not None
        assert d_missing["timings"] == {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": None,
            "wait_ms": None,
            "receive_ms": 15,
            "reused": False,
        }

        d_sse = reader.get_flow_detail("f-sse")
        assert d_sse is not None
        assert d_sse["state"] == "streaming"
        assert d_sse["timings"] == {
            "connect_ms": 10,
            "tls_ms": 20,
            "send_ms": 2,
            "wait_ms": 58,
            "receive_ms": None,
            "reused": False,
        }

        # Completing the SSE stream populates deterministic receive_ms in both WS summary & SQLite
        assert callable(f_sse.response.stream)  # type: ignore[union-attr]
        f_sse.response.stream(b"data: hello\n\n")  # type: ignore[union-attr]
        orig_time = time.time
        monkeypatch_time = 1700000030.350  # exactly 250ms after res.timestamp_start (1700000030.100)
        time.time = lambda: monkeypatch_time  # type: ignore[assignment]
        try:
            f_sse.response.stream(b"")  # type: ignore[union-attr]
        finally:
            time.time = orig_time  # type: ignore[assignment]
        await writer.flush()
        d_sse_done = reader.get_flow_detail("f-sse")
        assert d_sse_done is not None
        assert d_sse_done["state"] == "completed"
        assert d_sse_done["timings"] == {
            "connect_ms": 10,
            "tls_ms": 20,
            "send_ms": 2,
            "wait_ms": 58,
            "receive_ms": 250,
            "reused": False,
        }
        sse_ws = [u for u in ws_hub.upserts if u["id"] == "f-sse"][-1]
        assert sse_ws["timings"] == d_sse_done["timings"]

        d_ws = reader.get_flow_detail("f-ws")
        assert d_ws is not None
        assert d_ws["state"] == "streaming"
        assert d_ws["timings"] == {
            "connect_ms": 15,
            "tls_ms": 25,
            "send_ms": 1,
            "wait_ms": 40,
            "receive_ms": None,
            "reused": False,
        }
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_lazy_connect_no_double_counting_and_h2_interleaved_ownership(tmp_path: Path) -> None:
    """Verify mitmproxy 12.x lazy make_server_connection() timings & H2 interleaved response completion."""
    db_path = tmp_path / "lazy_h2.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    ws_hub = _CaptureWsHub()
    addon = GlassAddon(session_id="s1", writer=writer, ws_hub=ws_hub)  # type: ignore[arg-type]

    try:
        await writer.create_session("s1", "Lazy & H2")

        # 1. Lazy HTTPS connection: mitmproxy runs make_server_connection() AFTER req.timestamp_end.
        #    req_start=0.000, req_end=0.001 (send=1ms),
        #    conn_start=0.002, tcp=0.026 (connect=24ms), tls=0.067 (tls=41ms),
        #    res_start=0.155 (wait=88ms after tls, NOT 154ms!), res_end=0.167 (receive=12ms)
        srv_lazy = mitm_connection.Server(address=("lazy.example.com", 443))
        f_lazy = _make_http_flow(
            flow_id="f-lazy",
            url="https://lazy.example.com/v1/data",
            server_conn=srv_lazy,
            req_start=1700000100.000,
            req_end=1700000100.001,
            res_status=None,
        )
        # During requestheaders & request, server_conn has NOT connected yet
        await addon.requestheaders(f_lazy)
        await addon.request(f_lazy)

        # Now mitmproxy connects upstream and receives response
        srv_lazy.timestamp_start = 1700000100.002
        srv_lazy.timestamp_tcp_setup = 1700000100.026
        srv_lazy.timestamp_tls_setup = 1700000100.067
        f_lazy.response = http.Response.make(200, b'{"ok":true}', {"Content-Type": "application/json"})
        f_lazy.response.timestamp_start = 1700000100.155
        f_lazy.response.timestamp_end = 1700000100.167
        addon.responseheaders(f_lazy)
        await addon.response(f_lazy)

        # 2. Interleaved concurrent H2 streams on a shared connection where stream B finishes
        #    downloading its body BEFORE stream A, while stream A received responseheaders first.
        srv_h2 = mitm_connection.Server(address=("h2.example.com", 443))
        f_a = _make_http_flow(
            flow_id="f-h2-a",
            url="https://h2.example.com/large",
            server_conn=srv_h2,
            req_start=1700000200.000,
            req_end=1700000200.002,
            res_status=None,
        )
        f_b = _make_http_flow(
            flow_id="f-h2-b",
            url="https://h2.example.com/tiny",
            server_conn=srv_h2,
            req_start=1700000200.003,
            req_end=1700000200.004,
            res_status=None,
        )
        await addon.requestheaders(f_a)
        await addon.request(f_a)
        await addon.requestheaders(f_b)
        await addon.request(f_b)

        # Shared H2 connection is now bound and established
        srv_h2.timestamp_start = 1700000200.005
        srv_h2.timestamp_tcp_setup = 1700000200.025  # 20ms
        srv_h2.timestamp_tls_setup = 1700000200.055  # 30ms

        f_a.response = http.Response.make(200, b"A" * 1024, {"Content-Type": "text/plain"})
        f_a.response.timestamp_start = 1700000200.095  # wait=40ms
        f_a.response.timestamp_end = 1700000200.295    # receive=200ms (slow body)

        f_b.response = http.Response.make(200, b"ok", {"Content-Type": "text/plain"})
        f_b.response.timestamp_start = 1700000200.105
        f_b.response.timestamp_end = 1700000200.110    # finishes BEFORE stream A!

        # Stream A receives response headers first -> claims ownership at TTFB
        addon.responseheaders(f_a)
        addon.responseheaders(f_b)
        # Stream B finishes response body first, then Stream A finishes
        await addon.response(f_b)
        await addon.response(f_a)

        await writer.flush()

        d_lazy = reader.get_flow_detail("f-lazy")
        assert d_lazy is not None
        assert d_lazy["timings"] == {
            "connect_ms": 24,
            "tls_ms": 41,
            "send_ms": 1,
            "wait_ms": 88,
            "receive_ms": 12,
            "reused": False,
        }
        # Phase sum (166ms) must not exceed total duration (167ms)
        phase_sum = sum(
            v for k, v in d_lazy["timings"].items() if k != "reused" and v is not None
        )
        assert phase_sum == 166
        assert phase_sum <= d_lazy["duration_ms"]

        d_a = reader.get_flow_detail("f-h2-a")
        d_b = reader.get_flow_detail("f-h2-b")
        assert d_a is not None and d_b is not None
        assert d_a["timings"] == {
            "connect_ms": 20,
            "tls_ms": 30,
            "send_ms": 2,
            "wait_ms": 40,
            "receive_ms": 200,
            "reused": False,
        }
        assert d_b["timings"] == {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 1,
            "wait_ms": 101,
            "receive_ms": 5,
            "reused": True,
        }
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_legacy_sqlite_migration_adds_timings_json(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    blob_store = BlobStore(tmp_path / "blobs")

    # Simulate a pre-v0.4.3 database without `timings_json` column
    conn = sqlite3.connect(db_path)
    try:
        conn.executescript(
            """
            CREATE TABLE sessions (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                created_at_ms INTEGER NOT NULL,
                closed_at_ms INTEGER
            );
            CREATE TABLE flows (
                seq_id INTEGER PRIMARY KEY AUTOINCREMENT,
                id TEXT NOT NULL UNIQUE,
                session_id TEXT NOT NULL,
                protocol TEXT NOT NULL,
                http_version TEXT NOT NULL DEFAULT 'HTTP/1.1',
                method TEXT NOT NULL,
                scheme TEXT NOT NULL,
                host TEXT NOT NULL,
                port INTEGER NOT NULL,
                path TEXT NOT NULL,
                url TEXT NOT NULL,
                status_code INTEGER,
                reason TEXT,
                state TEXT NOT NULL,
                req_content_type TEXT,
                res_content_type TEXT,
                req_size_bytes INTEGER NOT NULL DEFAULT 0,
                res_size_bytes INTEGER NOT NULL DEFAULT 0,
                started_at_ms INTEGER NOT NULL,
                ended_at_ms INTEGER,
                duration_ms INTEGER,
                req_headers_json TEXT NOT NULL DEFAULT '[]',
                res_headers_json TEXT NOT NULL DEFAULT '[]',
                client_ip TEXT NOT NULL DEFAULT '127.0.0.1',
                server_ip TEXT,
                tls_version TEXT,
                tls_alpn TEXT,
                tls_error_category TEXT,
                error_message TEXT,
                is_req_streamed INTEGER NOT NULL DEFAULT 0,
                is_res_streamed INTEGER NOT NULL DEFAULT 0,
                event_count INTEGER NOT NULL DEFAULT 0,
                app_name TEXT
            );
            INSERT INTO sessions (id, name, created_at_ms) VALUES ('s_old', 'Legacy', 1700000000000);
            INSERT INTO flows (
                seq_id, id, session_id, protocol, method, scheme, host, port, path, url,
                status_code, state, started_at_ms, ended_at_ms, duration_ms
            ) VALUES (
                1, 'f_old', 's_old', 'https', 'GET', 'https', 'legacy.test', 443, '/ping',
                'https://legacy.test/ping', 200, 'completed', 1700000000000, 1700000000050, 50
            );
            """
        )
        conn.commit()
    finally:
        conn.close()

    init_db(db_path)

    # Confirm timings_json column exists and old flow reads timings=None cleanly
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    try:
        old_page = reader.query_flows(session_id="s_old")
        assert old_page["total_matched"] == 1
        assert old_page["items"][0]["id"] == "f_old"
        assert old_page["items"][0]["timings"] is None

        old_detail = reader.get_flow_detail("f_old")
        assert old_detail is not None
        assert old_detail["timings"] is None

        # New flow written after migration preserves timings
        seq2 = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq2,
                "id": "f_new",
                "session_id": "s_old",
                "protocol": "https",
                "http_version": "HTTP/2",
                "method": "GET",
                "scheme": "https",
                "host": "legacy.test",
                "port": 443,
                "path": "/v2",
                "url": "https://legacy.test/v2",
                "status_code": 200,
                "reason": "OK",
                "state": "completed",
                "req_content_type": None,
                "res_content_type": "application/json",
                "req_size_bytes": 0,
                "res_size_bytes": 12,
                "started_at_ms": 1700000001000,
                "ended_at_ms": 1700000001120,
                "duration_ms": 120,
                "req_headers": [],
                "res_headers": [],
                "client_ip": "127.0.0.1",
                "server_ip": "1.2.3.4",
                "tls_version": "TLSv1.3",
                "tls_alpn": "h2",
                "tls_error_category": None,
                "error_message": None,
                "is_req_streamed": False,
                "is_res_streamed": False,
                "event_count": 0,
                "app_name": None,
                "tags": [],
                "timings": {
                    "connect_ms": 18,
                    "tls_ms": 32,
                    "send_ms": 1,
                    "wait_ms": 60,
                    "receive_ms": 9,
                    "reused": False,
                },
            }
        )
        await writer.flush()

        new_detail = reader.get_flow_detail("f_new")
        assert new_detail is not None
        assert new_detail["timings"] == {
            "connect_ms": 18,
            "tls_ms": 32,
            "send_ms": 1,
            "wait_ms": 60,
            "receive_ms": 9,
            "reused": False,
        }
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_har_export_import_timings_roundtrip_and_external_dns(tmp_path: Path) -> None:
    db_path = tmp_path / "har_timings.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)

    def _rec(seq: int, fid: str, scheme: str, timings: dict[str, Any] | None, duration_ms: int = 166) -> dict[str, Any]:
        now = int(time.time() * 1000) + seq * 100
        return {
            "seq_id": seq,
            "id": fid,
            "session_id": "s1",
            "protocol": scheme,
            "http_version": "HTTP/2" if scheme == "https" else "HTTP/1.1",
            "method": "GET",
            "scheme": scheme,
            "host": "cdn.example.com",
            "port": 443 if scheme == "https" else 80,
            "path": f"/{fid}",
            "url": f"{scheme}://cdn.example.com/{fid}",
            "status_code": 200,
            "reason": "OK",
            "state": "completed",
            "req_content_type": None,
            "res_content_type": "application/json",
            "req_size_bytes": 0,
            "res_size_bytes": 128,
            "started_at_ms": now,
            "ended_at_ms": now + duration_ms,
            "duration_ms": duration_ms,
            "req_headers": [],
            "res_headers": [["Content-Type", "application/json"]],
            "client_ip": "127.0.0.1",
            "server_ip": "93.184.216.34",
            "tls_version": "TLSv1.3" if scheme == "https" else None,
            "tls_alpn": "h2" if scheme == "https" else None,
            "tls_error_category": None,
            "error_message": None,
            "is_req_streamed": False,
            "is_res_streamed": False,
            "event_count": 0,
            "app_name": None,
            "tags": [],
            "timings": timings,
        }

    try:
        await writer.create_session("s1", "HAR Timings")

        t_https = {
            "connect_ms": 24,
            "tls_ms": 41,
            "send_ms": 1,
            "wait_ms": 88,
            "receive_ms": 12,
            "reused": False,
        }
        t_http = {
            "connect_ms": 15,
            "tls_ms": None,
            "send_ms": 2,
            "wait_ms": 45,
            "receive_ms": 7,
            "reused": False,
        }
        t_reused = {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 1,
            "wait_ms": 34,
            "receive_ms": 6,
            "reused": True,
        }
        t_timeout = {
            "connect_ms": 10,
            "tls_ms": None,
            "send_ms": 3,
            "wait_ms": None,
            "receive_ms": None,
            "reused": False,
        }
        t_aborted_dl = {
            "connect_ms": 10,
            "tls_ms": None,
            "send_ms": 1,
            "wait_ms": 50,
            "receive_ms": None,
            "reused": False,
        }
        t_blocked = {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 1,
            "wait_ms": 100,
            "receive_ms": 20,
            "reused": False,
        }

        for fid, scheme, tm, dur in (
            ("f-https", "https", t_https, 166),
            ("f-http", "http", t_http, 69),
            ("f-reused", "https", t_reused, 41),
            ("f-timeout", "http", t_timeout, 30_013),
            ("f-aborted-dl", "http", t_aborted_dl, 5_061),
            ("f-blocked", "https", t_blocked, 621),
            ("f-legacy", "https", None, 55),
        ):
            writer.enqueue_upsert_flow(_rec(writer.alloc_seq_id(), fid, scheme, tm, dur))
        await writer.flush()

        har_doc, count = export_session_to_har(reader, "s1")
        assert count == 7
        entries = har_doc["log"]["entries"]

        # HAR 1.2 invariants for EVERY entry: send/wait/receive >= 0 AND entry.time == sum of non-negative phases
        for entry in entries:
            tm_out = entry["timings"]
            assert tm_out["send"] >= 0
            assert tm_out["wait"] >= 0
            assert tm_out["receive"] >= 0
            expected_total = (
                (tm_out["blocked"] if tm_out["blocked"] >= 0 else 0)
                + (tm_out["connect"] if tm_out["connect"] >= 0 else 0)
                + tm_out["send"]
                + tm_out["wait"]
                + tm_out["receive"]
            )
            assert entry["time"] == expected_total

        # HAR 1.2 spec: connect includes ssl when ssl is defined
        assert entries[0]["timings"] == {
            "blocked": -1,
            "dns": -1,
            "connect": 65,
            "ssl": 41,
            "send": 1,
            "wait": 88,
            "receive": 12,
            "_glass_reused": False,
        }
        assert entries[0]["time"] == 166
        assert entries[1]["timings"] == {
            "blocked": -1,
            "dns": -1,
            "connect": 15,
            "ssl": -1,
            "send": 2,
            "wait": 45,
            "receive": 7,
            "_glass_reused": False,
        }
        assert entries[1]["time"] == 69
        assert entries[2]["timings"] == {
            "blocked": -1,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            "send": 1,
            "wait": 34,
            "receive": 6,
            "_glass_reused": True,
        }
        assert entries[2]["time"] == 41
        # Timeout error preserves 30,000ms unattributed wait duration instead of dropping it
        assert entries[3]["timings"] == {
            "blocked": -1,
            "dns": -1,
            "connect": 10,
            "ssl": -1,
            "send": 3,
            "wait": 30_000,
            "receive": 0,
            "_glass_reused": False,
        }
        assert entries[3]["time"] == 30_013
        # Aborted download after TTFB preserves 5,000ms remainder in receive
        assert entries[4]["timings"] == {
            "blocked": -1,
            "dns": -1,
            "connect": 10,
            "ssl": -1,
            "send": 1,
            "wait": 50,
            "receive": 5_000,
            "_glass_reused": False,
        }
        assert entries[4]["time"] == 5_061
        # Unattributed duration beyond complete send/wait/receive (e.g. blocked / breakpoint pause) exports in `blocked`
        assert entries[5]["timings"] == {
            "blocked": 500,
            "dns": -1,
            "connect": -1,
            "ssl": -1,
            "send": 1,
            "wait": 100,
            "receive": 20,
            "_glass_reused": False,
        }
        assert entries[5]["time"] == 621
        # Legacy flow (timings=None) omits `_glass_reused` so re-import does not fabricate `reused=True`
        assert "_glass_reused" not in entries[6]["timings"]
        assert entries[6]["time"] == 55

        # Round-trip import into a new session
        _, parsed = parse_har_archive(json.dumps(har_doc).encode("utf-8"), default_name="Imported")
        assert len(parsed) == 7
        await writer.import_har_session("s2", "Imported", parsed)

        imported = reader.query_flows(session_id="s2")["items"]
        imported_by_path = {item["path"]: item for item in imported}
        assert imported_by_path["/f-https"]["timings"] == t_https
        assert imported_by_path["/f-http"]["timings"] == t_http
        assert imported_by_path["/f-reused"]["timings"] == t_reused
        assert imported_by_path["/f-timeout"]["duration_ms"] == 30_013
        assert imported_by_path["/f-aborted-dl"]["duration_ms"] == 5_061
        assert imported_by_path["/f-blocked"]["duration_ms"] == 621
        assert imported_by_path["/f-blocked"]["timings"] == t_blocked
        assert imported_by_path["/f-legacy"]["timings"]["reused"] is False

        # External Chrome/Charles HAR:
        # 1) explicit dns + connect (inclusive of ssl)
        # 2) missing connect/ssl without `_glass_reused` keeps reused=False
        # 3) 400-digit integer in timings.wait must not raise OverflowError
        ext_har = {
            "log": {
                "version": "1.2",
                "creator": {"name": "Chrome", "version": "130"},
                "entries": [
                    {
                        "startedDateTime": "2026-12-21T10:00:00.000Z",
                        "time": 185,
                        "request": {"method": "GET", "url": "https://ext.test/data", "headers": []},
                        "response": {"status": 200, "statusText": "OK", "headers": [], "content": {"size": 10}},
                        "timings": {
                            "blocked": 3,
                            "dns": 12,
                            "connect": 52,  # 22ms TCP + 30ms SSL
                            "ssl": 30,
                            "send": 1,
                            "wait": 100,
                            "receive": 20,
                        },
                    },
                    {
                        "startedDateTime": "2026-12-21T10:00:01.000Z",
                        "time": 61,
                        "request": {"method": "GET", "url": "https://ext.test/unknown-conn", "headers": []},
                        "response": {"status": 200, "statusText": "OK", "headers": [], "content": {"size": 10}},
                        "timings": {
                            "blocked": -1,
                            "dns": -1,
                            "connect": -1,
                            "ssl": -1,
                            "send": 1,
                            "wait": 50,
                            "receive": 10,
                        },
                    },
                    {
                        "startedDateTime": "2026-12-21T10:00:02.000Z",
                        "time": 10,
                        "request": {"method": "GET", "url": "https://ext.test/huge-int", "headers": []},
                        "response": {"status": 200, "statusText": "OK", "headers": [], "content": {"size": 10}},
                        "timings": {
                            "send": 2,
                            "wait": 10**400,
                            "receive": 5,
                        },
                    },
                ],
            }
        }
        _, ext_parsed = parse_har_archive(json.dumps(ext_har).encode("utf-8"))
        assert ext_parsed[0]["flow"]["timings"] == {
            "connect_ms": 34,  # 12ms DNS + 22ms TCP
            "tls_ms": 30,
            "send_ms": 1,
            "wait_ms": 100,
            "receive_ms": 20,
            "reused": False,
        }
        assert ext_parsed[1]["flow"]["timings"] == {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 1,
            "wait_ms": 50,
            "receive_ms": 10,
            "reused": False,
        }
        assert ext_parsed[2]["flow"]["timings"] == {
            "connect_ms": None,
            "tls_ms": None,
            "send_ms": 2,
            "wait_ms": None,
            "receive_ms": 5,
            "reused": False,
        }
    finally:
        await writer.close()
