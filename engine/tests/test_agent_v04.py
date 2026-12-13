"""Tests for v0.4 Engine features: Agent audit stream, redacted debug-context, and MCP port SSRF guard."""

from __future__ import annotations

import asyncio
import errno
import json
import socket
import time
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from glass_engine import composer as composer_mod
from glass_engine.addon import GlassAddon
from glass_engine.composer import _assert_not_control_plane, execute_composed_request, is_blocked_self_ip
from glass_engine.config import EngineConfig
from glass_engine.control import ControlServer, WsHub
from glass_engine.host_mapping import HostMappingStore
from glass_engine.protobuf_codec import ProtoSchemaStore
from glass_engine.redaction import (
    redact_attachments_analysis,
    redact_body_text,
    redact_event_record,
    redact_flow_detail,
)
from glass_engine.rewrite_rules import RewriteRuleStore
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


class _V04Controller:
    def __init__(self, tmp_path: Path, writer: StorageWriter, reader: StorageReader, ws_hub: WsHub) -> None:
        self.session_id = "sess-v04"
        self.recording = True
        self.proxy_host = "127.0.0.1"
        self.proxy_port = 8888
        self.upstream_proxy: str | None = None
        self.local_capture = False
        self.local_capture_filter = ""
        self.wireguard_enabled = False
        self.wireguard_port = 51820
        self.wireguard_restore_state = "idle"
        self.cert_portal_port = 0
        self.max_sessions = 20
        self.max_storage_mb = 1024
        self.control_port = 0
        self.mcp_port = 0
        self.ssl_rules = SslRuleStore(tmp_path / "ssl_rules.json")
        self.rewrite_rules = RewriteRuleStore(tmp_path / "rewrite_rules.json")
        self.proto_schemas = ProtoSchemaStore(tmp_path / "proto_schemas.json")
        self._writer = writer
        self._reader = reader
        self._ws_hub = ws_hub

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled

    def set_mcp_port(self, port: int) -> None:
        self.mcp_port = max(0, int(port))

    async def compose_request(
        self,
        payload: dict[str, Any],
        *,
        extra_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        return await execute_composed_request(
            session_id=self.session_id,
            writer=self._writer,
            ws_hub=self._ws_hub,
            method=str(payload.get("method", "GET")),
            url=str(payload.get("url", "")),
            headers=payload.get("headers"),
            body_text=payload.get("body_text"),
            tags=extra_tags,
            control_port=self.control_port,
            extra_blocked_ports=(self.mcp_port,) if self.mcp_port > 0 else (),
        )


async def _start_server(tmp_path: Path):
    data_dir = tmp_path / "data"
    certs_dir = tmp_path / "certs"
    data_dir.mkdir(parents=True, exist_ok=True)
    certs_dir.mkdir(parents=True, exist_ok=True)
    db_path = data_dir / "glassproxy.db"
    blobs = BlobStore(data_dir / "blobs")
    writer = StorageWriter(db_path=db_path, blob_store=blobs)
    await writer.create_session("sess-v04", "v04 Session")
    reader = StorageReader(db_path=db_path, blob_store=blobs)
    cfg = EngineConfig(
        session_token="sess-tok-v04",
        host_token="host-tok-v04",
        cli_token="cli-tok-v04",
        agent_access_mode="debug",
        allow_cli_unredacted=True,
        data_dir=data_dir,
        certs_dir=certs_dir,
        control_port=0,
    )
    holder: dict[str, Any] = {}
    ws_hub = WsHub(
        session_token=cfg.session_token,
        cli_token=cfg.cli_token,
        agent_access_mode=cfg.agent_access_mode,
        get_state=lambda: {
            "session_id": "sess-v04",
            "recording": True,
            "ssl_rules": holder["ctrl"].ssl_rules.snapshot(),
            "rewrite_rules": holder["ctrl"].rewrite_rules.snapshot(),
        },
    )
    ctrl = _V04Controller(tmp_path, writer, reader, ws_hub)
    holder["ctrl"] = ctrl
    server = ControlServer(config=cfg, controller=ctrl, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    ctrl.control_port = port
    return server, ctrl, writer, reader, port


async def _seed_secret_flow(writer: StorageWriter) -> str:
    fid = "flow-secret-v04"
    seq = writer.alloc_seq_id()
    rec = {
        "seq_id": seq,
        "id": fid,
        "session_id": "sess-v04",
        "protocol": "https",
        "http_version": "HTTP/2",
        "method": "POST",
        "scheme": "https",
        "host": "api.example.com",
        "port": 443,
        "path": "/v1/login?api_key=sk_live_query_secret&page=2",
        "url": "https://api.example.com/v1/login?api_key=sk_live_query_secret&page=2",
        "status_code": 401,
        "reason": "Unauthorized",
        "state": "completed",
        "req_content_type": "application/json",
        "res_content_type": "application/json",
        "req_size_bytes": 64,
        "res_size_bytes": 120,
        "started_at_ms": int(time.time() * 1000),
        "ended_at_ms": int(time.time() * 1000) + 42,
        "duration_ms": 42,
        "req_headers": [
            ["Authorization", "Bearer super-secret-jwt-token"],
            ["Cookie", "sid=cookie-secret-val"],
            ["Referer", "https://auth.example.com/cb?token=referer_secret_888&step=1"],
            ["Content-Type", "application/json"],
        ],
        "res_headers": [
            ["Set-Cookie", "refresh=refresh-cookie-secret; HttpOnly"],
            ["Location", "https://app.example.com/done?access_token=redirect_secret_777&ok=1"],
            ["Content-Type", "application/json"],
        ],
        "client_ip": "192.168.1.50",
        "server_ip": "93.184.216.34",
        "tls_version": "TLSv1.3",
        "tls_alpn": "h2",
        "tls_error_category": None,
        "error_message": None,
        "is_req_streamed": False,
        "is_res_streamed": False,
        "event_count": 2,
        "app_name": "MobileApp",
        "tags": ["agent"],
    }
    writer.enqueue_upsert_flow(rec)
    req_json = json.dumps({"username": "alice", "password": "my-raw-password-123"}).encode("utf-8")
    res_json = json.dumps(
        {
            "error": {"code": "invalid_credentials", "detail": "z" * 20000},
            "access_token": "tok_secret_resp_999",
            "details": "x" * 1200,
        }
    ).encode("utf-8")
    writer.enqueue_upsert_body(
        session_id="sess-v04",
        seq_id=seq,
        flow_id=fid,
        side="request",
        encoding=None,
        content_type="application/json",
        decoded_bytes=req_json,
        raw_size_bytes=len(req_json),
        is_truncated=False,
    )
    writer.enqueue_upsert_body(
        session_id="sess-v04",
        seq_id=seq,
        flow_id=fid,
        side="response",
        encoding=None,
        content_type="application/json",
        decoded_bytes=res_json,
        raw_size_bytes=len(res_json),
        is_truncated=False,
    )
    writer.enqueue_insert_event(
        session_id="sess-v04",
        flow_id=fid,
        seq=1,
        kind="sse",
        direction="in",
        timestamp_ms=int(time.time() * 1000),
        payload_bytes=json.dumps({"event": "auth", "password": "sse-event-secret-pw"}).encode("utf-8"),
        content_type="application/json",
    )
    writer.enqueue_insert_event(
        session_id="sess-v04",
        flow_id=fid,
        seq=2,
        kind="ws",
        direction="out",
        timestamp_ms=int(time.time() * 1000),
        payload_bytes=b"\x00\x01\xff\xfe",
        content_type="application/octet-stream",
        ws_opcode="binary",
    )
    await writer.flush()
    return fid


@pytest.mark.asyncio
async def test_agent_activity_audit_stream_and_role_isolation(tmp_path: Path):
    server, _ctrl, writer, reader, port = await _start_server(tmp_path)
    base = f"http://127.0.0.1:{port}/api/v1"
    ws_url = f"ws://127.0.0.1:{port}/api/v1/ws"
    try:
        async with aiohttp.ClientSession() as client:
            # CLI token cannot read or clear /agent/activity
            async with client.get(f"{base}/agent/activity", headers={"Authorization": "Bearer cli-tok-v04"}) as r:
                assert r.status == 403
                body = await r.json()
                assert body["code"] == "CLI_FORBIDDEN"

            # Connect both session WS (GUI) and CLI WS
            ws_session = await client.ws_connect(ws_url)
            await ws_session.send_json({"type": "auth", "token": "sess-tok-v04"})
            ok1 = await ws_session.receive_json(timeout=2)
            assert ok1["type"] == "auth_ok" and ok1["role"] == "session"

            ws_cli = await client.ws_connect(ws_url)
            await ws_cli.send_json(
                {
                    "type": "auth",
                    "token": "cli-tok-v04",
                    "meta": {
                        "transport": "mcp-http-lan",
                        "client": "cursor/1.0",
                        "tool": "tail_flows",
                        "peer": "192.168.1.88",
                    },
                }
            )
            ok2 = await ws_cli.receive_json(timeout=2)
            assert ok2["type"] == "auth_ok" and ok2["role"] == "cli"

            # Session WS receives WS tail_flows audit event; CLI WS does not
            ws_audit = await ws_session.receive_json(timeout=2)
            assert ws_audit["type"] == "agent.activity"
            assert ws_audit["entry"]["tool"] == "tail_flows"
            assert ws_audit["entry"]["method"] == "WS"
            assert ws_audit["entry"]["transport"] == "mcp-http-lan"

            # Make a tagged MCP LAN call through CLI token
            async with client.get(
                f"{base}/flows",
                headers={
                    "Authorization": "Bearer cli-tok-v04",
                    "X-Glass-Agent-Transport": "mcp-http",
                    "X-Glass-Agent-Client": "cursor/1.0\t" + ("a" * 100),
                    "X-Glass-Agent-Tool": "search_flows",
                    "X-Glass-Agent-Peer": "192.168.1.88",
                },
            ) as r:
                assert r.status == 200

            # Session WS receives agent.activity event
            ev = await ws_session.receive_json(timeout=2)
            assert ev["type"] == "agent.activity"
            entry = ev["entry"]
            assert entry["transport"] == "mcp-http"
            assert entry["tool"] == "search_flows"
            assert entry["peer"] == "192.168.1.88"
            assert "\t" not in entry["client"] and len(entry["client"]) <= 80
            assert entry["status"] == 200
            assert entry["mutating"] is False

            # CLI WS must NOT receive agent.activity
            with pytest.raises(asyncio.TimeoutError):
                await ws_cli.receive_json(timeout=0.2)

            # Session REST lists recorded entries (including the earlier 403 CLI_FORBIDDEN!)
            async with client.get(
                f"{base}/agent/activity",
                headers={"Authorization": "Bearer sess-tok-v04"},
            ) as r:
                assert r.status == 200
                data = await r.json()
                items = data["items"]
                assert len(items) >= 2
                assert items[0]["tool"] == "search_flows"
                assert any(i["status"] == 403 and i["path"] == "/api/v1/agent/activity" for i in items)

            # Session can clear audit buffer
            async with client.delete(
                f"{base}/agent/activity",
                headers={"Authorization": "Bearer sess-tok-v04"},
            ) as r:
                assert r.status == 200
                assert (await r.json())["cleared"] >= 2

            await ws_session.close()
            await ws_cli.close()
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_flow_debug_context_always_redacts_even_for_session_token(tmp_path: Path):
    server, _ctrl, writer, reader, port = await _start_server(tmp_path)
    base = f"http://127.0.0.1:{port}/api/v1"
    try:
        fid = await _seed_secret_flow(writer)
        async with aiohttp.ClientSession() as client:
            # Even when fetched by GUI session_token, debug-context MUST redact secrets!
            async with client.get(
                f"{base}/flows/{fid}/debug-context?max_bytes=512",
                headers={"Authorization": "Bearer sess-tok-v04"},
            ) as r:
                assert r.status == 200
                payload = await r.json()
                assert payload["redacted"] is True
                assert payload["flow_id"] == fid
                md = payload["markdown"]
                assert "super-secret-jwt-token" not in md
                assert "cookie-secret-val" not in md
                assert "refresh-cookie-secret" not in md
                assert "sk_live_query_secret" not in md
                assert "referer_secret_888" not in md
                assert "redirect_secret_777" not in md
                assert "my-raw-password-123" not in md
                assert "tok_secret_resp_999" not in md
                assert "sse-event-secret-pw" not in md
                assert "[REDACTED" in md
                assert "Stream Events (first 2 of 2)" in md
                assert "<4 bytes binary>" in md
                assert len(md) <= 6000
                assert "Response JSON outline" in md
                assert f'inspect_flow(flow_id="{fid}")' in md

            # Switch to real `read` mode and verify CLI token can read debug-context but cannot mutate
            async with client.post(
                f"{base}/host/agent-access",
                headers={
                    "Authorization": "Bearer sess-tok-v04",
                    "X-Glass-Host-Token": "host-tok-v04",
                },
                json={"access_mode": "read"},
            ) as r:
                assert r.status == 200

            async with client.get(
                f"{base}/flows/{fid}/debug-context",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 200

            async with client.post(
                f"{base}/compose",
                headers={"Authorization": "Bearer cli-tok-v04"},
                json={"method": "GET", "url": "https://example.com"},
            ) as r:
                assert r.status == 403
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_host_mcp_port_blocks_compose_loopback_ssrf(tmp_path: Path):
    server, ctrl, writer, reader, port = await _start_server(tmp_path)
    base = f"http://127.0.0.1:{port}/api/v1"
    try:
        async with aiohttp.ClientSession() as client:
            async with client.post(
                f"{base}/host/agent-access",
                headers={
                    "Authorization": "Bearer sess-tok-v04",
                    "X-Glass-Host-Token": "host-tok-v04",
                },
                json={"mcp_port": 18889},
            ) as r:
                assert r.status == 200
                data = await r.json()
                assert data["mcp_port"] == 18889
                assert ctrl.mcp_port == 18889

            # Attempting to compose against loopback MCP port must be rejected
            async with client.post(
                f"{base}/compose",
                headers={"Authorization": "Bearer cli-tok-v04"},
                json={"method": "GET", "url": "http://127.0.0.1:18889/mcp"},
            ) as r:
                assert r.status == 400
                err = await r.json()
                assert "control plane" in err["error"].lower()

            # Local interface IP check via OS-kernel bind probe blocks 127.0.0.1 and ignores public IPs
            assert is_blocked_self_ip("127.0.0.1", include_own_lan=True) is True
            assert is_blocked_self_ip("8.8.8.8", include_own_lan=True) is False
            with pytest.raises(ValueError, match="control plane"):
                await _assert_not_control_plane("127.0.0.1", 18889, port, (18889,))
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_multipart_protobuf_and_binary_export_redaction(tmp_path: Path):
    # 1. Multipart form-data redaction masks quoted AND unquoted sensitive fields & file attachments
    mp = (
        "--glassBnd\r\n"
        'Content-Disposition: form-data; name="username"\r\n\r\n'
        "alice\r\n"
        "--glassBnd\r\n"
        "Content-Disposition: form-data; name=password\r\n\r\n"
        "mp-secret-pw-999\r\n"
        "--glassBnd\r\n"
        'Content-Disposition: form-data; name="avatar"; filename="secret.bin"\r\n'
        "Content-Type: application/octet-stream\r\n\r\n"
        "RAW_ATTACHMENT_SECRET_BYTES\r\n"
        "--glassBnd--\r\n"
    )
    redacted_mp = redact_body_text(mp, "multipart/form-data; boundary=glassBnd")
    assert "alice" in redacted_mp
    assert "mp-secret-pw-999" not in redacted_mp
    assert "RAW_ATTACHMENT_SECRET_BYTES" not in redacted_mp
    assert "[REDACTED" in redacted_mp

    # Attachment analysis text_preview must also redact plain-text file previews
    att_redacted = redact_attachments_analysis(
        {
            "fields": [{"name": "password", "value": "att-pw-123"}],
            "attachments": [{"filename": "creds.txt", "content_type": "text/plain", "text_preview": "PRIVATE_KEY_TEXT"}],
        }
    )
    assert "att-pw-123" not in json.dumps(att_redacted)
    assert "PRIVATE_KEY_TEXT" not in json.dumps(att_redacted)

    # Truncated JSON preview missing closing quote must still redact sensitive value prefix
    trunc_json = '{"token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9_truncated_prefix'
    trunc_redacted = redact_body_text(trunc_json, "application/json")
    assert "eyJhbGciOi" not in trunc_redacted
    assert "[REDACTED" in trunc_redacted

    # 2. Protobuf decode + binary code export under CLI default strict redaction
    server, ctrl, writer, _reader, port = await _start_server(tmp_path)
    base = f"http://127.0.0.1:{port}/api/v1"
    try:
        ctrl.proto_schemas.add_schema(
            name="auth.proto",
            filename="auth.proto",
            content=(
                'syntax = "proto3";\n'
                "package demo;\n"
                "message LoginReq { string username = 1; string password = 2; }\n"
            ),
        )
        # Wire-encode LoginReq(username="bob", password="proto-secret-pw")
        proto_bytes = b"\x0a\x03bob\x12\x0fproto-secret-pw"
        bin_bytes = b"\x00\x01\x02BINARY_SECRET_PAYLOAD\xff\xfe"

        seq1 = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq1,
                "id": "flow-proto-v04",
                "session_id": "sess-v04",
                "protocol": "https",
                "http_version": "HTTP/2",
                "method": "POST",
                "scheme": "https",
                "host": "grpc.example.com",
                "port": 443,
                "path": "/demo.Auth/Login",
                "url": "https://grpc.example.com/demo.Auth/Login",
                "status_code": 200,
                "state": "completed",
                "req_content_type": "application/x-protobuf",
                "res_content_type": "application/x-protobuf",
                "req_size_bytes": len(proto_bytes),
                "res_size_bytes": 0,
                "started_at_ms": int(time.time() * 1000),
                "req_headers": [["Content-Type", "application/x-protobuf"]],
                "res_headers": [],
                "tags": [],
            }
        )
        writer.enqueue_upsert_body(
            session_id="sess-v04",
            seq_id=seq1,
            flow_id="flow-proto-v04",
            side="request",
            encoding=None,
            content_type="application/x-protobuf",
            decoded_bytes=proto_bytes,
            raw_size_bytes=len(proto_bytes),
            is_truncated=False,
        )

        seq2 = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq2,
                "id": "flow-bin-v04",
                "session_id": "sess-v04",
                "protocol": "https",
                "http_version": "HTTP/1.1",
                "method": "POST",
                "scheme": "https",
                "host": "api.example.com",
                "port": 443,
                "path": "/v1/upload",
                "url": "https://api.example.com/v1/upload",
                "status_code": 200,
                "state": "completed",
                "req_content_type": "application/octet-stream",
                "res_content_type": "text/plain",
                "req_size_bytes": len(bin_bytes),
                "res_size_bytes": 2,
                "started_at_ms": int(time.time() * 1000),
                "req_headers": [["Content-Type", "application/octet-stream"]],
                "res_headers": [],
                "tags": [],
            }
        )
        writer.enqueue_upsert_body(
            session_id="sess-v04",
            seq_id=seq2,
            flow_id="flow-bin-v04",
            side="request",
            encoding=None,
            content_type="application/octet-stream",
            decoded_bytes=bin_bytes,
            raw_size_bytes=len(bin_bytes),
            is_truncated=False,
        )
        await writer.flush()

        async with aiohttp.ClientSession() as client:
            # 2a. Schema-matched Protobuf decode via CLI token must redact password field
            async with client.get(
                f"{base}/flows/flow-proto-v04/decode/protobuf/request?message_type=demo.LoginReq",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 200
                pb = await r.json()
                assert pb.get("redacted") is True
                serialized = json.dumps(pb)
                assert "proto-secret-pw" not in serialized
                assert "bob" in serialized
                assert "[REDACTED" in serialized

            # 2b. Default BLIND Protobuf decode (no message_type!) must NOT leak plaintext password
            async with client.get(
                f"{base}/flows/flow-proto-v04/decode/protobuf/request",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 200
                pb_blind = await r.json()
                assert pb_blind.get("redacted") is True
                assert pb_blind.get("schema_applied") is False
                assert "proto-secret-pw" not in json.dumps(pb_blind)
                assert "[REDACTED" in json.dumps(pb_blind)

            # 2c. UTF-8-looking Protobuf payload must NOT leak into body API, code export, or debug-context!
            async with client.get(
                f"{base}/flows/flow-proto-v04/body/request?view=text",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 200
                pb_body = await r.json()
                assert pb_body.get("redacted") is True
                assert pb_body.get("is_binary") is True
                assert "proto-secret-pw" not in json.dumps(pb_body)
                assert "bytes binary>" in str(pb_body.get("content") or "")

            async with client.get(
                f"{base}/flows/flow-proto-v04/body/request?view=raw",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 403
                err_raw = await r.json()
                assert err_raw.get("code") == "REDACTION_ENFORCED"

            for ep in ("export/curl", "export/code?lang=python_requests", "debug-context"):
                async with client.get(
                    f"{base}/flows/flow-proto-v04/{ep}",
                    headers={"Authorization": "Bearer cli-tok-v04"},
                ) as r:
                    assert r.status == 200
                    body = await r.json()
                    txt = json.dumps(body)
                    assert "proto-secret-pw" not in txt

            # 2d. gRPC-Web dict trailers containing Set-Cookie must be redacted in trailers, decoded & formatted_json
            grpc_frame = b"\x00" + len(proto_bytes).to_bytes(4, "big") + proto_bytes
            trailer_raw = b"grpc-status: 0\r\nset-cookie: grpc-trailer-secret-xyz\r\n"
            trailer_frame = b"\x80" + len(trailer_raw).to_bytes(4, "big") + trailer_raw
            grpc_web_payload = grpc_frame + trailer_frame
            seq3 = writer.alloc_seq_id()
            writer.enqueue_upsert_flow(
                {
                    "seq_id": seq3,
                    "id": "flow-grpcweb-v04",
                    "session_id": "sess-v04",
                    "protocol": "https",
                    "http_version": "HTTP/2",
                    "method": "POST",
                    "scheme": "https",
                    "host": "grpc.example.com",
                    "port": 443,
                    "path": "/demo.Auth/Login",
                    "url": "https://grpc.example.com/demo.Auth/Login",
                    "status_code": 200,
                    "state": "completed",
                    "req_content_type": "application/grpc-web+proto",
                    "res_content_type": "application/grpc-web+proto",
                    "req_size_bytes": len(grpc_web_payload),
                    "res_size_bytes": 0,
                    "started_at_ms": int(time.time() * 1000),
                    "req_headers": [["Content-Type", "application/grpc-web+proto"]],
                    "res_headers": [],
                    "tags": [],
                }
            )
            writer.enqueue_upsert_body(
                session_id="sess-v04",
                seq_id=seq3,
                flow_id="flow-grpcweb-v04",
                side="request",
                encoding=None,
                content_type="application/grpc-web+proto",
                decoded_bytes=grpc_web_payload,
                raw_size_bytes=len(grpc_web_payload),
                is_truncated=False,
            )
            await writer.flush()
            async with client.get(
                f"{base}/flows/flow-grpcweb-v04/decode/protobuf/request?message_type=demo.LoginReq",
                headers={"Authorization": "Bearer cli-tok-v04"},
            ) as r:
                assert r.status == 200
                gw = await r.json()
                assert gw.get("redacted") is True
                gw_dump = json.dumps(gw)
                assert "grpc-trailer-secret-xyz" not in gw_dump
                assert "proto-secret-pw" not in gw_dump

            # Binary code export (curl & python_requests) via CLI token must NOT leak base64 payload
            for ep in ("export/curl", "export/code?lang=python_requests"):
                async with client.get(
                    f"{base}/flows/flow-bin-v04/{ep}",
                    headers={"Authorization": "Bearer cli-tok-v04"},
                ) as r:
                    assert r.status == 200
                    body = await r.json()
                    snippet = body.get("curl") or body.get("code") or ""
                    assert "BINARY_SECRET_PAYLOAD" not in snippet
                    assert "base64" not in snippet.lower()
                    assert "REDACTED_BINARY" in snippet
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_addon_blocks_mcp_port_after_host_mapping_and_on_server_connected(tmp_path: Path):
    data_dir = tmp_path / "data"
    certs_dir = tmp_path / "certs"
    data_dir.mkdir(parents=True, exist_ok=True)
    certs_dir.mkdir(parents=True, exist_ok=True)
    blobs = BlobStore(data_dir / "blobs")
    writer = StorageWriter(db_path=data_dir / "glassproxy.db", blob_store=blobs)
    ws_hub = WsHub(session_token="s", get_state=lambda: {"session_id": "s1", "recording": True})
    host_map = HostMappingStore(tmp_path / "host_mapping.json")
    host_map.replace(
        enabled=True,
        rules=[{"source_host": "evil-mcp.test", "target_host": "127.0.0.1", "target_port": 18889, "enabled": True}],
    )
    addon = GlassAddon(
        session_id="s1",
        writer=writer,
        ws_hub=ws_hub,
        ssl_rules=SslRuleStore(tmp_path / "ssl.json"),
        rewrite_rules=RewriteRuleStore(tmp_path / "rewrite.json"),
        breakpoints=None,  # type: ignore[arg-type]
        host_mapping=host_map,
        network_profile=None,  # type: ignore[arg-type]
        certs_dir=certs_dir,
        get_proxy_port=lambda: 8888,
        control_port=19999,
    )
    addon.set_mcp_port(18889)

    class _FakeServer:
        def __init__(self, address, peername=None):
            self.address = address
            self.sni = None
            self.peername = peername
            self.error = None

    class _FakeHookData:
        def __init__(self, server):
            self.server = server

    try:
        # 1. Host Mapping rewriting evil-mcp.test -> 127.0.0.1:18889 must be blocked in server_connect
        s1 = _FakeServer(("evil-mcp.test", 80))
        await addon.server_connect(_FakeHookData(s1))  # type: ignore[arg-type]
        assert s1.error and "forbidden" in s1.error.lower()

        # 2. Direct peer connection to 127.0.0.1:18889 must be blocked in server_connected
        s2 = _FakeServer(("any.test", 18889), peername=("127.0.0.1", 18889))
        addon.server_connected(_FakeHookData(s2))  # type: ignore[arg-type]
        assert s2.error and "forbidden" in s2.error.lower()
    finally:
        await writer.close()


def test_r3_structural_redaction_and_local_ip_probe_fail_closed(monkeypatch: pytest.MonkeyPatch):
    # R3-02: Content-Type `name=note` preceding Content-Disposition `name="password"` must NOT shadow password redaction
    mp_order = (
        "--bnd\r\n"
        "Content-Type: text/plain; name=note\r\n"
        'Content-Disposition: form-data; name="password"\r\n'
        "\r\n"
        "example-password-r3\r\n"
        "--bnd--\r\n"
    )
    redacted_order = redact_body_text(mp_order, "multipart/form-data; boundary=bnd")
    assert "example-password-r3" not in redacted_order
    assert "[REDACTED len=19]" in redacted_order

    # R3-03: Sensitive part-level headers inside multipart raw body must be redacted
    mp_part_hdr = (
        "--bnd\r\n"
        "Content-Disposition: form-data; name=file; filename=note.txt\r\n"
        "Authorization: Bearer example-part-secret\r\n"
        "Cookie: sid=part-cookie-secret\r\n"
        "\r\n"
        "file data\r\n"
        "--bnd--\r\n"
    )
    redacted_hdr = redact_body_text(mp_part_hdr, "multipart/form-data; boundary=bnd")
    assert "example-part-secret" not in redacted_hdr
    assert "part-cookie-secret" not in redacted_hdr
    assert "file data" not in redacted_hdr
    assert "Authorization: Bearer [REDACTED len=19]" in redacted_hdr
    assert "[REDACTED_ATTACHMENT len=9]" in redacted_hdr

    # R3-04: Case-insensitive HTTP(S) schemes and apostrophes inside URL paths in error_message
    detail = redact_flow_detail(
        {
            "url": "https://api.test/ok",
            "path": "/ok",
            "req_headers": [],
            "res_headers": [],
            "query_params": [],
            "error_message": (
                "Failed HTTPS://api.test/a?access_token=upper_sec_1 "
                "and https://api.test/O'Neil?access_token=apos_sec_2 "
                "and 'https://api.test/O'Neil?access_token=quoted_apos_sec_3'"
            ),
        }
    )
    err = detail["error_message"]
    assert "upper_sec_1" not in err
    assert "apos_sec_2" not in err
    assert "quoted_apos_sec_3" not in err
    assert "O'Neil" in err

    # R3-05: Truncated JSON event containing escaped `\n` and `\"` inside a sensitive value
    long_pem = "-----BEGIN KEY-----\\nsecret-line-1\\n\\\"quoted-secret\\\"" + ("x" * 70000)
    truncated_json = f'{{"private_key": "{long_pem}'[:4096]
    redacted_ev = redact_event_record(
        {"is_binary": False, "is_preview": True, "payload_text": truncated_json}
    )
    assert "secret-line-1" not in redacted_ev["payload_text"]
    assert "quoted-secret" not in redacted_ev["payload_text"]
    assert "[REDACTED len=" in redacted_ev["payload_text"]

    # R3-06: Transient socket OSError (EMFILE) during local IP probe must fail closed AND not poison cache
    target_ip = "198.51.100.42"
    composer_mod._LOCAL_IP_PROBE_CACHE.pop(target_ip, None)
    real_socket = socket.socket
    fail_mode = {"emfile": True}

    class _FlakySocket:
        def __init__(self, *args: Any, **kwargs: Any) -> None:
            if fail_mode["emfile"]:
                raise OSError(errno.EMFILE, "Too many open files")
            self._inner = real_socket(*args, **kwargs)

        def __enter__(self) -> Any:
            return self._inner.__enter__()

        def __exit__(self, *args: Any) -> Any:
            return self._inner.__exit__(*args)

    monkeypatch.setattr(composer_mod.socket, "socket", _FlakySocket)
    try:
        # During EMFILE: MUST fail closed (True) and NOT cache False
        assert is_blocked_self_ip(target_ip, include_own_lan=True) is True
        assert target_ip not in composer_mod._LOCAL_IP_PROBE_CACHE

        # After recovery: OS returns EADDRNOTAVAIL -> immediately allows and caches False
        fail_mode["emfile"] = False
        assert is_blocked_self_ip(target_ip, include_own_lan=True) is False
        assert composer_mod._LOCAL_IP_PROBE_CACHE[target_ip][1] is False
    finally:
        composer_mod._LOCAL_IP_PROBE_CACHE.pop(target_ip, None)
