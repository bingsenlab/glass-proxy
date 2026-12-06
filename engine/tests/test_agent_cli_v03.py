"""Tests for v0.3 Engine M2: 3-tier auth, redaction, ephemeral rules, and composer guards."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path
from typing import Any

import aiohttp
import pytest

from glass_engine.composer import execute_composed_request, repeat_existing_flow
from glass_engine.config import EngineConfig
from glass_engine.control import ControlServer, WsHub
from glass_engine.redaction import (
    build_json_outline,
    redact_body_text,
    redact_header_value,
    redact_url,
)
from glass_engine.rewrite_rules import RewriteRuleStore
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


class _FullTestController:
    def __init__(self, tmp_path: Path, writer: StorageWriter, reader: StorageReader, ws_hub: WsHub) -> None:
        self.session_id = "sess-1"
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
        self.ssl_rules = SslRuleStore(tmp_path / "ssl_rules.json")
        self.rewrite_rules = RewriteRuleStore(tmp_path / "rewrite_rules.json")
        self._writer = writer
        self._reader = reader
        self._ws_hub = ws_hub

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled

    async def create_new_session(self, name: str | None = None) -> dict[str, Any]:
        sid = f"sess-{int(time.time() * 1000)}"
        await self._writer.create_session(sid, name or "CLI Session")
        self.session_id = sid
        return {"id": sid, "name": name or "CLI Session"}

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
            follow_redirects=bool(payload.get("follow_redirects", False)),
            tags=extra_tags,
            control_port=self.control_port,
        )

    async def repeat_flow(
        self,
        flow_id: str,
        *,
        extra_tags: list[str] | None = None,
    ) -> dict[str, Any]:
        return await repeat_existing_flow(
            flow_id=flow_id,
            session_id=self.session_id,
            reader=self._reader,
            writer=self._writer,
            ws_hub=self._ws_hub,
            extra_tags=extra_tags,
            control_port=self.control_port,
        )


def test_redaction_primitives_and_json_outline() -> None:
    assert redact_header_value("Authorization", "Bearer super-secret-jwt-123") == "Bearer [REDACTED len=20]"
    assert redact_header_value("Cookie", "sid=abc123") == "[REDACTED len=10]"
    assert redact_header_value("Authorization", "Bearer abc", reveal_headers={"authorization"}) == "Bearer abc"
    assert redact_header_value("Content-Type", "application/json") == "application/json"

    redacted_u = redact_url("https://api.example.com/v1/items?page=2&access_token=topsecret&sig=12345")
    assert "page=2" in redacted_u
    assert "topsecret" not in redacted_u
    assert "12345" not in redacted_u
    assert "REDACTED" in redacted_u

    raw_json = json.dumps(
        {
            "code": 40101,
            "message": "Invalid credentials",
            "user": {"name": "alice", "password": "my-password", "accessToken": "tok-xyz"},
        }
    )
    redacted_body = redact_body_text(raw_json, "application/json")
    assert "my-password" not in redacted_body
    assert "tok-xyz" not in redacted_body
    assert "alice" in redacted_body
    assert "REDACTED len=11" in redacted_body

    outline = build_json_outline(raw_json.encode("utf-8"), "application/json", redact=True)
    assert outline is not None
    assert outline["root_type"] == "object"
    assert outline["diagnostics"]["code"] == 40101
    assert outline["diagnostics"]["message"] == "Invalid credentials"


def test_ephemeral_rewrite_and_ssl_rules_do_not_pollute_disk(tmp_path: Path) -> None:
    rewrite_path = tmp_path / "rewrite_rules.json"
    rw = RewriteRuleStore(rewrite_path)
    rw.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[
            {
                "id": "persisted-1",
                "name": "Persisted Mock",
                "url_pattern": "https://api.example.com/v1/orders",
                "status_code": 200,
                "body_text": '{"source":"persisted"}',
            }
        ],
        map_remote_rules=[],
    )

    ephemeral_rule, snap = rw.add_ephemeral_rule(
        kind="map_local",
        payload={
            "name": "Temp 500",
            "url_pattern": "https://api.example.com/v1/orders",
            "status_code": 500,
            "body_text": '{"source":"ephemeral"}',
        },
        source="agent",
        ttl_seconds=60,
    )
    assert ephemeral_rule["ephemeral"] is True
    assert ephemeral_rule["source"] == "agent"
    assert snap["ephemeral_count"] == 1

    # Ephemeral rule takes precedence over persisted rule
    matched = rw.match_map_local(
        method="GET",
        url="https://api.example.com/v1/orders",
        host="api.example.com",
        path="/v1/orders",
    )
    assert matched is not None
    assert matched.id == ephemeral_rule["id"]
    assert matched.status_code == 500

    # Persisted JSON file must NOT contain ephemeral rule
    disk_data = json.loads(rewrite_path.read_text(encoding="utf-8"))
    assert len(disk_data["map_local_rules"]) == 1
    assert disk_data["map_local_rules"][0]["id"] == "persisted-1"

    # GUI saving persisted rules preserves ephemeral rules
    rw.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=snap["map_local_rules"],
        map_remote_rules=[],
    )
    assert rw.ephemeral_count() == 1
    assert len(json.loads(rewrite_path.read_text(encoding="utf-8"))["map_local_rules"]) == 1

    # Clearing ephemeral restores fallback to persisted rule
    cleared, _ = rw.clear_ephemeral()
    assert cleared == 1
    matched_after = rw.match_map_local(
        method="GET",
        url="https://api.example.com/v1/orders",
        host="api.example.com",
        path="/v1/orders",
    )
    assert matched_after is not None
    assert matched_after.id == "persisted-1"

    # Ephemeral SSL rule overrides persisted allowlist without writing to disk
    ssl_path = tmp_path / "ssl_rules.json"
    ssl = SslRuleStore(ssl_path)
    assert ssl.should_decrypt("api.dev.local", 443) is False
    snap_ssl = ssl.toggle_domain(host="api.dev.local", enable=True, ephemeral=True, source="agent")
    assert ssl.should_decrypt("api.dev.local", 443) is True
    assert len(snap_ssl["ephemeral_rules"]) == 1
    assert not ssl_path.exists()

    # Persisting clears the ephemeral override on the same pattern
    snap_persisted = ssl.toggle_domain(host="api.dev.local", enable=True, ephemeral=False, source="agent")
    assert len(snap_persisted["ephemeral_rules"]) == 0
    assert ssl_path.exists()
    assert ssl.should_decrypt("api.dev.local", 443) is True

    # Ephemeral disable overrides persisted include rule
    ssl.toggle_domain(host="api.dev.local", enable=False, ephemeral=True, source="agent")
    assert ssl.should_decrypt("api.dev.local", 443) is False
    removed, _ = ssl.clear_ephemeral()
    assert removed == 1
    assert ssl.should_decrypt("api.dev.local", 443) is True


@pytest.mark.asyncio
async def test_three_tier_auth_redaction_and_mutating_guard(tmp_path: Path) -> None:
    session_token = "sess-token-0123456789abcdef"
    host_token = "host-token-0123456789abcdef"
    cli_token = "cli-token-0123456789abcdef"

    cfg = EngineConfig(
        session_token=session_token,
        host_token=host_token,
        cli_token=cli_token,
        agent_access_mode="read",
        allow_cli_unredacted=True,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        control_port=0,
    )
    blob_store = BlobStore(cfg.blobs_dir)
    writer = StorageWriter(cfg.db_path, blob_store)
    await writer.create_session("sess-1", "Default")
    reader = StorageReader(cfg.db_path, blob_store)

    # Seed a flow with sensitive headers, query token, and JSON secret
    seq_id = writer.alloc_seq_id()
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq_id,
            "id": "flow-post-1",
            "session_id": "sess-1",
            "protocol": "http",
            "http_version": "HTTP/1.1",
            "method": "POST",
            "scheme": "http",
            "host": "127.0.0.1",
            "port": 9999,
            "path": "/v1/login?api_key=secret-key-99&lang=zh",
            "url": "http://127.0.0.1:9999/v1/login?api_key=secret-key-99&lang=zh",
            "status_code": 401,
            "reason": "Unauthorized",
            "state": "completed",
            "req_content_type": "application/json",
            "res_content_type": "application/json",
            "req_size_bytes": 64,
            "res_size_bytes": 64,
            "started_at_ms": int(time.time() * 1000),
            "ended_at_ms": int(time.time() * 1000),
            "duration_ms": 12,
            "req_headers": [
                ["Authorization", "Bearer super-secret-token"],
                ["Cookie", "session=xyz789"],
                ["X-Request-Id", "req-42"],
            ],
            "res_headers": [["Set-Cookie", "sid=new-secret"], ["Content-Type", "application/json"]],
            "client_ip": "127.0.0.1",
            "server_ip": "127.0.0.1",
            "tls_version": None,
            "tls_alpn": None,
            "tls_error_category": None,
            "error_message": None,
            "is_req_streamed": False,
            "is_res_streamed": False,
            "event_count": 0,
            "app_name": None,
            "tags": [],
        }
    )
    req_json = json.dumps({"username": "bob", "password": "hunter2-secret"}).encode("utf-8")
    writer.enqueue_upsert_body(
        session_id="sess-1",
        seq_id=seq_id,
        flow_id="flow-post-1",
        side="request",
        encoding=None,
        content_type="application/json",
        decoded_bytes=req_json,
        raw_size_bytes=len(req_json),
        is_truncated=False,
    )
    await writer.flush()

    # Spin up a tiny local echo server for safe GET/POST composer verification
    async def _echo_handler(request: aiohttp.web.Request) -> aiohttp.web.Response:
        return aiohttp.web.json_response({"ok": True, "method": request.method, "access_token": "echo-secret"})

    echo_app = aiohttp.web.Application()
    echo_app.router.add_route("*", "/echo", _echo_handler)
    echo_runner = aiohttp.web.AppRunner(echo_app)
    await echo_runner.setup()
    echo_site = aiohttp.web.TCPSite(echo_runner, "127.0.0.1", 0)
    await echo_site.start()
    echo_port = int(echo_site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    ws_hub = WsHub(
        session_token=session_token,
        cli_token=cli_token,
        agent_access_mode="read",
        get_state=lambda: {"session_id": "sess-1", "recording": True},
    )
    ctrl = _FullTestController(tmp_path, writer, reader, ws_hub)
    server = ControlServer(config=cfg, controller=ctrl, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    ctrl.control_port = port
    base = f"http://127.0.0.1:{port}"
    cli_headers = {"Authorization": f"Bearer {cli_token}"}
    sess_headers = {"Authorization": f"Bearer {session_token}"}
    host_headers = {"Authorization": f"Bearer {session_token}", "X-Glass-Host-Token": host_token}

    try:
        async with aiohttp.ClientSession() as client:
            # 1. Browser Origin forbidden for CLI token
            async with client.get(
                f"{base}/api/v1/health",
                headers={**cli_headers, "Origin": "http://localhost:1420"},
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "CLI_ORIGIN_FORBIDDEN"

            # 2. In `read` mode, CLI can read flows (redacted by default) but cannot write
            async with client.get(f"{base}/api/v1/flows", headers=cli_headers) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["redacted"] is True
                assert "secret-key-99" not in data["items"][0]["url"]
                assert "lang=zh" in data["items"][0]["url"]

            async with client.get(f"{base}/api/v1/flows/flow-post-1", headers=cli_headers) as resp:
                assert resp.status == 200
                detail = await resp.json()
                assert detail["redacted"] is True
                hdrs = dict(detail["req_headers"])
                assert hdrs["Authorization"].startswith("Bearer [REDACTED")
                assert hdrs["Cookie"].startswith("[REDACTED")
                assert hdrs["X-Request-Id"] == "req-42"

            async with client.get(f"{base}/api/v1/flows/flow-post-1/body/request", headers=cli_headers) as resp:
                assert resp.status == 200
                body_res = await resp.json()
                assert body_res["redacted"] is True
                assert "hunter2-secret" not in body_res["content"]
                assert "bob" in body_res["content"]

            async with client.get(f"{base}/api/v1/flows/flow-post-1/export/curl", headers=cli_headers) as resp:
                assert resp.status == 200
                curl_res = await resp.json()
                assert curl_res["redacted"] is True
                assert "super-secret-token" not in curl_res["curl"]
                assert "hunter2-secret" not in curl_res["curl"]

            # Explicit reveal_headers works while allow_cli_unredacted=True
            async with client.get(
                f"{base}/api/v1/flows/flow-post-1?reveal_headers=authorization",
                headers=cli_headers,
            ) as resp:
                assert resp.status == 200
                detail = await resp.json()
                hdrs = dict(detail["req_headers"])
                assert hdrs["Authorization"] == "Bearer super-secret-token"
                assert hdrs["Cookie"].startswith("[REDACTED")

            # Write blocked in `read` mode
            async with client.post(
                f"{base}/api/v1/rewrite-rules/ephemeral",
                headers=cli_headers,
                json={"url_pattern": "https://api.example.com/*", "status_code": 500},
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "CLI_FORBIDDEN"

            # 3. Host-only hot-update requires host_token (session-only rejected)
            async with client.post(
                f"{base}/api/v1/host/agent-access",
                headers=sess_headers,
                json={"access_mode": "debug"},
            ) as resp:
                assert resp.status == 403

            # Upgrade to `debug` and lock down unredacted responses
            async with client.post(
                f"{base}/api/v1/host/agent-access",
                headers=host_headers,
                json={"access_mode": "debug", "allow_cli_unredacted": False},
            ) as resp:
                assert resp.status == 200
                assert (await resp.json())["access_mode"] == "debug"

            # Unredacted request now rejected with REDACTION_ENFORCED
            async with client.get(f"{base}/api/v1/flows/flow-post-1?redact=false", headers=cli_headers) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "REDACTION_ENFORCED"

            # Permanently forbidden endpoints remain blocked even in `debug` mode
            for method, path in [
                ("PUT", "/api/v1/ssl-rules"),
                ("PUT", "/api/v1/rewrite-rules"),
                ("PUT", "/api/v1/hooks"),
                ("POST", "/api/v1/hooks/test"),
                ("POST", "/api/v1/control/local-capture"),
                ("DELETE", "/api/v1/sessions/sess-1"),
                ("POST", "/api/v1/cert/export"),
            ]:
                async with client.request(method, f"{base}{path}", headers=cli_headers, json={}) as resp:
                    assert resp.status == 403, f"expected 403 for {method} {path}"
                    assert (await resp.json())["code"] == "CLI_FORBIDDEN"

            # 4. Ephemeral mock & SSL work in `debug` mode
            async with client.post(
                f"{base}/api/v1/rewrite-rules/ephemeral",
                headers=cli_headers,
                json={"url_pattern": "https://api.example.com/v1/pay", "status_code": 503, "ttl_seconds": 120},
            ) as resp:
                assert resp.status == 201
                created = await resp.json()
                rule_id = created["rule"]["id"]
                assert created["rule"]["ephemeral"] is True

            async with client.delete(f"{base}/api/v1/rewrite-rules/ephemeral/{rule_id}", headers=cli_headers) as resp:
                assert resp.status == 200

            async with client.post(
                f"{base}/api/v1/ssl-rules/toggle-domain",
                headers=cli_headers,
                json={"host": "api.sandbox.local", "enable": True},
            ) as resp:
                assert resp.status == 200
                snap = await resp.json()
                assert len(snap["ephemeral_rules"]) == 1
                assert not (tmp_path / "ssl_rules.json").exists()

            # 5. Composer/replay mutating guard & self-loop block
            async with client.post(
                f"{base}/api/v1/compose",
                headers=cli_headers,
                json={"method": "POST", "url": f"http://127.0.0.1:{echo_port}/echo"},
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "MUTATING_REQUIRES_CONFIRMATION"

            async with client.post(
                f"{base}/api/v1/flows/flow-post-1/repeat",
                headers=cli_headers,
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "MUTATING_REQUIRES_CONFIRMATION"

            # Safe GET compose succeeds, gets `agent` tag, and redacts response JSON secret
            async with client.post(
                f"{base}/api/v1/compose",
                headers=cli_headers,
                json={"method": "GET", "url": f"http://127.0.0.1:{echo_port}/echo"},
            ) as resp:
                assert resp.status == 200
                comp = await resp.json()
                assert comp["status_code"] == 200
                assert "echo-secret" not in comp["body_text"]
                comp_detail = reader.get_flow_detail(comp["flow_id"])
                assert comp_detail is not None
                assert "agent" in comp_detail["tags"]

            # Mutating POST with allow_mutating=true succeeds
            async with client.post(
                f"{base}/api/v1/compose",
                headers=cli_headers,
                json={"method": "POST", "url": f"http://127.0.0.1:{echo_port}/echo", "allow_mutating": True},
            ) as resp:
                assert resp.status == 200
                assert (await resp.json())["status_code"] == 200

            # Targeting GlassProxy's own control port is blocked
            async with client.post(
                f"{base}/api/v1/compose",
                headers=cli_headers,
                json={"method": "GET", "url": f"http://127.0.0.1:{port}/api/v1/health"},
            ) as resp:
                assert resp.status == 400
                assert "control plane" in (await resp.json())["error"].lower()

            # 6. CLI WebSocket auth & immediate disconnect on token rotation
            ws = await client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws")
            await ws.send_json({"type": "auth", "token": cli_token})
            auth_ok = await ws.receive_json()
            assert auth_ok["type"] == "auth_ok"
            assert auth_ok["role"] == "cli"

            # Rotate CLI token via host endpoint -> old WS closed & old token rejected
            new_cli_token = "cli-token-rotated-9876543210"
            async with client.post(
                f"{base}/api/v1/host/agent-access",
                headers=host_headers,
                json={"cli_token": new_cli_token},
            ) as resp:
                assert resp.status == 200
                assert (await resp.json())["disconnected_cli_ws"] == 1

            close_msg = await asyncio.wait_for(ws.receive(), timeout=2.0)
            assert close_msg.type in (aiohttp.WSMsgType.CLOSE, aiohttp.WSMsgType.CLOSED)
            await ws.close()

            async with client.get(f"{base}/api/v1/health", headers=cli_headers) as resp:
                assert resp.status == 401
            async with client.get(
                f"{base}/api/v1/health",
                headers={"Authorization": f"Bearer {new_cli_token}"},
            ) as resp:
                assert resp.status == 200
    finally:
        await echo_runner.cleanup()
        await server.stop()
        await writer.close()
