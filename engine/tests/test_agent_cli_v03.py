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


@pytest.mark.asyncio
async def test_v03_review_round1_security_and_parity_regressions(tmp_path: Path) -> None:
    """Covers Round 1 audit fixes: body view/attachment/event/HAR/WS redaction, blanket SSL '*',
    Map Local protected paths, composer IPv6/subdomain loopback SSRF, truncated JSON fallback,
    numeric JSON secrets, TTL expiry, and profile bundle ephemeral exclusion."""
    from glass_engine.breakpoints import BreakpointManager
    from glass_engine.composer import _assert_not_control_plane
    from glass_engine.har import export_session_to_har
    from glass_engine.profile_bundle import export_rule_bundle
    from glass_engine.redaction import redact_body_text, redact_json_value

    # 1. Truncated JSON redaction fallback & numeric JSON secrets
    assert redact_json_value({"cvv": 987, "ok": True}) == {"cvv": "[REDACTED len=3]", "ok": True}
    truncated_json = '{"user":"alice","password":"super-secret-pw","cvv":432,"trailing":'
    redacted_trunc = redact_body_text(truncated_json, "application/json")
    assert "super-secret-pw" not in redacted_trunc
    assert "432" not in redacted_trunc
    assert "[REDACTED len=15]" in redacted_trunc
    assert "[REDACTED len=3]" in redacted_trunc

    # 2. Composer control-plane SSRF checks IPv4-mapped IPv6, *.localhost, shorthand 127.1
    for bad_host in ("::ffff:127.0.0.1", "sub.localhost", "localhost.localdomain", "127.1"):
        with pytest.raises(ValueError, match="control plane"):
            await _assert_not_control_plane(bad_host, 54321, 54321)

    # 3. Map Local protected file paths (Root CA / WireGuard / runtime.json / settings.json)
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir(parents=True)
    ca_pem = certs_dir / "mitmproxy-ca.pem"
    ca_pem.write_text("-----BEGIN PRIVATE KEY-----\nSECRET\n-----END PRIVATE KEY-----\n", encoding="utf-8")
    runtime_json = tmp_path / "runtime.json"
    runtime_json.write_text('{"cli_token":"secret-tok"}', encoding="utf-8")

    rw_store = RewriteRuleStore(
        tmp_path / "data" / "rewrite_rules.json",
        protected_paths=[certs_dir, runtime_json, tmp_path / "settings.json"],
    )
    with pytest.raises(ValueError, match="certificate keys or runtime secret"):
        rw_store.add_ephemeral_rule(
            kind="map_local",
            payload={"url_pattern": "example.com/*", "source_type": "file", "file_path": str(ca_pem)},
        )
    with pytest.raises(ValueError, match="certificate keys or runtime secret"):
        rw_store.add_ephemeral_rule(
            kind="map_local",
            payload={"url_pattern": "example.com/*", "source_type": "file", "file_path": str(runtime_json)},
        )
    # Round 2 R2-01: case-variant paths on macOS/Windows AND serve-time 403 enforcement
    import sys

    if sys.platform in ("darwin", "win32"):
        upper_ca = tmp_path / "CERTS" / "MITMPROXY-CA.PEM"
        upper_rt = tmp_path / "RUNTIME.JSON"
        for variant in (upper_ca, upper_rt):
            with pytest.raises(ValueError, match="certificate keys or runtime secret"):
                rw_store.add_ephemeral_rule(
                    kind="map_local",
                    payload={"url_pattern": "example.com/*", "source_type": "file", "file_path": str(variant)},
                )
        from glass_engine.rewrite_rules import MapLocalRule

        crafted_rule = MapLocalRule(
            id="crafted-ca",
            name="Crafted",
            url_pattern="example.com/*",
            source_type="file",
            file_path=str(upper_ca),
        )
        st_code, st_body, _ = rw_store.build_map_local_response(crafted_rule)
        assert st_code == 403
        assert b"BEGIN PRIVATE KEY" not in st_body

    # 4. Ephemeral rewrite rule TTL expiration
    rule_ttl, _ = rw_store.add_ephemeral_rule(
        kind="map_local",
        payload={"url_pattern": "ttl.example.com/*", "body_text": "temp"},
        ttl_seconds=1,
    )
    assert rw_store.match_map_local(method="GET", url="https://ttl.example.com/a", host="ttl.example.com", path="/a") is not None
    # Force expiry into the past and verify pruning removes it
    rw_store._ephemeral_local_rules[0].expires_at_ms = 1
    assert rw_store.prune_expired() is True
    assert rw_store.match_map_local(method="GET", url="https://ttl.example.com/a", host="ttl.example.com", path="/a") is None
    assert rule_ttl["ephemeral"] is True

    # 5. Profile bundle export must NOT leak ephemeral rewrite or SSL rules
    from types import SimpleNamespace

    ssl_store = SslRuleStore(tmp_path / "data" / "ssl_rules.json")
    ssl_store.toggle_domain(host="temp.example.com", enable=True, ephemeral=True)
    rw_store.add_ephemeral_rule(kind="map_local", payload={"url_pattern": "temp.example.com/*", "body_text": "hi"})
    ctrl_stub = SimpleNamespace(
        ssl_rules=ssl_store,
        rewrite_rules=rw_store,
        breakpoints=BreakpointManager(tmp_path / "data" / "bp_stub.json"),
        host_mapping=SimpleNamespace(snapshot=lambda: {"enabled": False, "entries": []}),
        network_profile=SimpleNamespace(snapshot=lambda: {"enabled": False, "presets": [], "active": False}),
    )
    bundle = export_rule_bundle(ctrl_stub)
    assert "ephemeral_rules" not in bundle["sections"]["ssl_rules"]
    assert all(not r.get("ephemeral") for r in bundle["sections"]["rewrite_rules"]["map_local_rules"])

    # 6. Full HTTP + WS security matrix
    db_path = tmp_path / "r1.db"
    blobs = BlobStore(tmp_path / "r1_blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    await writer.create_session("s-r1", "R1")

    boundary = "GlassBound123"
    multipart_body = (
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="password"\r\n\r\n'
        f"multipart-secret-pw\r\n"
        f"--{boundary}\r\n"
        f'Content-Disposition: form-data; name="note"\r\n\r\n'
        f"public-note\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")

    seq1 = writer.alloc_seq_id()
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq1,
            "id": "flow-r1-json",
            "session_id": "s-r1",
            "protocol": "https",
            "http_version": "HTTP/1.1",
            "method": "POST",
            "scheme": "https",
            "host": "api.example.com",
            "port": 443,
            "path": "/v1/auth?api_key=qs-secret-999",
            "url": "https://api.example.com/v1/auth?api_key=qs-secret-999",
            "status_code": 302,
            "reason": "Found",
            "state": "completed",
            "req_content_type": "application/json",
            "res_content_type": "application/json",
            "req_size_bytes": 42,
            "res_size_bytes": 44,
            "started_at_ms": 1_700_000_000_000,
            "req_headers": [["Authorization", "Bearer header-secret"]],
            "res_headers": [["Location", "https://app.example.com/cb?token=redir-secret"]],
        }
    )
    writer.enqueue_upsert_body(
        session_id="s-r1",
        seq_id=seq1,
        flow_id="flow-r1-json",
        side="request",
        encoding=None,
        content_type="application/json",
        decoded_bytes=b'{"password":"req-body-secret","user":"bob"}',
        raw_size_bytes=43,
    )
    writer.enqueue_upsert_body(
        session_id="s-r1",
        seq_id=seq1,
        flow_id="flow-r1-json",
        side="response",
        encoding=None,
        content_type="application/json",
        decoded_bytes=b'{"access_token":"res-body-secret","ok":true}',
        raw_size_bytes=44,
    )
    writer.enqueue_insert_event(
        session_id="s-r1",
        flow_id="flow-r1-json",
        seq=1,
        kind="sse",
        direction="in",
        timestamp_ms=1_700_000_000_100,
        payload_bytes=b'{"access_token":"sse-secret-tok","msg":"ok"}',
    )

    seq2 = writer.alloc_seq_id()
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq2,
            "id": "flow-r1-mp",
            "session_id": "s-r1",
            "protocol": "https",
            "http_version": "HTTP/1.1",
            "method": "POST",
            "scheme": "https",
            "host": "api.example.com",
            "port": 443,
            "path": "/v1/upload",
            "url": "https://api.example.com/v1/upload",
            "status_code": 200,
            "reason": "OK",
            "state": "completed",
            "req_content_type": f"multipart/form-data; boundary={boundary}",
            "req_size_bytes": len(multipart_body),
            "started_at_ms": 1_700_000_000_200,
            "req_headers": [["Content-Type", f"multipart/form-data; boundary={boundary}"]],
            "res_headers": [],
        }
    )
    writer.enqueue_upsert_body(
        session_id="s-r1",
        seq_id=seq2,
        flow_id="flow-r1-mp",
        side="request",
        encoding=None,
        content_type=f"multipart/form-data; boundary={boundary}",
        decoded_bytes=multipart_body,
        raw_size_bytes=len(multipart_body),
    )
    # Binary body containing embedded ASCII secret (R2-02)
    seq3 = writer.alloc_seq_id()
    bin_secret_body = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDRpassword=bin-embedded-secret\x00\xff"
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq3,
            "id": "flow-r1-bin",
            "session_id": "s-r1",
            "protocol": "https",
            "http_version": "HTTP/1.1",
            "method": "POST",
            "scheme": "https",
            "host": "api.example.com",
            "port": 443,
            "path": "/v1/bin",
            "url": "https://api.example.com/v1/bin",
            "status_code": 200,
            "reason": "OK",
            "state": "completed",
            "req_content_type": "application/octet-stream",
            "req_size_bytes": len(bin_secret_body),
            "started_at_ms": 1_700_000_000_300,
            "req_headers": [],
            "res_headers": [],
        }
    )
    writer.enqueue_upsert_body(
        session_id="s-r1",
        seq_id=seq3,
        flow_id="flow-r1-bin",
        side="request",
        encoding=None,
        content_type="application/octet-stream",
        decoded_bytes=bin_secret_body,
        raw_size_bytes=len(bin_secret_body),
    )
    await writer.flush()

    # HAR export with sanitize=True must redact URL, queryString, req/res JSON body, and redirectURL
    har_doc, count = export_session_to_har(reader, "s-r1", flow_ids=["flow-r1-json"], sanitize=True)
    assert count == 1
    har_entry = har_doc["log"]["entries"][0]
    assert "qs-secret-999" not in har_entry["request"]["url"]
    assert all("qs-secret-999" not in q["value"] for q in har_entry["request"]["queryString"])
    assert "req-body-secret" not in har_entry["request"]["postData"]["text"]
    assert "res-body-secret" not in har_entry["response"]["content"]["text"]
    assert "redir-secret" not in har_entry["response"]["redirectURL"]

    session_tok = "sess-r1-0123456789"
    host_tok = "host-r1-0123456789"
    cli_tok = "cli-r1-0123456789"
    cfg = EngineConfig(
        session_token=session_tok,
        host_token=host_tok,
        cli_token=cli_tok,
        agent_access_mode="debug",
        allow_cli_unredacted=False,
        data_dir=tmp_path / "data",
        certs_dir=certs_dir,
    )
    ws_hub = WsHub(
        session_token=session_tok,
        cli_token=cli_tok,
        agent_access_mode="debug",
        get_state=lambda: {"session_id": "s-r1", "recording": True},
    )
    controller = _FullTestController(tmp_path, writer, reader, ws_hub)
    controller.breakpoints = BreakpointManager(tmp_path / "bp_r1.json")
    controller.breakpoints.replace(
        enabled=True,
        rules=[{"id": "bp1", "url_pattern": "api.example.com/*", "break_request": True}],
    )
    rule_bp = controller.breakpoints.match_rule(
        phase="request", method="GET", url="https://api.example.com/s?token=bp-secret", host="api.example.com", path="/s?token=bp-secret"
    )
    assert rule_bp is not None
    controller.breakpoints.register_paused(
        flow_id="f-bp",
        seq_id=99,
        phase="request",
        rule=rule_bp,
        method="GET",
        url="https://api.example.com/s?token=bp-secret",
        host="api.example.com",
        path="/s?token=bp-secret",
        status_code=None,
        reason=None,
        headers=[],
        body_text="",
        body_is_binary=False,
        body_base64=None,
        content_type=None,
    )

    server = ControlServer(config=cfg, controller=controller, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    base = f"http://127.0.0.1:{port}"
    cli_h = {"Authorization": f"Bearer {cli_tok}"}
    sess_h = {"Authorization": f"Bearer {session_tok}", "Origin": "http://localhost:1420"}

    try:
        async with aiohttp.ClientSession() as client:
            # view=raw must be redacted; view=hex and view=base64 must return 403 REDACTION_ENFORCED
            async with client.get(f"{base}/api/v1/flows/flow-r1-json/body/request?view=raw", headers=cli_h) as r:
                assert r.status == 200
                body_raw = await r.json()
                assert "req-body-secret" not in body_raw["content"]
                assert body_raw["redacted"] is True
            for bad_view in ("hex", "base64"):
                async with client.get(f"{base}/api/v1/flows/flow-r1-json/body/request?view={bad_view}", headers=cli_h) as r:
                    assert r.status == 403
                    assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # R2-02: Binary body must return metadata placeholder on view=text and 403 on view=raw
            async with client.get(f"{base}/api/v1/flows/flow-r1-bin/body/request?view=text", headers=cli_h) as r:
                assert r.status == 200
                bin_txt = await r.json()
                assert bin_txt["is_binary"] is True
                assert bin_txt["returned_bytes"] == 0
                assert bin_txt["has_more"] is False
                assert "bin-embedded-secret" not in bin_txt["content"]
                assert "bytes binary" in bin_txt["content"]
            async with client.get(f"{base}/api/v1/flows/flow-r1-bin/body/request?view=raw", headers=cli_h) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # Attachment metadata must redact sensitive fields; raw attachment download must be 403 CLI_FORBIDDEN
            async with client.get(f"{base}/api/v1/flows/flow-r1-mp/attachments/request", headers=cli_h) as r:
                assert r.status == 200
                att = await r.json()
                pw_field = next(f for f in att["fields"] if f["name"] == "password")
                assert "multipart-secret-pw" not in pw_field["value"]
            async with client.get(f"{base}/api/v1/flows/flow-r1-json/attachments/request/body", headers=cli_h) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "CLI_FORBIDDEN"

            # Events & event payload must be redacted for CLI
            async with client.get(f"{base}/api/v1/flows/flow-r1-json/events", headers=cli_h) as r:
                assert r.status == 200
                ev_data = await r.json()
                assert "sse-secret-tok" not in ev_data["events"][0]["payload_text"]
                ev_id = ev_data["events"][0]["id"]
            async with client.get(f"{base}/api/v1/events/{ev_id}/payload", headers=cli_h) as r:
                assert r.status == 200
                ev_pay = await r.json()
                assert "sse-secret-tok" not in ev_pay["content"]
            # R2-02: offset=1 must NOT skip redaction by dropping leading '{'
            async with client.get(f"{base}/api/v1/events/{ev_id}/payload?offset=1", headers=cli_h) as r:
                assert r.status == 200
                ev_pay_off = await r.json()
                assert "sse-secret-tok" not in ev_pay_off["content"]
                assert ev_pay_off["offset"] == 1
                assert ev_pay_off["redacted"] is True

            # Breakpoints must hide paused items from CLI
            async with client.get(f"{base}/api/v1/breakpoints", headers=cli_h) as r:
                assert r.status == 200
                assert (await r.json())["paused"] == []

            # SSL toggle-domain must block blanket wildcards AND fnmatch `?`/`[...]` wildcards for CLI (R2-03)
            for bad_host in ("*", "*.*", "**:443", "?*", "[! ]*", "?*.*"):
                async with client.post(
                    f"{base}/api/v1/ssl-rules/toggle-domain",
                    headers=cli_h,
                    json={"host": bad_host, "enable": True},
                ) as r:
                    assert r.status == 403
                    assert (await r.json())["code"] == "CLI_FORBIDDEN"

            # WS role isolation: CLI must NOT receive hooks.changed or breakpoint.paused,
            # and MUST receive redacted flow.events while session receives raw
            ws_cli = await client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws")
            await ws_cli.send_json({"type": "auth", "token": cli_tok})
            assert (await ws_cli.receive_json())["role"] == "cli"

            ws_sess = await client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws", headers={"Origin": "http://localhost:1420"})
            await ws_sess.send_json({"type": "auth", "token": session_tok})
            assert (await ws_sess.receive_json())["role"] == "session"

            await ws_hub.broadcast_immediate({"type": "hooks.changed", "decrypt_hooks": {"hooks": [{"code": "SECRET_PY"}]}})
            await ws_hub.broadcast_immediate({"type": "breakpoint.paused", "item": {"url": "https://x?token=bp-leak"}})
            await ws_hub.broadcast_immediate({"type": "recording.changed", "recording": False})

            # Session sees all 3; CLI sees only recording.changed (no hooks/breakpoint leak!)
            sess_types = [(await asyncio.wait_for(ws_sess.receive_json(), timeout=2.0))["type"] for _ in range(3)]
            assert sess_types == ["hooks.changed", "breakpoint.paused", "recording.changed"]
            cli_msg = await asyncio.wait_for(ws_cli.receive_json(), timeout=2.0)
            assert cli_msg["type"] == "recording.changed"

            # WS flow.events must be redacted for CLI
            ws_hub.publish_flow_event("flow-r1-json", {"seq": 2, "is_binary": False, "payload_text": '{"password":"ws-evt-secret"}'})
            cli_ev = await asyncio.wait_for(ws_cli.receive_json(), timeout=2.0)
            sess_ev = await asyncio.wait_for(ws_sess.receive_json(), timeout=2.0)
            assert cli_ev["type"] == "flow.events"
            assert "ws-evt-secret" not in cli_ev["events"][0]["payload_text"]
            assert "ws-evt-secret" in sess_ev["events"][0]["payload_text"]

            await ws_cli.close()
            await ws_sess.close()
            # Keep sess_h used so linter stays clean
            async with client.get(f"{base}/api/v1/breakpoints", headers=sess_h) as r:
                assert len((await r.json())["paused"]) == 1
    finally:
        await server.stop()
        await writer.close()
