"""Comprehensive Phase 4 tests: Host Mapping, Throttling/Chaos, 7-lang Code Export, Rule Bundles, WS Frame Injection."""

from __future__ import annotations

import asyncio
import json
import time
from pathlib import Path

import aiohttp
from aiohttp import web
import pytest

from glass_engine.code_export import SUPPORTED_CODE_LANGUAGES, export_flow_code
from glass_engine.config import EngineConfig
from glass_engine.host_mapping import HostMappingStore, parse_hosts_text
from glass_engine.runner import EngineRunner
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


async def _start_local_test_server() -> tuple[web.AppRunner, int]:
    async def handle_hello(request: web.Request) -> web.Response:
        return web.json_response(
            {"ok": True, "host_header": request.headers.get("Host"), "path": request.path}
        )

    async def handle_ws(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(f"echo:{msg.data}")
            elif msg.type == aiohttp.WSMsgType.BINARY:
                await ws.send_bytes(b"echo:" + msg.data)
        return ws

    app = web.Application()
    app.router.add_get("/hello", handle_hello)
    app.router.add_get("/ws", handle_ws)
    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]
    return runner, port


def test_hosts_file_parser_and_wildcard_matching(tmp_path: Path) -> None:
    rules = parse_hosts_text(
        """
        # comment line
        127.0.0.1 api.staging.local www.staging.local # inline comment
        10.0.0.8 *.internal.dev
        127.0.0.1 localhost
        """
    )
    assert len(rules) == 3
    store = HostMappingStore(tmp_path / "host_mapping.json")
    snap, imported = store.import_hosts("127.0.0.1 api.demo.local\n10.0.0.5 *.dev.local")
    assert imported == 2
    assert len(snap["rules"]) == 2
    assert store.match("api.demo.local", 443) == ("127.0.0.1", 443)
    assert store.match("sub.dev.local", 8080) == ("10.0.0.5", 8080)
    assert store.match("other.com", 443) is None


@pytest.mark.asyncio
async def test_multi_language_code_export_all_7_languages(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    try:
        await writer.create_session("s1", "Code Export")
        seq = writer.alloc_seq_id()
        now_ms = int(time.time() * 1000)
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq,
                "id": "f-code",
                "session_id": "s1",
                "protocol": "https",
                "http_version": "HTTP/2",
                "method": "POST",
                "scheme": "https",
                "host": "api.example.com",
                "port": 443,
                "path": "/v1/orders",
                "url": "https://api.example.com/v1/orders",
                "status_code": 201,
                "reason": "Created",
                "state": "completed",
                "req_content_type": "application/json",
                "res_content_type": "application/json",
                "req_size_bytes": 21,
                "res_size_bytes": 10,
                "started_at_ms": now_ms,
                "ended_at_ms": now_ms + 10,
                "duration_ms": 10,
                "req_headers": [
                    ["Content-Type", "application/json"],
                    ["X-Custom", "value$1"],
                    ["Proxy-Authorization", "Basic c2VjcmV0"],
                ],
                "res_headers": [["Content-Type", "application/json"]],
                "client_ip": "127.0.0.1",
            }
        )
        writer.enqueue_upsert_body(
            session_id="s1",
            seq_id=seq,
            flow_id="f-code",
            side="request",
            encoding=None,
            content_type="application/json",
            decoded_bytes=b'{"sku":"A1","qty":2}',
            raw_size_bytes=20,
        )
        await writer.flush()

        for lang in SUPPORTED_CODE_LANGUAGES:
            snippet = export_flow_code(reader, "f-code", lang)
            assert snippet is not None and len(snippet) > 20
            assert "https://api.example.com/v1/orders" in snippet
            assert "Proxy-Authorization" not in snippet
            assert "X-Custom" in snippet

        # Dart Dio must escape `$` in strings so Dart doesn't interpolate `$1`
        dio = export_flow_code(reader, "f-code", "dart_dio")
        assert dio is not None and r"value\$1" in dio
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_e2e_phase4_host_mapping_chaos_bundles_and_ws_injection(tmp_path: Path) -> None:
    upstream_runner, upstream_port = await _start_local_test_server()
    token = "phase4-e2e-token"
    cfg = EngineConfig(
        session_token=token,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_port=0,
        enable_stdin_watchdog=False,
    )
    runner = EngineRunner(cfg)
    ready_ev = asyncio.Event()
    ready_payload: dict[str, object] = {}

    def _on_ready(payload: dict[str, object]) -> None:
        ready_payload.update(payload)
        ready_ev.set()

    task = asyncio.create_task(runner.run(on_ready=_on_ready))
    try:
        await asyncio.wait_for(ready_ev.wait(), timeout=15.0)
        control_port = int(ready_payload["control_port"])
        proxy_port = int(ready_payload["proxy_port"])
        base = f"http://127.0.0.1:{control_port}"
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        auth = {"Authorization": f"Bearer {token}"}

        async with aiohttp.ClientSession() as client:
            # 1. Host Mapping: map fake domain -> local upstream AND attempt mapping to control_port (must block!)
            async with client.put(
                f"{base}/api/v1/host-mapping",
                headers=auth,
                json={
                    "enabled": True,
                    "rules": [
                        {
                            "id": "hm-good",
                            "name": "Map fake domain",
                            "source_host": "fake.glass.test",
                            "source_port": 80,
                            "target_host": "127.0.0.1",
                            "target_port": upstream_port,
                            "enabled": True,
                        },
                        {
                            "id": "hm-evil",
                            "name": "Attempt control plane bypass",
                            "source_host": "evil.glass.test",
                            "source_port": 80,
                            "target_host": "127.0.0.1",
                            "target_port": control_port,
                            "enabled": True,
                        },
                    ],
                },
            ) as resp:
                assert resp.status == 200

            async with client.get("http://fake.glass.test/hello", proxy=proxy_url) as resp:
                assert resp.status == 200
                body = await resp.json()
                assert body["ok"] is True
                assert body["host_header"] == "fake.glass.test"

            # Control plane bypass via Host Mapping MUST fail (502/connection error, never 200/401 from control API)
            async with client.get("http://evil.glass.test/api/v1/health", proxy=proxy_url) as resp:
                assert resp.status == 502
                text = await resp.text()
                assert "control plane" in text.lower() or "forbidden" in text.lower()

            # 2. Network Chaos: inject HTTP 503 on `/hello`
            async with client.put(
                f"{base}/api/v1/network-profile",
                headers=auth,
                json={
                    "throttle_enabled": True,
                    "preset": "custom",
                    "latency_ms": 60,
                    "jitter_ms": 0,
                    "down_kbps": 0,
                    "up_kbps": 0,
                    "packet_loss_pct": 0,
                    "offline": False,
                    "chaos_enabled": True,
                    "chaos_rules": [
                        {
                            "id": "ch-503",
                            "name": "Fault 503",
                            "url_pattern": "fake.glass.test/hello",
                            "enabled": True,
                            "probability": 1.0,
                            "action": "status",
                            "status_code": 503,
                            "body_text": '{"chaos":true}',
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200
                np = await resp.json()
                assert np["active"] is True

            async with client.get("http://fake.glass.test/hello", proxy=proxy_url) as resp:
                assert resp.status == 503
                assert resp.headers.get("X-GlassProxy-Chaos") == "Fault 503"
                assert (await resp.json()) == {"chaos": True}

            # Reset throttling/chaos so WS test runs cleanly
            async with client.put(
                f"{base}/api/v1/network-profile",
                headers=auth,
                json={"throttle_enabled": False, "preset": "normal", "chaos_enabled": False, "chaos_rules": []},
            ) as resp:
                assert resp.status == 200

            # 3. Rule Bundle export (hooks excluded by default) & import (merge + skip hooks unless allow_hooks=True)
            async with client.post(f"{base}/api/v1/rules-bundle/export", headers=auth, json={}) as resp:
                assert resp.status == 200
                bundle = await resp.json()
                assert bundle["schema_version"] == 1
                assert "host_mapping" in bundle["sections"]
                assert "decrypt_hooks" not in bundle["sections"]

            # Inject a decrypt_hooks section and verify allow_hooks=False skips it safely
            bundle["sections"]["decrypt_hooks"] = {
                "enabled": True,
                "hooks": [
                    {
                        "id": "h-bundle-1",
                        "name": "Bundled Hook",
                        "url_pattern": "*.example.com/*",
                        "code": "def decrypt(ctx):\n    return ctx['body_text']\n",
                        "enabled": True,
                        "is_regex": False,
                        "side": "response",
                        "timeout_ms": 2000,
                    }
                ],
            }
            async with client.post(
                f"{base}/api/v1/rules-bundle/import",
                headers=auth,
                json={"bundle": bundle, "mode": "merge", "allow_hooks": False},
            ) as resp:
                assert resp.status == 200
                imp = await resp.json()
                assert imp["skipped_hooks"] is True
                assert "decrypt_hooks" not in imp["imported_sections"]

            async with client.post(
                f"{base}/api/v1/rules-bundle/import",
                headers=auth,
                json={"bundle": bundle, "mode": "merge", "allow_hooks": True},
            ) as resp:
                assert resp.status == 200
                imp2 = await resp.json()
                assert imp2["skipped_hooks"] is False
                assert "decrypt_hooks" in imp2["imported_sections"]

            # 4. Multi-language Code Export REST endpoint (wait for 30ms SQLite writer batch commit)
            first_flow_id = None
            for _ in range(20):
                async with client.get(f"{base}/api/v1/flows", headers=auth) as resp:
                    flows_data = await resp.json()
                    if flows_data["items"]:
                        first_flow_id = flows_data["items"][0]["id"]
                        break
                await asyncio.sleep(0.03)
            assert first_flow_id is not None
            async with client.get(
                f"{base}/api/v1/flows/{first_flow_id}/export/code?lang=python_requests",
                headers=auth,
            ) as resp:
                assert resp.status == 200
                code_res = await resp.json()
                assert "import requests" in code_res["code"]

            # 5. Live WebSocket Active Frame Injection (to_server & to_client + 409 after close)
            async with client.ws_connect(f"http://127.0.0.1:{upstream_port}/ws", proxy=proxy_url) as ws:
                await ws.send_str("ping-1")
                msg1 = await ws.receive_str(timeout=5.0)
                assert msg1 == "echo:ping-1"

                # Locate the active WS flow ID via control API
                ws_flow_id = None
                for _ in range(20):
                    async with client.get(f"{base}/api/v1/flows?protocol=ws", headers=auth) as resp:
                        ws_list = (await resp.json())["items"]
                        if ws_list:
                            ws_flow_id = ws_list[0]["id"]
                            break
                    await asyncio.sleep(0.05)
                assert ws_flow_id is not None

                # Inject frame Client -> Server (server echoes it back to client!)
                async with client.post(
                    f"{base}/api/v1/flows/{ws_flow_id}/ws/send",
                    headers=auth,
                    json={"direction": "to_server", "opcode": "text", "text": "injected-up"},
                ) as resp:
                    assert resp.status == 200, await resp.text()
                echoed = await ws.receive_str(timeout=5.0)
                assert echoed == "echo:injected-up"

                # Inject frame Server -> Client (client receives directly!)
                async with client.post(
                    f"{base}/api/v1/flows/{ws_flow_id}/ws/send",
                    headers=auth,
                    json={"direction": "to_client", "opcode": "text", "text": "injected-down"},
                ) as resp:
                    assert resp.status == 200, await resp.text()
                direct = await ws.receive_str(timeout=5.0)
                assert direct == "injected-down"

            # After WS closes, injection must return 409 Conflict
            await asyncio.sleep(0.15)
            async with client.post(
                f"{base}/api/v1/flows/{ws_flow_id}/ws/send",
                headers=auth,
                json={"direction": "to_server", "opcode": "text", "text": "after-close"},
            ) as resp:
                assert resp.status == 409
    finally:
        runner.request_shutdown()
        await asyncio.wait_for(task, timeout=10.0)
        await upstream_runner.cleanup()
