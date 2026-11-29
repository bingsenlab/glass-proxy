"""Tests for loopback control plane Bearer Token auth, Origin allowlist, and WS first-frame auth."""

from __future__ import annotations

from pathlib import Path

import aiohttp
import pytest

from glass_engine.config import EngineConfig
from glass_engine.control import ControlServer, WsHub
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


class _DummyController:
    def __init__(self, session_id: str, ssl_rules_path: Path) -> None:
        self.session_id = session_id
        self.recording = True
        self.proxy_host = "127.0.0.1"
        self.proxy_port = 8888
        self.upstream_proxy: str | None = None
        self.local_capture: bool = False
        self.local_capture_filter: str = ""
        self.wireguard_enabled: bool = False
        self.wireguard_port: int = 51820
        self.cert_portal_port: int = 0
        self.ssl_rules = SslRuleStore(ssl_rules_path)

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled

    async def set_local_capture(self, enabled: bool, app_filter: str | None = None) -> dict[str, object]:
        self.local_capture = enabled
        if app_filter is not None:
            self.local_capture_filter = app_filter
        return {"enabled": self.local_capture, "app_filter": self.local_capture_filter}

    async def set_wireguard(self, enabled: bool, port: int | None = None) -> dict[str, object]:
        self.wireguard_enabled = enabled
        if port is not None:
            self.wireguard_port = port
        return {"enabled": self.wireguard_enabled, "port": self.wireguard_port}

    def get_wireguard_client_config(self, endpoint_ip: str) -> dict[str, object]:
        return {"enabled": self.wireguard_enabled, "endpoint": f"{endpoint_ip}:{self.wireguard_port}", "client_config": ""}

    async def set_cert_portal(self, enabled: bool) -> dict[str, object]:
        self.cert_portal_port = 19999 if enabled else 0
        return {"enabled": enabled, "port": self.cert_portal_port}

    def get_android_cert_hash(self) -> dict[str, str]:
        return {"hash": "00000000", "filename": "00000000.0", "pem_path": ""}

    async def clear_session(self) -> None:
        return None


@pytest.mark.asyncio
async def test_control_security_and_ws_first_frame_auth(tmp_path: Path) -> None:
    token = "test-secret-token-64hex"
    cfg = EngineConfig(
        session_token=token,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        control_port=0,
    )
    blob_store = BlobStore(cfg.blobs_dir)
    writer = StorageWriter(cfg.db_path, blob_store)
    await writer.create_session("s1", "S1")
    reader = StorageReader(cfg.db_path, blob_store)
    ctrl = _DummyController("s1", tmp_path / "ssl_rules.json")
    ws_hub = WsHub(session_token=token, get_state=lambda: {"session_id": ctrl.session_id, "recording": ctrl.recording})
    server = ControlServer(config=cfg, controller=ctrl, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    base = f"http://127.0.0.1:{port}"

    try:
        async with aiohttp.ClientSession() as client:
            # Missing token -> 401
            async with client.get(f"{base}/api/v1/health") as resp:
                assert resp.status == 401

            # Wrong token -> 401
            async with client.get(f"{base}/api/v1/health", headers={"Authorization": "Bearer wrong"}) as resp:
                assert resp.status == 401

            # Disallowed Origin -> 403
            async with client.get(
                f"{base}/api/v1/health",
                headers={"Authorization": f"Bearer {token}", "Origin": "https://evil.example.com"},
            ) as resp:
                assert resp.status == 403

            # Allowed Origin + valid token -> 200 + echoed CORS origin
            async with client.get(
                f"{base}/api/v1/health",
                headers={"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"},
            ) as resp:
                assert resp.status == 200
                assert resp.headers.get("Access-Control-Allow-Origin") == "http://localhost:1420"
                body = await resp.json()
                assert body["status"] == "ok"

            # WebSocket with invalid first-frame token -> closed with 4001
            async with client.ws_connect(
                f"ws://127.0.0.1:{port}/api/v1/ws",
                headers={"Origin": "http://localhost:1420"},
            ) as ws:
                await ws.send_json({"type": "auth", "token": "bad-token"})
                msg = await ws.receive()
                assert msg.type == aiohttp.WSMsgType.CLOSE
                assert ws.close_code == 4001

            # WebSocket with valid first-frame token -> auth_ok
            async with client.ws_connect(
                f"ws://127.0.0.1:{port}/api/v1/ws",
                headers={"Origin": "http://localhost:1420"},
            ) as ws:
                await ws.send_json({"type": "auth", "token": token})
                auth_resp = await ws.receive_json()
                assert auth_resp["type"] == "auth_ok"
                assert auth_resp["session_id"] == "s1"
    finally:
        await server.stop()
        await writer.close()
