"""Phase 3 tests: Map Local/Remote, Breakpoints, Compose/Repeat, Protobuf/gRPC, Decrypt Hooks, and DB migration."""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import sqlite3
import struct
import sys
from pathlib import Path

import aiohttp
from aiohttp import web
import pytest
from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from glass_engine.breakpoints import BreakpointManager
from glass_engine.protobuf_codec import (
    ProtoSchemaStore,
    decode_blind_message,
    parse_proto_source,
)
from glass_engine.rewrite_rules import RewriteRuleStore, compute_remote_target_url
from glass_engine.script_hooks import DecryptHookStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter, init_db


def _encode_varint(n: int) -> bytes:
    out = bytearray()
    if n < 0:
        n &= 0xFFFFFFFFFFFFFFFF
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def _pb_field_varint(field_num: int, val: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(val)


def _pb_field_bytes(field_num: int, data: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(data)) + data


def _pb_field_double(field_num: int, val: float) -> bytes:
    return _encode_varint((field_num << 3) | 1) + struct.pack("<d", val)


def _grpc_frame(payload: bytes, *, compressed: bool = False) -> bytes:
    body = gzip.compress(payload) if compressed else payload
    return bytes([1 if compressed else 0]) + len(body).to_bytes(4, "big") + body


def _build_sample_order_pb() -> bytes:
    # Nested Item { string sku = 1; int32 qty = 2; }
    item = _pb_field_bytes(1, b"BTC-USDT") + _pb_field_varint(2, 3)
    # Map entry { string key = 1; int32 value = 2; }
    meta_entry = _pb_field_bytes(1, b"env") + _pb_field_varint(2, 42)
    # Packed repeated int32 scores = 6
    packed_scores = _encode_varint(10) + _encode_varint(20) + _encode_varint(30)
    # Order { int64 id = 1; string symbol = 2; double price = 3; Status status = 4; Item item = 5; repeated int32 scores = 6; map<string,int32> meta = 7; sint32 delta = 8; }
    delta_zigzag = (-15 << 1) ^ (-15 >> 31)
    return (
        _pb_field_varint(1, 987654321)
        + _pb_field_bytes(2, b"ETH-USDC")
        + _pb_field_double(3, 3125.5)
        + _pb_field_varint(4, 2)
        + _pb_field_bytes(5, item)
        + _pb_field_bytes(6, packed_scores)
        + _pb_field_bytes(7, meta_entry)
        + _pb_field_varint(8, delta_zigzag & 0xFFFFFFFF)
    )


SAMPLE_ORDER_PROTO = """
syntax = "proto3";
package trade.v1;

enum OrderStatus {
  UNKNOWN = 0;
  OPEN = 1;
  FILLED = 2;
}

message Order {
  message Item {
    string sku = 1;
    int32 qty = 2;
  }
  int64 id = 1;
  string symbol = 2;
  double price = 3;
  OrderStatus status = 4;
  Item item = 5;
  repeated int32 scores = 6;
  map<string, int32> meta = 7;
  sint32 delta = 8;
}

message GetOrderReq {
  int64 id = 1;
}

service OrderService {
  rpc GetOrder (GetOrderReq) returns (Order);
}
"""


def test_rewrite_rules_matching_and_persistence(tmp_path: Path) -> None:
    rules_path = tmp_path / "rewrite_rules.json"
    mock_file = tmp_path / "mock.json"
    mock_file.write_text('{"from_file": true}', encoding="utf-8")

    store = RewriteRuleStore(rules_path)
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[
            {
                "id": "ml-inline",
                "name": "Inline Mock",
                "url_pattern": "api.example.com/v1/mock*",
                "methods": ["GET"],
                "status_code": 201,
                "content_type": "application/json",
                "headers": [["X-Test", "1"]],
                "source_type": "inline",
                "body_text": '{"ok": true}',
            },
            {
                "id": "ml-file",
                "name": "File Mock",
                "url_pattern": "/v1/file-mock",
                "source_type": "file",
                "file_path": str(mock_file),
            },
        ],
        map_remote_rules=[
            {
                "id": "mr-1",
                "name": "Prod to Local",
                "url_pattern": "api.prod.com/v1/*",
                "target_url": "http://127.0.0.1:9000/local-v2",
                "preserve_path": True,
            }
        ],
    )

    # Reload from disk to verify atomic persistence
    reloaded = RewriteRuleStore(rules_path)
    ml = reloaded.match_map_local(
        method="GET",
        url="https://api.example.com/v1/mock/items?a=1",
        host="api.example.com",
        path="/v1/mock/items?a=1",
    )
    assert ml is not None and ml.id == "ml-inline"
    assert reloaded.match_map_local(
        method="POST",
        url="https://api.example.com/v1/mock/items",
        host="api.example.com",
        path="/v1/mock/items",
    ) is None

    status, body, hdrs = reloaded.build_map_local_response(ml)
    assert status == 201
    assert body == b'{"ok": true}'
    assert ("X-Test", "1") in hdrs

    ml_file = reloaded.match_map_local(
        method="GET",
        url="https://any.host/v1/file-mock",
        host="any.host",
        path="/v1/file-mock",
    )
    assert ml_file is not None
    status2, body2, _ = reloaded.build_map_local_response(ml_file)
    assert status2 == 200
    assert json.loads(body2) == {"from_file": True}

    mr = reloaded.match_map_remote(
        method="POST",
        url="https://api.prod.com/v1/orders/42?sort=desc",
        host="api.prod.com",
        path="/v1/orders/42?sort=desc",
    )
    assert mr is not None
    rewritten = compute_remote_target_url(mr, "https://api.prod.com/v1/orders/42?sort=desc")
    assert rewritten == "http://127.0.0.1:9000/local-v2/orders/42?sort=desc"


@pytest.mark.asyncio
async def test_breakpoints_rule_matching_and_async_pause_resume(tmp_path: Path) -> None:
    mgr = BreakpointManager(tmp_path / "breakpoints.json")
    mgr.replace(
        enabled=True,
        rules=[
            {
                "id": "bp-1",
                "name": "Orders BP",
                "url_pattern": "api.example.com/orders*",
                "methods": ["POST"],
                "break_request": True,
                "break_response": False,
            }
        ],
    )
    rule = mgr.match_rule(
        phase="request",
        method="POST",
        url="https://api.example.com/orders/new",
        host="api.example.com",
        path="/orders/new",
    )
    assert rule is not None and rule.id == "bp-1"
    assert mgr.match_rule(
        phase="response",
        method="POST",
        url="https://api.example.com/orders/new",
        host="api.example.com",
        path="/orders/new",
    ) is None

    entry = mgr.register_paused(
        flow_id="flow-1",
        seq_id=7,
        phase="request",
        rule=rule,
        method="POST",
        url="https://api.example.com/orders/new",
        host="api.example.com",
        path="/orders/new",
        status_code=None,
        reason=None,
        headers=[["Content-Type", "application/json"]],
        body_text='{"qty": 1}',
        body_is_binary=False,
        body_base64=None,
        content_type="application/json",
    )
    assert len(mgr.list_paused()) == 1
    assert mgr.get_paused("flow-1") is not None

    async def _release() -> None:
        await asyncio.sleep(0.02)
        mgr.resolve("flow-1", action="resume", modifications={"body_text": '{"qty": 99}'})

    asyncio.create_task(_release())
    await asyncio.wait_for(entry.event.wait(), timeout=2.0)
    assert entry.decision["action"] == "resume"
    assert entry.decision["modifications"]["body_text"] == '{"qty": 99}'
    assert mgr.list_paused() == []


def test_protobuf_blind_schema_and_grpc_decoding(tmp_path: Path) -> None:
    pb = _build_sample_order_pb()

    # 1. Blind schema-less decode
    blind = decode_blind_message(pb)
    assert blind["1"] == 987654321
    assert blind["2"] == "ETH-USDC"
    assert isinstance(blind["3"], dict) and abs(blind["3"]["double"] - 3125.5) < 1e-6
    assert blind["5"] == {"1": "BTC-USDT", "2": 3}

    # 2. Pure-Python .proto parsing + gRPC compressed framing + RPC auto-matching
    parsed = parse_proto_source(SAMPLE_ORDER_PROTO)
    assert parsed.package == "trade.v1"
    assert "trade.v1.Order" in parsed.messages
    assert "trade.v1.Order.Item" in parsed.messages
    assert parsed.rpcs[0].grpc_path == "/trade.v1.OrderService/GetOrder"

    store = ProtoSchemaStore(tmp_path / "protos")
    snap = store.add_schema(name="trade.proto", content=SAMPLE_ORDER_PROTO)
    assert "trade.v1.Order" in snap["all_messages"]

    grpc_bytes = _grpc_frame(pb, compressed=True)
    res = store.decode_payload(
        grpc_bytes,
        content_type="application/grpc+proto",
        grpc_encoding="gzip",
        flow_context={
            "side": "response",
            "method": "POST",
            "url": "https://grpc.example.com/trade.v1.OrderService/GetOrder",
            "host": "grpc.example.com",
            "path": "/trade.v1.OrderService/GetOrder",
        },
    )
    assert res["ok"] is True
    assert res["is_grpc"] is True
    assert res["schema_applied"] is True
    assert res["message_type"] == "trade.v1.Order"
    decoded = res["decoded"]
    assert decoded["id"] == 987654321
    assert decoded["symbol"] == "ETH-USDC"
    assert abs(decoded["price"] - 3125.5) < 1e-6
    assert decoded["status"] == "FILLED (2)"
    assert decoded["item"] == {"sku": "BTC-USDT", "qty": 3}
    assert decoded["scores"] == [10, 20, 30]
    assert decoded["meta"] == {"env": 42}
    assert decoded["delta"] == -15


@pytest.mark.asyncio
async def test_decrypt_hook_aes_cbc_sandbox_and_timeout(tmp_path: Path) -> None:
    key = b"0123456789abcdef"
    iv = b"abcdef0123456789"
    plaintext = json.dumps({"secret": "glass-proxy-p3", "balance": 1234.5}).encode("utf-8")
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct_b64 = base64.b64encode(enc.update(padded) + enc.finalize()).decode("ascii")
    envelope = json.dumps({"data": ct_b64}).encode("utf-8")

    store = DecryptHookStore(tmp_path / "hooks.json")
    aes_code = store.snapshot()["templates"][0]["code"]
    store.replace(
        enabled=True,
        hooks=[
            {
                "id": "hook-aes",
                "name": "AES Test",
                "url_pattern": "api.vault.local/*",
                "side": "response",
                "timeout_ms": 2000,
                "code": aes_code,
            }
        ],
    )
    hook = store.find_matching_hook(
        side="response",
        method="POST",
        url="https://api.vault.local/v1/balance",
        host="api.vault.local",
        path="/v1/balance",
    )
    assert hook is not None
    res = await store.execute_for_body(
        hook=hook,
        side="response",
        method="POST",
        url="https://api.vault.local/v1/balance",
        host="api.vault.local",
        path="/v1/balance",
        status_code=200,
        content_type="application/json",
        headers_list=[["Content-Type", "application/json"]],
        body_bytes=envelope,
    )
    assert res["ok"] is True, res
    assert res["matched"] is True
    assert res["format"] == "json"
    assert json.loads(res["output"]) == {"secret": "glass-proxy-p3", "balance": 1234.5}

    # Verify restricted imports are blocked
    bad_import = await store.run_code(
        code="import os\ndef decrypt(ctx): return os.getcwd()",
        ctx_payload={"body_base64": ""},
        timeout_ms=1000,
    )
    assert bad_import["ok"] is False
    assert "blocked" in (bad_import["error"] or "").lower()

    # Verify runaway loop is terminated by timeout guardrail
    loop_res = await store.run_code(
        code="def decrypt(ctx):\n    while True:\n        pass",
        ctx_payload={"body_base64": ""},
        timeout_ms=300,
    )
    assert loop_res["ok"] is False
    assert "timed out" in (loop_res["error"] or "").lower()


@pytest.mark.asyncio
async def test_sqlite_legacy_schema_migration_adds_tags_json(tmp_path: Path) -> None:
    db_path = tmp_path / "legacy.db"
    # Simulate an existing Phase 2 database without tags_json
    conn = sqlite3.connect(db_path)
    conn.executescript(
        """
        CREATE TABLE sessions (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at_ms INTEGER NOT NULL, closed_at_ms INTEGER);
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
        """
    )
    conn.commit()
    conn.close()

    init_db(db_path)
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    await writer.create_session("s1", "Migrated")
    writer.enqueue_upsert_flow(
        {
            "seq_id": writer.alloc_seq_id(),
            "id": "migrated-1",
            "session_id": "s1",
            "protocol": "http",
            "method": "GET",
            "scheme": "http",
            "host": "example.com",
            "port": 80,
            "path": "/ok",
            "url": "http://example.com/ok",
            "status_code": 200,
            "state": "completed",
            "started_at_ms": 1_700_000_000_000,
            "tags": ["map_local", "modified"],
        }
    )
    await writer.flush()
    detail = reader.get_flow_detail("migrated-1")
    assert detail is not None
    assert detail["tags"] == ["map_local", "modified"]
    await writer.close()


@pytest.mark.asyncio
async def test_e2e_sidecar_phase3_full_workflow(tmp_path: Path) -> None:
    """Real sidecar E2E test: Map Local, Map Remote, Breakpoints (edit + abort), Compose/Repeat, Protobuf, Decrypt Hooks."""
    # Start local test upstream server
    upstream_hits: list[dict[str, object]] = []
    pb_payload = _build_sample_order_pb()
    grpc_payload = _grpc_frame(pb_payload, compressed=False)

    key = b"0123456789abcdef"
    iv = b"abcdef0123456789"
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(b'{"decrypted_ok":true,"tier":"pro"}') + padder.finalize()
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ct_b64 = base64.b64encode(enc.update(padded) + enc.finalize()).decode("ascii")

    async def handle_echo(request: web.Request) -> web.Response:
        body = await request.text()
        upstream_hits.append(
            {
                "method": request.method,
                "path": request.path_qs,
                "x_injected": request.headers.get("X-Injected"),
                "body": body,
            }
        )
        return web.json_response({"echo_path": request.path_qs, "echo_body": body, "injected": request.headers.get("X-Injected")})

    async def handle_grpc(_request: web.Request) -> web.Response:
        return web.Response(body=grpc_payload, content_type="application/grpc+proto")

    async def handle_encrypted(_request: web.Request) -> web.Response:
        return web.json_response({"data": ct_b64})

    app = web.Application()
    app.router.add_route("*", "/echo{tail:.*}", handle_echo)
    app.router.add_route("*", "/rewritten{tail:.*}", handle_echo)
    app.router.add_post("/trade.v1.OrderService/GetOrder", handle_grpc)
    app.router.add_get("/secret", handle_encrypted)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    upstream_port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    token = "phase3-e2e-token-0123456789"
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "glass_engine",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    try:
        handshake = {
            "protocol_version": 1,
            "session_token": token,
            "data_dir": str(tmp_path / "data"),
            "certs_dir": str(tmp_path / "certs"),
            "proxy_host": "127.0.0.1",
            "proxy_port": 0,
        }
        proc.stdin.write((json.dumps(handshake) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        ready = json.loads((await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)).decode("utf-8"))
        assert ready["event"] == "ready"

        ctrl = f"http://127.0.0.1:{ready['control_port']}/api/v1"
        ws_url = f"ws://127.0.0.1:{ready['control_port']}/api/v1/ws"
        proxy_url = f"http://127.0.0.1:{ready['proxy_port']}"
        headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}

        async with aiohttp.ClientSession() as client:
            # 1. Configure Map Local + Map Remote
            async with client.put(
                f"{ctrl}/rewrite-rules",
                headers=headers,
                json={
                    "map_local_enabled": True,
                    "map_remote_enabled": True,
                    "map_local_rules": [
                        {
                            "id": "ml-1",
                            "name": "Local JSON",
                            "url_pattern": "mock.local/ping",
                            "status_code": 202,
                            "content_type": "application/json",
                            "body_text": '{"mocked_by":"glass"}',
                        }
                    ],
                    "map_remote_rules": [
                        {
                            "id": "mr-1",
                            "name": "Prod to Upstream",
                            "url_pattern": "prod.local/v1/*",
                            "target_url": f"http://127.0.0.1:{upstream_port}/rewritten",
                            "preserve_path": True,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            async with client.get("http://mock.local/ping", proxy=proxy_url) as resp:
                assert resp.status == 202
                assert await resp.json() == {"mocked_by": "glass"}

            async with client.get("http://prod.local/v1/hello?x=9", proxy=proxy_url) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["echo_path"] == "/rewritten/hello?x=9"

            # 2. Breakpoint (Request edit + Response edit) over real WS notifications
            async with client.put(
                f"{ctrl}/breakpoints",
                headers=headers,
                json={
                    "enabled": True,
                    "rules": [
                        {
                            "id": "bp-echo",
                            "name": "Echo BP",
                            "url_pattern": f"127.0.0.1/echo/bp*",
                            "break_request": True,
                            "break_response": True,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            async with client.ws_connect(ws_url, headers={"Origin": "http://localhost:1420"}) as ws:
                await ws.send_json({"type": "auth", "token": token})
                auth_msg = await ws.receive_json()
                assert auth_msg["type"] == "auth_ok"

                async def _wait_paused_event() -> dict:
                    while True:
                        msg = await asyncio.wait_for(ws.receive_json(), timeout=5.0)
                        if msg.get("type") == "breakpoint.paused":
                            return msg["item"]

                req_task = asyncio.create_task(
                    client.post(
                        f"http://127.0.0.1:{upstream_port}/echo/bp-edit",
                        data="original-req",
                        proxy=proxy_url,
                    )
                )

                # Request breakpoint hit
                paused_req = await _wait_paused_event()
                assert paused_req["phase"] == "request"
                bp_flow_id = paused_req["flow_id"]
                async with client.get(f"{ctrl}/breakpoints/paused/{bp_flow_id}", headers=headers) as r:
                    bp_detail = await r.json()
                    assert bp_detail["body_text"] == "original-req"

                async with client.post(
                    f"{ctrl}/breakpoints/paused/{bp_flow_id}/resolve",
                    headers=headers,
                    json={
                        "action": "resume",
                        "pause_id": paused_req["pause_id"],
                        "modifications": {
                            "headers": [*bp_detail["headers"], ["X-Injected", "from-bp"]],
                            "body_text": "edited-req",
                        },
                    },
                ) as r:
                    assert r.status == 200

                # Response breakpoint hit
                paused_res = await _wait_paused_event()
                assert paused_res["phase"] == "response"
                assert paused_res["flow_id"] == bp_flow_id
                assert paused_res["pause_id"] != paused_req["pause_id"]
                async with client.get(f"{ctrl}/breakpoints/paused/{bp_flow_id}", headers=headers) as r:
                    res_detail = await r.json()
                    assert "edited-req" in res_detail["body_text"]
                    assert "from-bp" in res_detail["body_text"]

                # Re-sending the stale request-phase pause_id against response phase must return 409
                async with client.post(
                    f"{ctrl}/breakpoints/paused/{bp_flow_id}/resolve",
                    headers=headers,
                    json={
                        "action": "resume",
                        "pause_id": paused_req["pause_id"],
                    },
                ) as r:
                    assert r.status == 409

                # Explicit empty pause_id must return 400 (never silently treated as omitted)
                async with client.post(
                    f"{ctrl}/breakpoints/paused/{bp_flow_id}/resolve",
                    headers=headers,
                    json={
                        "action": "resume",
                        "pause_id": "",
                    },
                ) as r:
                    assert r.status == 400

                async with client.post(
                    f"{ctrl}/breakpoints/paused/{bp_flow_id}/resolve",
                    headers=headers,
                    json={
                        "action": "resume",
                        "pause_id": paused_res["pause_id"],
                        "modifications": {
                            "status_code": 201,
                            "headers": [["Content-Type", "application/json"]],
                            "body_text": '{"bp_overridden": true}',
                        },
                    },
                ) as r:
                    assert r.status == 200

                async with await req_task as final_resp:
                    assert final_resp.status == 201
                    assert await final_resp.json() == {"bp_overridden": True}

                # Request breakpoint Abort test (POST avoids idempotent GET auto-retry on TCP drop)
                abort_task = asyncio.create_task(
                    client.post(
                        f"http://127.0.0.1:{upstream_port}/echo/bp-abort",
                        data="drop-me",
                        proxy=proxy_url,
                        timeout=aiohttp.ClientTimeout(total=5),
                    )
                )
                paused_abort = await _wait_paused_event()
                aborted_flow_id = paused_abort["flow_id"]
                async with client.post(
                    f"{ctrl}/breakpoints/paused/{aborted_flow_id}/resolve",
                    headers=headers,
                    json={"action": "abort", "pause_id": paused_abort["pause_id"]},
                ) as r:
                    assert r.status == 200
                with pytest.raises(aiohttp.ClientError):
                    async with await abort_task:
                        pass
                async with client.get(f"{ctrl}/flows/{aborted_flow_id}", headers=headers) as r:
                    aborted_detail = await r.json()
                    assert aborted_detail["state"] == "error"
                    assert "Aborted at request breakpoint" in (aborted_detail["error_message"] or "")
                # Verify aborted flow was not double-inserted with two seq_ids
                async with client.get(f"{ctrl}/flows", headers=headers) as r:
                    all_items = (await r.json())["items"]
                    aborted_matches = [f for f in all_items if f["id"] == aborted_flow_id]
                    assert len(aborted_matches) == 1
                    assert aborted_matches[0]["seq_id"] == aborted_detail["seq_id"]

            # Disable breakpoints for remaining tests
            await client.put(f"{ctrl}/breakpoints", headers=headers, json={"enabled": False, "rules": []})

            # 3. Compose + Repeat
            async with client.post(
                f"{ctrl}/compose",
                headers=headers,
                json={
                    "method": "POST",
                    "url": f"http://127.0.0.1:{upstream_port}/echo/composed",
                    "headers": [["X-Injected", "composer"]],
                    "body_text": "hello-composer",
                },
            ) as resp:
                assert resp.status == 200
                comp = await resp.json()
                assert comp["status_code"] == 200
                assert "hello-composer" in comp["body_text"]
                composed_id = comp["flow_id"]

            async with client.post(f"{ctrl}/flows/{composed_id}/repeat", headers=headers) as resp:
                assert resp.status == 200
                rep = await resp.json()
                assert rep["status_code"] == 200
                assert rep["flow_id"] != composed_id

            async def _wait_for_flow(predicate, *, timeout: float = 5.0) -> dict:
                deadline = asyncio.get_running_loop().time() + timeout
                while True:
                    async with client.get(f"{ctrl}/flows", headers=headers) as r:
                        items = (await r.json())["items"]
                    match = next((f for f in items if predicate(f)), None)
                    if match is not None:
                        return match
                    if asyncio.get_running_loop().time() >= deadline:
                        raise AssertionError("Timed out waiting for expected flow to be recorded")
                    await asyncio.sleep(0.05)

            # 4. Protobuf / gRPC decode via Control API
            async with client.post(
                f"http://127.0.0.1:{upstream_port}/trade.v1.OrderService/GetOrder",
                data=b"",
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200

            async with client.post(
                f"{ctrl}/proto-schemas",
                headers=headers,
                json={"name": "trade.proto", "content": SAMPLE_ORDER_PROTO},
            ) as resp:
                assert resp.status == 200

            grpc_flow = await _wait_for_flow(
                lambda f: "/trade.v1.OrderService/GetOrder" in f["path"] and f["state"] == "completed"
            )
            async with client.get(f"{ctrl}/flows/{grpc_flow['id']}/decode/protobuf/response", headers=headers) as resp:
                assert resp.status == 200
                pb_res = await resp.json()
                assert pb_res["ok"] is True
                assert pb_res["schema_applied"] is True
                assert pb_res["decoded"]["symbol"] == "ETH-USDC"

            # 5. Custom Decrypt Hook via Control API
            async with client.get(f"http://127.0.0.1:{upstream_port}/secret", proxy=proxy_url) as resp:
                assert resp.status == 200

            async with client.get(f"{ctrl}/hooks", headers=headers) as resp:
                hooks_snap = await resp.json()
            aes_tpl = hooks_snap["templates"][0]["code"]
            async with client.put(
                f"{ctrl}/hooks",
                headers=headers,
                json={
                    "enabled": True,
                    "hooks": [
                        {
                            "id": "h-aes",
                            "name": "Vault AES",
                            "url_pattern": "/secret",
                            "side": "response",
                            "code": aes_tpl,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            secret_flow = await _wait_for_flow(
                lambda f: f["path"] == "/secret" and f["state"] == "completed"
            )
            async with client.post(f"{ctrl}/flows/{secret_flow['id']}/decode/hook/response", headers=headers) as resp:
                assert resp.status == 200
                dec = await resp.json()
                assert dec["ok"] is True
                assert dec["matched"] is True
                assert json.loads(dec["output"]) == {"decrypted_ok": True, "tier": "pro"}

        proc.stdin.close()
        assert await asyncio.wait_for(proc.wait(), timeout=5.0) == 0
    finally:
        await runner.cleanup()
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
