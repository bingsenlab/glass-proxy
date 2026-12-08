"""End-to-end tests launching the real sidecar subprocess for HTTP, SSE, WebSocket, 5MB streaming, and watchdog exit."""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any, Callable

import aiohttp
import pytest
from aiohttp import web


async def _wait_for_flows(
    client: aiohttp.ClientSession,
    flows_url: str,
    headers: dict[str, str],
    *,
    expected_total: int,
    predicate: Callable[[dict[str, Any]], bool] | None = None,
    timeout: float = 3.0,
    interval: float = 0.05,
) -> dict[str, Any]:
    """Poll `/api/v1/flows` until asynchronous StorageWriter commits become visible."""
    deadline = asyncio.get_running_loop().time() + timeout
    last_data: dict[str, Any] = {}
    while True:
        async with client.get(flows_url, headers=headers) as resp:
            assert resp.status == 200, await resp.text()
            last_data = await resp.json()
        total = last_data.get("total_matched", 0)
        if total > expected_total:
            return last_data
        if total == expected_total and (predicate is None or predicate(last_data)):
            return last_data
        if asyncio.get_running_loop().time() >= deadline:
            return last_data
        await asyncio.sleep(interval)


async def _start_upstream_server() -> tuple[web.AppRunner, int]:
    app = web.Application()

    async def json_handler(request: web.Request) -> web.Response:
        body = await request.text()
        return web.json_response({"ok": True, "echo": body, "search_keyword": "glass_e2e_magic"})

    async def sse_handler(request: web.Request) -> web.StreamResponse:
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "text/event-stream; charset=utf-8",
                "Cache-Control": "no-cache",
            },
        )
        await resp.prepare(request)
        for i in range(1, 4):
            chunk = f"id: {i}\nevent: chunk\ndata: {{\"step\":{i}}}\n\n".encode("utf-8")
            await resp.write(chunk)
            await asyncio.sleep(0.05)
        await resp.write_eof()
        return resp

    async def ws_handler(request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse()
        await ws.prepare(request)
        async for msg in ws:
            if msg.type == aiohttp.WSMsgType.TEXT:
                await ws.send_str(f"echo:{msg.data}")
                if msg.data == "bye":
                    await ws.close()
                    break
        return ws

    async def large_handler(request: web.Request) -> web.StreamResponse:
        total = 5_500_000  # 5.5 MB > 5m threshold
        resp = web.StreamResponse(
            status=200,
            headers={
                "Content-Type": "application/octet-stream",
                "Content-Length": str(total),
            },
        )
        await resp.prepare(request)
        block = b"X" * 100_000
        remaining = total
        while remaining > 0:
            n = min(len(block), remaining)
            await resp.write(block[:n])
            remaining -= n
        await resp.write_eof()
        return resp

    app.router.add_post("/api/echo", json_handler)
    app.router.add_get("/api/sse", sse_handler)
    app.router.add_get("/api/ws", ws_handler)
    app.router.add_get("/api/large", large_handler)

    runner = web.AppRunner(app, access_log=None)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]
    return runner, port


@pytest.mark.asyncio
async def test_e2e_sidecar_http_sse_ws_large_stream_and_watchdog(tmp_path: Path) -> None:
    upstream_runner, upstream_port = await _start_upstream_server()
    token = "e2e-session-token-0123456789abcdef"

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
            "proxy_port": 0,  # ephemeral free port
            "stream_large_bodies": "5m",
            "blob_threshold_bytes": 262_144,
        }
        proc.stdin.write((json.dumps(handshake) + "\n").encode("utf-8"))
        await proc.stdin.drain()

        ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
        ready = json.loads(ready_line.decode("utf-8"))
        assert ready["event"] == "ready", f"Unexpected sidecar message: {ready}"
        control_port = ready["control_port"]
        proxy_port = ready["proxy_port"]
        control_base = f"http://127.0.0.1:{control_port}/api/v1"
        proxy_url = f"http://127.0.0.1:{proxy_port}"
        auth_headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}

        async with aiohttp.ClientSession() as client:
            # Connect WS subscriber first to observe live flow.batch and flow.events
            ws_sub = await client.ws_connect(
                f"ws://127.0.0.1:{control_port}/api/v1/ws",
                headers={"Origin": "http://localhost:1420"},
            )
            await ws_sub.send_json({"type": "auth", "token": token})
            auth_ok = await ws_sub.receive_json()
            assert auth_ok["type"] == "auth_ok"

            received_ws_types: list[str] = []

            async def _drain_ws() -> None:
                try:
                    async for m in ws_sub:
                        if m.type == aiohttp.WSMsgType.TEXT:
                            received_ws_types.append(json.loads(m.data)["type"])
                except Exception:  # noqa: BLE001
                    pass

            drain_task = asyncio.create_task(_drain_ws())

            # 1. Standard HTTP POST JSON through proxy
            async with client.post(
                f"http://127.0.0.1:{upstream_port}/api/echo",
                data='{"hello":"glass"}',
                headers={"Content-Type": "application/json"},
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["search_keyword"] == "glass_e2e_magic"

            # 2. Live streaming SSE through proxy
            sse_chunks_seen: list[str] = []
            async with client.get(f"http://127.0.0.1:{upstream_port}/api/sse", proxy=proxy_url) as resp:
                assert resp.status == 200
                async for line in resp.content:
                    decoded = line.decode("utf-8")
                    if decoded.startswith("data:"):
                        sse_chunks_seen.append(decoded.strip())
            assert len(sse_chunks_seen) == 3

            # 3. WebSocket through proxy
            async with client.ws_connect(f"http://127.0.0.1:{upstream_port}/api/ws", proxy=proxy_url) as pws:
                await pws.send_str("ping-glass")
                reply1 = await pws.receive_str()
                assert reply1 == "echo:ping-glass"
                await pws.send_str("bye")
                reply2 = await pws.receive_str()
                assert reply2 == "echo:bye"

            # 4. >5MB large response triggers stream_large_bodies without OOM
            large_bytes = 0
            async with client.get(f"http://127.0.0.1:{upstream_port}/api/large", proxy=proxy_url) as resp:
                assert resp.status == 200
                async for chunk in resp.content.iter_chunked(65536):
                    large_bytes += len(chunk)
            assert large_bytes == 5_500_000

            # 5. Pause recording: traffic still succeeds but is NOT recorded
            async with client.post(
                f"{control_base}/control/recording",
                json={"recording": False},
                headers=auth_headers,
            ) as resp:
                assert resp.status == 200
            async with client.post(
                f"http://127.0.0.1:{upstream_port}/api/echo",
                data="ignored-while-paused",
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200

            # Wait for asynchronous StorageWriter batch commit to flush all recorded flows and events
            def _all_four_committed(data: dict[str, Any]) -> bool:
                items = {item["path"]: item for item in data.get("items", [])}
                return (
                    "/api/echo" in items
                    and items.get("/api/sse", {}).get("event_count") == 3
                    and items.get("/api/ws", {}).get("event_count") == 4
                    and items.get("/api/large", {}).get("is_res_streamed") is True
                )

            flows_data = await _wait_for_flows(
                client,
                f"{control_base}/flows",
                auth_headers,
                expected_total=4,
                predicate=_all_four_committed,
            )
            assert flows_data["total_matched"] == 4, f"Expected 4 flows (paused one excluded), got: {flows_data}"

            by_path = {item["path"]: item for item in flows_data["items"]}
            assert "/api/echo" in by_path
            assert by_path["/api/sse"]["protocol"] == "sse"
            assert by_path["/api/sse"]["event_count"] == 3
            assert by_path["/api/ws"]["protocol"] == "ws"
            assert by_path["/api/ws"]["event_count"] == 4  # 2 out + 2 in
            assert by_path["/api/large"]["is_res_streamed"] is True

            # Verify FTS5 search matches JSON body
            async with client.get(f"{control_base}/flows?q=glass_e2e_magic", headers=auth_headers) as resp:
                fts_res = await resp.json()
            assert fts_res["total_matched"] == 1
            assert fts_res["items"][0]["path"] == "/api/echo"

            # Verify SSE events API
            sse_id = by_path["/api/sse"]["id"]
            async with client.get(f"{control_base}/flows/{sse_id}/events", headers=auth_headers) as resp:
                sse_events = (await resp.json())["events"]
            assert len(sse_events) == 3
            assert sse_events[0]["sse_event"] == "chunk"
            assert '{"step":1}' in sse_events[0]["payload_text"]

            # Verify WS events API
            ws_id = by_path["/api/ws"]["id"]
            async with client.get(f"{control_base}/flows/{ws_id}/events", headers=auth_headers) as resp:
                ws_events = (await resp.json())["events"]
            assert len(ws_events) == 4
            assert [e["direction"] for e in ws_events] == ["out", "in", "out", "in"]

            # Verify live WS hub pushed both flow.batch and flow.events
            assert "flow.batch" in received_ws_types
            assert "flow.events" in received_ws_types

            await ws_sub.close()
            drain_task.cancel()

        # 6. Watchdog test: closing stdin must terminate sidecar cleanly (no zombie)
        proc.stdin.close()
        exit_code = await asyncio.wait_for(proc.wait(), timeout=5.0)
        assert exit_code == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        await upstream_runner.cleanup()


@pytest.mark.asyncio
async def test_e2e_upstream_proxy_chaining(tmp_path: Path) -> None:
    """Verify mitmproxy upstream mode chains traffic through an external HTTP proxy while capturing it."""
    upstream_hits: list[str] = []

    async def handle_mock_upstream(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            raw_head = await reader.readuntil(b"\r\n\r\n")
            first_line = raw_head.split(b"\r\n", 1)[0].decode("latin1")
            upstream_hits.append(first_line)
            body = b'{"chained":true,"source":"mock_upstream"}'
            response = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"X-Via-Mock-Upstream: yes\r\n"
                + f"Content-Length: {len(body)}\r\n".encode("ascii")
                + b"Connection: close\r\n\r\n"
                + body
            )
            writer.write(response)
            await writer.drain()
        finally:
            writer.close()
            await writer.wait_closed()

    mock_server = await asyncio.start_server(handle_mock_upstream, "127.0.0.1", 0)
    mock_port = int(mock_server.sockets[0].getsockname()[1])
    token = "upstream-e2e-token-123456"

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
            "upstream_proxy": f"http://127.0.0.1:{mock_port}",
        }
        proc.stdin.write((json.dumps(handshake) + "\n").encode("utf-8"))
        await proc.stdin.drain()

        ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
        ready = json.loads(ready_line.decode("utf-8"))
        assert ready["event"] == "ready"
        assert ready["upstream_proxy"] == f"http://127.0.0.1:{mock_port}"

        proxy_url = f"http://127.0.0.1:{ready['proxy_port']}"
        control_base = f"http://127.0.0.1:{ready['control_port']}/api/v1"
        headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}

        async with aiohttp.ClientSession() as client:
            async with client.get("http://upstream-target.example/ping", proxy=proxy_url) as resp:
                assert resp.status == 200
                assert resp.headers.get("X-Via-Mock-Upstream") == "yes"
                payload = await resp.json()
                assert payload["chained"] is True

            flows = await _wait_for_flows(
                client,
                f"{control_base}/flows",
                headers,
                expected_total=1,
            )
            assert flows["total_matched"] == 1, f"Expected 1 chained flow, got: {flows}"
            assert flows["items"][0]["host"] == "upstream-target.example"

        assert len(upstream_hits) == 1
        assert "http://upstream-target.example/ping" in upstream_hits[0]

        proc.stdin.close()
        assert await asyncio.wait_for(proc.wait(), timeout=5.0) == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
        mock_server.close()
        await mock_server.wait_closed()
