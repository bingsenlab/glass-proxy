"""WebSocket broadcast hub with first-frame token authentication and 30ms micro-batching."""

from __future__ import annotations

import asyncio
import hmac
import json
import time
from typing import Any, Callable

from aiohttp import WSMsgType, web

AUTH_TIMEOUT_S = 3.0
BATCH_INTERVAL_S = 0.03
HEARTBEAT_INTERVAL_S = 25.0


def _safe_json_dumps(payload: Any) -> str:
    """Serialize payload to valid UTF-8 JSON without allowing lone UTF-16 surrogates to crash WS send_str."""
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
    try:
        raw.encode("utf-8")
        return raw
    except UnicodeEncodeError:
        return raw.encode("utf-8", errors="replace").decode("utf-8")


def _abort_ws_transport(ws: web.WebSocketResponse) -> None:
    req = getattr(ws, "_req", None)
    transport = getattr(req, "transport", None) if req is not None else None
    if transport is None:
        writer = getattr(ws, "_writer", None)
        transport = getattr(writer, "transport", None) if writer is not None else None
    if transport is not None:
        try:
            transport.abort()
        except Exception:  # noqa: BLE001
            pass


class WsHub:
    """Manages authenticated WebSocket subscribers and coalesces flow updates."""

    def __init__(
        self,
        *,
        session_token: str,
        get_state: Callable[[], dict[str, Any]],
    ) -> None:
        self._session_token = session_token
        self._get_state = get_state
        self._clients: set[web.WebSocketResponse] = set()
        self._pending_upserts: dict[str, dict[str, Any]] = {}
        self._pending_events: dict[str, list[dict[str, Any]]] = {}
        self._flush_task: asyncio.Task[None] | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._running = False

    def start(self) -> None:
        if self._running:
            return
        self._running = True
        self._flush_task = asyncio.create_task(self._flush_loop(), name="glass-ws-flush")
        self._heartbeat_task = asyncio.create_task(self._heartbeat_loop(), name="glass-ws-heartbeat")

    async def stop(self) -> None:
        self._running = False
        for task in (self._flush_task, self._heartbeat_task):
            if task is not None:
                task.cancel()
                try:
                    await task
                except asyncio.CancelledError:
                    pass
        self._flush_task = None
        self._heartbeat_task = None

        clients = list(self._clients)
        self._clients.clear()
        for ws in clients:
            try:
                await ws.close(code=1001, message=b"engine shutting down")
            except Exception:  # noqa: BLE001
                pass

    def clear_pending(self) -> None:
        self._pending_upserts.clear()
        self._pending_events.clear()

    def publish_flow_upsert(self, summary: dict[str, Any]) -> None:
        if not self._clients:
            return
        self._pending_upserts[summary["id"]] = summary

    def publish_flow_event(self, flow_id: str, event_summary: dict[str, Any]) -> None:
        if not self._clients:
            return
        bucket = self._pending_events.setdefault(flow_id, [])
        bucket.append(event_summary)

    async def broadcast_immediate(self, payload: dict[str, Any]) -> None:
        if not self._clients:
            return
        raw = _safe_json_dumps(payload)
        await self._send_raw_to_all(raw)

    async def handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=1024 * 1024)
        await ws.prepare(request)

        # Require first-frame auth message within AUTH_TIMEOUT_S
        authenticated = False
        try:
            first_msg = await asyncio.wait_for(ws.receive(), timeout=AUTH_TIMEOUT_S)
            if first_msg.type == WSMsgType.TEXT:
                data = json.loads(first_msg.data)
                if (
                    isinstance(data, dict)
                    and data.get("type") == "auth"
                    and isinstance(data.get("token"), str)
                    and hmac.compare_digest(data["token"], self._session_token)
                ):
                    authenticated = True
        except (asyncio.TimeoutError, json.JSONDecodeError, ValueError):
            authenticated = False

        if not authenticated:
            await ws.close(code=4001, message=b"unauthorized")
            return ws

        state = self._get_state()
        await ws.send_json(
            {
                "type": "auth_ok",
                "session_id": state["session_id"],
                "recording": state["recording"],
                "local_capture": state.get("local_capture", False),
                "local_capture_filter": state.get("local_capture_filter", ""),
                "wireguard_enabled": state.get("wireguard_enabled", False),
                "wireguard_port": state.get("wireguard_port", 51820),
                "wireguard_restore_state": state.get("wireguard_restore_state", "idle"),
                "cert_portal_port": state.get("cert_portal_port", 0),
                "ssl_rules": state.get("ssl_rules"),
                "rewrite_rules": state.get("rewrite_rules"),
                "breakpoints": state.get("breakpoints"),
                "paused_breakpoints": state.get("paused_breakpoints", []),
                "decrypt_hooks": state.get("decrypt_hooks"),
            }
        )
        self._clients.add(ws)

        try:
            async for msg in ws:
                if msg.type == WSMsgType.TEXT:
                    try:
                        parsed = json.loads(msg.data)
                    except json.JSONDecodeError:
                        continue
                    if isinstance(parsed, dict) and parsed.get("type") == "ping":
                        await ws.send_json({"type": "pong", "ts_ms": int(time.time() * 1000)})
                elif msg.type in (WSMsgType.ERROR, WSMsgType.CLOSE):
                    break
        finally:
            self._clients.discard(ws)

        return ws

    async def _flush_loop(self) -> None:
        while self._running:
            await asyncio.sleep(BATCH_INTERVAL_S)
            if not self._clients:
                self._pending_upserts.clear()
                self._pending_events.clear()
                continue

            if self._pending_upserts:
                upserts = sorted(self._pending_upserts.values(), key=lambda x: x["seq_id"])
                self._pending_upserts.clear()
                raw = _safe_json_dumps({"type": "flow.batch", "upserts": upserts})
                await self._send_raw_to_all(raw)

            if self._pending_events:
                events_map = self._pending_events
                self._pending_events = {}
                for flow_id, events in events_map.items():
                    raw = _safe_json_dumps({"type": "flow.events", "flow_id": flow_id, "events": events})
                    await self._send_raw_to_all(raw)

    async def _heartbeat_loop(self) -> None:
        while self._running:
            await asyncio.sleep(HEARTBEAT_INTERVAL_S)
            if self._clients:
                await self.broadcast_immediate({"type": "heartbeat", "ts_ms": int(time.time() * 1000)})

    async def _close_slow_client(self, ws: web.WebSocketResponse) -> None:
        try:
            await asyncio.wait_for(ws.close(code=1008, message=b"slow or disconnected client"), timeout=0.5)
        except Exception:  # noqa: BLE001
            _abort_ws_transport(ws)

    async def _send_raw_to_all(self, raw: str) -> None:
        clients = list(self._clients)
        if not clients:
            return

        async def _send_one(ws: web.WebSocketResponse) -> web.WebSocketResponse | None:
            if ws.closed:
                self._clients.discard(ws)
                return ws
            try:
                await asyncio.wait_for(ws.send_str(raw), timeout=1.5)
                return None
            except Exception:  # noqa: BLE001
                # Remove immediately and tear down with a strict timeout so a stalled peer
                # whose TCP buffer won't drain can never block subsequent broadcasts.
                self._clients.discard(ws)
                asyncio.create_task(self._close_slow_client(ws), name="glass-ws-close-slow")
                return ws

        results = await asyncio.gather(*(_send_one(ws) for ws in clients), return_exceptions=True)
        for ws, res in zip(clients, results):
            if res is not None:
                self._clients.discard(ws)
