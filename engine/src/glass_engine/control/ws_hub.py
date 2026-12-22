"""WebSocket broadcast hub with first-frame token authentication and 30ms micro-batching."""

from __future__ import annotations

import asyncio
import hmac
import json
import time
from typing import Any, Callable

from aiohttp import WSMsgType, web

from ..redaction import redact_event_record, redact_flow_summary, redact_rewrite_rules_snapshot

AUTH_TIMEOUT_S = 3.0
BATCH_INTERVAL_S = 0.03
HEARTBEAT_INTERVAL_S = 25.0

# Strict allowlist of immediate WS event types safe to deliver to external `cli` clients.
# All other events (e.g. `hooks.changed`, `breakpoint.paused`, `wireguard.*`) stay session-only.
_CLI_ALLOWED_IMMEDIATE_TYPES: frozenset[str] = frozenset(
    {
        "heartbeat",
        "session.changed",
        "session.cleared",
        "recording.changed",
        "ssl_rules.changed",
        "rewrite_rules.changed",
    }
)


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
        cli_token: str = "",
        agent_access_mode: str = "debug",
    ) -> None:
        self._session_token = session_token
        self._cli_token = cli_token
        self._agent_access_mode = agent_access_mode if agent_access_mode in ("off", "read", "debug") else "debug"
        self._get_state = get_state
        self._clients: dict[web.WebSocketResponse, str] = {}
        self._pending_upserts: dict[str, dict[str, Any]] = {}
        self._pending_events: dict[str, list[dict[str, Any]]] = {}
        self._flush_task: asyncio.Task[None] | None = None
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._running = False
        self._on_cli_ws_auth: Callable[[dict[str, Any]], None] | None = None

    def set_cli_auth_callback(self, cb: Callable[[dict[str, Any]], None] | None) -> None:
        self._on_cli_ws_auth = cb

    def update_cli_auth(self, *, cli_token: str, agent_access_mode: str) -> None:
        self._cli_token = cli_token
        self._agent_access_mode = agent_access_mode if agent_access_mode in ("off", "read", "debug") else "off"

    async def disconnect_cli_clients(self, reason: bytes = b"cli token rotated or disabled") -> int:
        cli_sockets = [ws for ws, role in list(self._clients.items()) if role == "cli"]
        for ws in cli_sockets:
            self._clients.pop(ws, None)
            try:
                await asyncio.wait_for(ws.close(code=4003, message=reason), timeout=0.5)
            except Exception:  # noqa: BLE001
                _abort_ws_transport(ws)
        return len(cli_sockets)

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

        clients = list(self._clients.keys())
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
        msg_type = payload.get("type")
        if msg_type == "rewrite_rules.changed" and isinstance(payload.get("rewrite_rules"), dict):
            has_cli = any(role == "cli" for role in self._clients.values())
            cli_raw = (
                _safe_json_dumps(
                    {
                        **payload,
                        "rewrite_rules": redact_rewrite_rules_snapshot(payload["rewrite_rules"]),
                    }
                )
                if has_cli
                else ""
            )
            await self._send_role_split(session_raw=raw, cli_raw=cli_raw)
            return
        if isinstance(msg_type, str) and msg_type in _CLI_ALLOWED_IMMEDIATE_TYPES:
            await self._send_raw_to_all(raw)
        else:
            await self._send_role_split(session_raw=raw, cli_raw="")

    async def handle_ws(self, request: web.Request) -> web.WebSocketResponse:
        ws = web.WebSocketResponse(heartbeat=30.0, max_msg_size=1024 * 1024)
        await ws.prepare(request)

        # Require first-frame auth message within AUTH_TIMEOUT_S
        role: str | None = None
        provided_token: str | None = None
        cli_meta: dict[str, Any] = {}
        origin = request.headers.get("Origin")
        try:
            first_msg = await asyncio.wait_for(ws.receive(), timeout=AUTH_TIMEOUT_S)
            if first_msg.type == WSMsgType.TEXT:
                data = json.loads(first_msg.data)
                if isinstance(data, dict) and data.get("type") == "auth" and isinstance(data.get("token"), str):
                    provided = data["token"]
                    if hmac.compare_digest(provided, self._session_token):
                        role = "session"
                        provided_token = provided
                    elif (
                        origin is None
                        and self._agent_access_mode != "off"
                        and self._cli_token
                        and hmac.compare_digest(provided, self._cli_token)
                    ):
                        role = "cli"
                        provided_token = provided
                        if isinstance(data.get("meta"), dict):
                            cli_meta = data["meta"]
        except (asyncio.TimeoutError, json.JSONDecodeError, ValueError):
            role = None

        if role is None:
            await ws.close(code=4001, message=b"unauthorized")
            return ws

        state = self._get_state()
        rw_state = state.get("rewrite_rules")
        auth_ok_payload: dict[str, Any] = {
            "type": "auth_ok",
            "role": role,
            "session_id": state["session_id"],
            "recording": state["recording"],
            "local_capture": state.get("local_capture", False),
            "local_capture_filter": state.get("local_capture_filter", ""),
            "wireguard_enabled": state.get("wireguard_enabled", False),
            "wireguard_port": state.get("wireguard_port", 51820),
            "wireguard_restore_state": state.get("wireguard_restore_state", "idle"),
            "cert_portal_port": state.get("cert_portal_port", 0),
            "ssl_rules": state.get("ssl_rules"),
            "rewrite_rules": (
                redact_rewrite_rules_snapshot(rw_state)
                if (role == "cli" and isinstance(rw_state, dict))
                else rw_state
            ),
            "breakpoints": state.get("breakpoints"),
            "paused_breakpoints": state.get("paused_breakpoints", []) if role == "session" else [],
            "decrypt_hooks": state.get("decrypt_hooks") if role == "session" else None,
        }
        await ws.send_json(auth_ok_payload)
        # Re-verify CLI auth state after the await above so concurrent `access_mode="off"`
        # or `cli_token` rotation cannot miss this client before registration.
        if role == "cli" and (
            ws.closed
            or self._agent_access_mode == "off"
            or not self._cli_token
            or not provided_token
            or not hmac.compare_digest(provided_token, self._cli_token)
        ):
            if not ws.closed:
                await ws.close(code=4003, message=b"cli access revoked")
            return ws
        self._clients[ws] = role
        if role == "cli" and self._on_cli_ws_auth is not None:
            try:
                self._on_cli_ws_auth(cli_meta)
            except Exception:  # noqa: BLE001
                pass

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
            self._clients.pop(ws, None)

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
                has_cli = any(role == "cli" for role in self._clients.values())
                has_session = any(role == "session" for role in self._clients.values())
                session_raw = _safe_json_dumps({"type": "flow.batch", "upserts": upserts}) if has_session else ""
                cli_raw = (
                    _safe_json_dumps({"type": "flow.batch", "upserts": [redact_flow_summary(u) for u in upserts]})
                    if has_cli
                    else ""
                )
                await self._send_role_split(session_raw=session_raw, cli_raw=cli_raw)

            if self._pending_events:
                events_map = self._pending_events
                self._pending_events = {}
                has_cli = any(role == "cli" for role in self._clients.values())
                has_session = any(role == "session" for role in self._clients.values())
                for flow_id, events in events_map.items():
                    session_raw = (
                        _safe_json_dumps({"type": "flow.events", "flow_id": flow_id, "events": events})
                        if has_session
                        else ""
                    )
                    cli_raw = (
                        _safe_json_dumps(
                            {
                                "type": "flow.events",
                                "flow_id": flow_id,
                                "events": [redact_event_record(e) for e in events],
                            }
                        )
                        if has_cli
                        else ""
                    )
                    await self._send_role_split(session_raw=session_raw, cli_raw=cli_raw)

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

    async def _send_role_split(self, *, session_raw: str, cli_raw: str) -> None:
        items = list(self._clients.items())
        if not items:
            return

        async def _send_one(ws: web.WebSocketResponse, payload: str) -> web.WebSocketResponse | None:
            if not payload:
                return None
            if ws.closed:
                self._clients.pop(ws, None)
                return ws
            try:
                await asyncio.wait_for(ws.send_str(payload), timeout=1.5)
                return None
            except Exception:  # noqa: BLE001
                self._clients.pop(ws, None)
                asyncio.create_task(self._close_slow_client(ws), name="glass-ws-close-slow")
                return ws

        results = await asyncio.gather(
            *(_send_one(ws, cli_raw if role == "cli" else session_raw) for ws, role in items),
            return_exceptions=True,
        )
        for (ws, _role), res in zip(items, results):
            if res is not None:
                self._clients.pop(ws, None)

    async def _send_raw_to_all(self, raw: str) -> None:
        await self._send_role_split(session_raw=raw, cli_raw=raw)
