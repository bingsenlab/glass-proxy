"""aiohttp local control plane server with 3-tier token auth and default-deny CLI policy."""

from __future__ import annotations

import asyncio
from collections import deque
import hmac
import re
import time
import uuid
from typing import Any

from aiohttp import web

from ..config import EngineConfig
from ..storage.reader import StorageReader
from ..storage.writer import StorageWriter
from .routes import (
    AGENT_ACCESS_MODE_KEY,
    ALLOW_CLI_UNREDACTED_KEY,
    AUTH_PRINCIPAL_KEY,
    EngineController,
    register_routes,
)
from .ws_hub import WsHub

# Default-deny route policy for external `cli_token` callers.
_CLI_READ_EXACT: frozenset[tuple[str, str]] = frozenset(
    {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/sessions"),
        ("GET", "/api/v1/flows"),
        ("GET", "/api/v1/flows/facets"),
        ("GET", "/api/v1/ssl-rules"),
        ("GET", "/api/v1/rewrite-rules"),
        ("GET", "/api/v1/rewrite-rules/ephemeral"),
        ("GET", "/api/v1/host-mapping"),
        ("GET", "/api/v1/network-profile"),
        ("GET", "/api/v1/breakpoints"),
    }
)

_CLI_READ_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("GET", re.compile(r"^/api/v1/flows/[^/]+$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/debug-context$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/body/(request|response)$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/attachments/(request|response)$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/events$")),
    ("GET", re.compile(r"^/api/v1/events/[^/]+/payload$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/decode/protobuf/(request|response)$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/export/curl$")),
    ("GET", re.compile(r"^/api/v1/flows/[^/]+/export/code$")),
    ("GET", re.compile(r"^/api/v1/sessions/[^/]+/export/har$")),
)

_CLI_DEBUG_EXACT: frozenset[tuple[str, str]] = frozenset(
    {
        ("POST", "/api/v1/sessions"),
        ("POST", "/api/v1/ssl-rules/toggle-domain"),
        ("DELETE", "/api/v1/ssl-rules/ephemeral"),
        ("POST", "/api/v1/rewrite-rules/ephemeral"),
        ("DELETE", "/api/v1/rewrite-rules/ephemeral"),
        ("POST", "/api/v1/compose"),
    }
)

_CLI_DEBUG_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("DELETE", re.compile(r"^/api/v1/rewrite-rules/ephemeral/[^/]+$")),
    ("POST", re.compile(r"^/api/v1/flows/[^/]+/repeat$")),
)


def is_cli_route_allowed(method: str, path: str, access_mode: str) -> bool:
    if access_mode == "off":
        return False
    m = method.upper()
    if (m, path) in _CLI_READ_EXACT:
        return True
    for pat_method, pat in _CLI_READ_PATTERNS:
        if m == pat_method and pat.match(path):
            return True
    if access_mode != "debug":
        return False
    if (m, path) in _CLI_DEBUG_EXACT:
        return True
    for pat_method, pat in _CLI_DEBUG_PATTERNS:
        if m == pat_method and pat.match(path):
            return True
    return False


def _sanitize_audit_header(raw: str | None, max_len: int = 80) -> str:
    if not raw:
        return ""
    cleaned = "".join(ch for ch in raw if 32 <= ord(ch) <= 126).strip()
    if len(cleaned) > max_len:
        return cleaned[:max_len]
    return cleaned


class ControlServer:
    """Loopback-only HTTP + WebSocket server sharing mitmproxy's asyncio event loop."""

    _HOST_ONLY_PATHS = frozenset(
        {
            "/api/v1/cert/export",
            "/api/v1/cert/import",
            "/api/v1/wireguard/keys/identity",
            "/api/v1/wireguard/keys/export",
            "/api/v1/wireguard/keys/import",
            "/api/v1/host/agent-access",
        }
    )

    def __init__(
        self,
        *,
        config: EngineConfig,
        controller: EngineController,
        writer: StorageWriter,
        reader: StorageReader,
        ws_hub: WsHub,
    ) -> None:
        self._config = config
        self._controller = controller
        self._allowed_origins = set(config.allowed_origins)
        self._session_token = config.session_token
        self._host_token = config.host_token
        self._cli_token = config.cli_token
        self._agent_access_mode = (
            config.agent_access_mode if config.agent_access_mode in ("off", "read", "debug") else "debug"
        )
        self._allow_cli_unredacted = bool(config.allow_cli_unredacted)
        self._mcp_port: int = 0
        self._agent_activity: deque[dict[str, Any]] = deque(maxlen=100)
        self._ws_hub = ws_hub
        self._ws_hub.update_cli_auth(
            cli_token=self._cli_token,
            agent_access_mode=self._agent_access_mode,
        )
        self._ws_hub.set_cli_auth_callback(self._record_cli_ws_activity)

        self.app = web.Application(middlewares=[self._security_middleware])
        register_routes(
            self.app,
            controller=controller,
            writer=writer,
            reader=reader,
            ws_hub=ws_hub,
            control_server=self,
        )
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.bound_port: int = 0

    @property
    def agent_access_mode(self) -> str:
        return self._agent_access_mode

    @property
    def allow_cli_unredacted(self) -> bool:
        return self._allow_cli_unredacted

    @property
    def mcp_port(self) -> int:
        return self._mcp_port

    def get_agent_activity(self, limit: int = 100) -> list[dict[str, Any]]:
        lim = max(1, min(int(limit), 100))
        items = list(self._agent_activity)
        items.reverse()
        return items[:lim]

    def clear_agent_activity(self) -> int:
        count = len(self._agent_activity)
        self._agent_activity.clear()
        return count

    def _record_agent_activity(
        self,
        request: web.Request,
        *,
        status: int,
        duration_ms: int,
    ) -> None:
        tool = _sanitize_audit_header(request.headers.get("X-Glass-Agent-Tool"), 64)
        # Skip routine background health probes unless invoked explicitly via a named tool or failing.
        if request.method == "GET" and request.path == "/api/v1/health" and not tool and status < 400:
            return
        transport = _sanitize_audit_header(request.headers.get("X-Glass-Agent-Transport"), 32) or "cli"
        client = _sanitize_audit_header(request.headers.get("X-Glass-Agent-Client"), 80)
        peer = _sanitize_audit_header(request.headers.get("X-Glass-Agent-Peer"), 64)
        operation = tool or f"{request.method} {request.path}"
        entry: dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "ts_ms": int(time.time() * 1000),
            "transport": transport,
            "client": client or None,
            "peer": peer or None,
            "tool": tool or None,
            "operation": operation,
            "method": request.method,
            "path": request.path,
            "status": int(status),
            "duration_ms": max(0, int(duration_ms)),
            "mutating": request.method.upper() not in ("GET", "HEAD", "OPTIONS"),
        }
        self._agent_activity.append(entry)
        try:
            asyncio.create_task(self._ws_hub.broadcast_immediate({"type": "agent.activity", "entry": entry}))
        except RuntimeError:
            pass

    def _record_cli_ws_activity(self, meta: dict[str, Any]) -> None:
        tool = _sanitize_audit_header(str(meta.get("tool") or ""), 64) or "tail_flows"
        transport = _sanitize_audit_header(str(meta.get("transport") or ""), 32) or "cli"
        client = _sanitize_audit_header(str(meta.get("client") or ""), 80)
        peer = _sanitize_audit_header(str(meta.get("peer") or ""), 64)
        entry: dict[str, Any] = {
            "id": uuid.uuid4().hex[:12],
            "ts_ms": int(time.time() * 1000),
            "transport": transport,
            "client": client or None,
            "peer": peer or None,
            "tool": tool,
            "operation": tool,
            "method": "WS",
            "path": "/api/v1/ws",
            "status": 101,
            "duration_ms": 0,
            "mutating": False,
        }
        self._agent_activity.append(entry)
        try:
            asyncio.create_task(self._ws_hub.broadcast_immediate({"type": "agent.activity", "entry": entry}))
        except RuntimeError:
            pass

    async def update_agent_access(
        self,
        *,
        access_mode: str | None = None,
        allow_cli_unredacted: bool | None = None,
        cli_token: str | None = None,
        mcp_port: int | None = None,
    ) -> dict[str, Any]:
        disconnect_cli = False
        if access_mode is not None:
            norm = access_mode.strip().lower()
            if norm not in ("off", "read", "debug"):
                raise ValueError("access_mode must be 'off', 'read', or 'debug'")
            if norm == "off" and self._agent_access_mode != "off":
                disconnect_cli = True
            self._agent_access_mode = norm
        if allow_cli_unredacted is not None:
            self._allow_cli_unredacted = bool(allow_cli_unredacted)
        if cli_token is not None:
            new_tok = cli_token.strip()
            if new_tok != self._cli_token:
                self._cli_token = new_tok
                disconnect_cli = True
        if mcp_port is not None:
            if not (0 <= int(mcp_port) <= 65535):
                raise ValueError("mcp_port must be between 0 and 65535")
            self._mcp_port = int(mcp_port)
            setter = getattr(self._controller, "set_mcp_port", None)
            if callable(setter):
                setter(self._mcp_port)

        self._ws_hub.update_cli_auth(
            cli_token=self._cli_token,
            agent_access_mode=self._agent_access_mode,
        )
        disconnected = 0
        if disconnect_cli:
            disconnected = await self._ws_hub.disconnect_cli_clients()
        return {
            "access_mode": self._agent_access_mode,
            "allow_cli_unredacted": self._allow_cli_unredacted,
            "has_cli_token": bool(self._cli_token),
            "disconnected_cli_ws": disconnected,
            "mcp_port": self._mcp_port,
        }

    @web.middleware
    async def _security_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
        started_monotonic = time.monotonic()
        origin = request.headers.get("Origin")
        if origin is not None and origin not in self._allowed_origins:
            return web.json_response({"error": "origin not allowed"}, status=403)

        if request.method == "OPTIONS":
            if request.path in self._HOST_ONLY_PATHS:
                return web.json_response(
                    {"error": "host-only authorization required", "code": "forbidden"},
                    status=403,
                )
            resp: web.StreamResponse = web.Response(status=204)
            self._apply_cors(resp, origin)
            return resp

        is_cli_request = False
        # WebSocket uses first-frame auth rather than Authorization header
        if request.path != "/api/v1/ws":
            auth = request.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                resp = web.json_response({"error": "missing bearer token"}, status=401)
                self._apply_cors(resp, origin)
                return resp
            provided = auth[len(prefix) :]

            is_session = bool(self._session_token) and hmac.compare_digest(provided, self._session_token)
            is_cli = (
                not is_session
                and bool(self._cli_token)
                and hmac.compare_digest(provided, self._cli_token)
            )
            if not is_session and not is_cli:
                resp = web.json_response({"error": "invalid bearer token"}, status=401)
                self._apply_cors(resp, origin)
                return resp

            if is_cli:
                is_cli_request = True
                if origin is not None:
                    self._record_agent_activity(request, status=403, duration_ms=0)
                    return web.json_response(
                        {
                            "error": "browser Origin header is not permitted for CLI token",
                            "code": "CLI_ORIGIN_FORBIDDEN",
                        },
                        status=403,
                    )
                if self._agent_access_mode == "off":
                    self._record_agent_activity(request, status=403, duration_ms=0)
                    return web.json_response(
                        {
                            "error": "CLI/Agent access is currently disabled in GlassProxy settings.",
                            "code": "AGENT_ACCESS_DISABLED",
                        },
                        status=403,
                    )
                if not is_cli_route_allowed(request.method, request.path, self._agent_access_mode):
                    self._record_agent_activity(request, status=403, duration_ms=0)
                    return web.json_response(
                        {
                            "error": f"Endpoint '{request.method} {request.path}' is not permitted in '{self._agent_access_mode}' CLI access mode.",
                            "code": "CLI_FORBIDDEN",
                        },
                        status=403,
                    )
                request[AUTH_PRINCIPAL_KEY] = "cli"
                request[AGENT_ACCESS_MODE_KEY] = self._agent_access_mode
                request[ALLOW_CLI_UNREDACTED_KEY] = self._allow_cli_unredacted
            else:
                request[AUTH_PRINCIPAL_KEY] = "session"
                request[AGENT_ACCESS_MODE_KEY] = self._agent_access_mode
                request[ALLOW_CLI_UNREDACTED_KEY] = True

                # Sensitive host-only endpoints require non-browser caller + stdin-negotiated host_token
                if request.path in self._HOST_ONLY_PATHS:
                    if origin is not None or not self._host_token:
                        return web.json_response(
                            {"error": "host-only authorization required", "code": "forbidden"},
                            status=403,
                        )
                    provided_host = request.headers.get("X-Glass-Host-Token", "")
                    if not hmac.compare_digest(provided_host, self._host_token):
                        return web.json_response(
                            {"error": "host-only authorization required", "code": "forbidden"},
                            status=403,
                        )

        try:
            response = await handler(request)
        except web.HTTPException as exc:
            if is_cli_request:
                elapsed = int((time.monotonic() - started_monotonic) * 1000)
                self._record_agent_activity(request, status=exc.status, duration_ms=elapsed)
            self._apply_cors(exc, origin)
            raise
        if is_cli_request:
            elapsed = int((time.monotonic() - started_monotonic) * 1000)
            self._record_agent_activity(request, status=response.status, duration_ms=elapsed)
        self._apply_cors(response, origin)
        return response

    def _apply_cors(self, response: web.StreamResponse, origin: str | None) -> None:
        if origin is not None and origin in self._allowed_origins:
            response.headers["Access-Control-Allow-Origin"] = origin
            response.headers["Vary"] = "Origin"
            response.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type, X-Filename"
            response.headers["Access-Control-Expose-Headers"] = "X-Glass-Har-Entries, Content-Disposition"
            response.headers["Access-Control-Allow-Methods"] = "GET, POST, PUT, PATCH, DELETE, OPTIONS"

    async def start(self) -> int:
        self._ws_hub.start()
        self._runner = web.AppRunner(self.app, access_log=None)
        await self._runner.setup()
        self._site = web.TCPSite(self._runner, host="127.0.0.1", port=self._config.control_port)
        await self._site.start()

        sockets = self._site._server.sockets  # type: ignore[union-attr]
        self.bound_port = int(sockets[0].getsockname()[1])
        return self.bound_port

    async def stop(self) -> None:
        await self._ws_hub.stop()
        if self._runner is not None:
            await self._runner.cleanup()
            self._runner = None
            self._site = None
