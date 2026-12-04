"""aiohttp local control plane server with Origin allowlist and Bearer Token middleware."""

from __future__ import annotations

import hmac
from typing import Any

from aiohttp import web

from ..config import EngineConfig
from ..storage.reader import StorageReader
from ..storage.writer import StorageWriter
from .routes import EngineController, register_routes
from .ws_hub import WsHub


class ControlServer:
    """Loopback-only HTTP + WebSocket server sharing mitmproxy's asyncio event loop."""

    _HOST_ONLY_PATHS = frozenset(
        {
            "/api/v1/cert/export",
            "/api/v1/cert/import",
            "/api/v1/wireguard/keys/identity",
            "/api/v1/wireguard/keys/export",
            "/api/v1/wireguard/keys/import",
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
        self._allowed_origins = set(config.allowed_origins)
        self._session_token = config.session_token
        self._host_token = config.host_token
        self._ws_hub = ws_hub

        self.app = web.Application(middlewares=[self._security_middleware])
        register_routes(
            self.app,
            controller=controller,
            writer=writer,
            reader=reader,
            ws_hub=ws_hub,
        )
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self.bound_port: int = 0

    @web.middleware
    async def _security_middleware(self, request: web.Request, handler: Any) -> web.StreamResponse:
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

        # WebSocket uses first-frame auth rather than Authorization header
        if request.path != "/api/v1/ws":
            auth = request.headers.get("Authorization", "")
            prefix = "Bearer "
            if not auth.startswith(prefix):
                resp = web.json_response({"error": "missing bearer token"}, status=401)
                self._apply_cors(resp, origin)
                return resp
            provided = auth[len(prefix) :]
            if not hmac.compare_digest(provided, self._session_token):
                resp = web.json_response({"error": "invalid bearer token"}, status=401)
                self._apply_cors(resp, origin)
                return resp

            # Sensitive Root CA private key operations (export & replacement import) are restricted
            # strictly to the native desktop host (non-browser caller presenting the stdin-only
            # host_token, never exposed to WebView JS or ordinary REST clients).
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
            self._apply_cors(exc, origin)
            raise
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
