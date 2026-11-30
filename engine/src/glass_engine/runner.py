"""Unified asyncio runner orchestrating mitmproxy DumpMaster, SQLite storage, and aiohttp control plane."""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import signal
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from mitmproxy import options
from mitmproxy.proxy import mode_servers, mode_specs
from mitmproxy.tools import dump

from .addon import GlassAddon
from .breakpoints import BreakpointManager
from .composer import execute_composed_request, repeat_existing_flow
from .config import EngineConfig
from .control.server import ControlServer
from .control.ws_hub import WsHub
from .har import export_session_to_har, parse_har_archive
from .host_mapping import HostMappingStore
from .network_profile import NetworkProfileStore
from .onboarding import CertPortalServer, compute_android_subject_hash_old
from .protobuf_codec import ProtoSchemaStore
from .proxy_recovery import restore_system_proxy_if_dirty
from .rewrite_rules import RewriteRuleStore
from .script_hooks import DecryptHookStore
from .ssl_rules import SslRuleStore
from .storage.blob_store import BlobStore
from .storage.reader import StorageReader
from .storage.writer import StorageWriter
from .wireguard import (
    DEFAULT_WIREGUARD_PORT,
    build_wireguard_client_conf,
    build_wireguard_mode_spec,
    ensure_wireguard_keys,
)

logger = logging.getLogger("glass_engine")


def _install_mitmproxy_close_connection_guard() -> None:
    """Guard against an upstream mitmproxy ConnectionHandler cancellation race.

    In mitmproxy 12.x (`proxy/server.py`), cancelling `handle_connection()` while it
    awaits `server_event(DataReceived)` (e.g., aborting a >5 MiB upload at a request
    breakpoint) unwinds past `writer.close()`, leaving the client TCP socket open until
    client timeout. Attaching a completion callback ensures `writer.close()` always runs.
    """
    from mitmproxy.connection import ConnectionState
    from mitmproxy.proxy.server import ConnectionHandler

    if getattr(ConnectionHandler.close_connection, "_glass_close_guard", False):
        return

    orig_close = ConnectionHandler.close_connection

    def _guarded_close_connection(self: Any, connection: Any, half_close: bool = False) -> None:
        io = self.transports.get(connection)
        orig_close(self, connection, half_close)
        if not half_close and connection.state is ConnectionState.CLOSED and io is not None:
            writer = io.writer
            handler = io.handler
            if writer is not None:

                def _ensure_closed(_fut: Any = None) -> None:
                    try:
                        if not writer.is_closing():
                            writer.close()
                    except Exception:
                        pass
                    self.transports.pop(connection, None)

                if handler is not None and not handler.done():
                    handler.add_done_callback(_ensure_closed)
                else:
                    _ensure_closed()

    setattr(_guarded_close_connection, "_glass_close_guard", True)
    ConnectionHandler.close_connection = _guarded_close_connection  # type: ignore[method-assign]

# Always excluded in "all apps" local transparent capture mode to avoid VPN loops and SSH/git hangs
DEFAULT_LOCAL_EXCLUDES = (
    "!Surge",
    "!surge-mac",
    "!Clash",
    "!mihomo",
    "!Tailscale",
    "!tailscale",
    "!sing-box",
    "!Shadowrocket",
    "!GlassProxy",
    "!glass-proxy",
    "!ssh",
    "!ssh-agent",
)


def build_local_mode_spec(app_filter: str | None = None) -> str:
    """Build a valid mitmproxy `local:...` mode specification string.

    - When `app_filter` is empty: captures all local apps except known VPN/TUN & GlassProxy processes.
    - When `app_filter` specifies comma-separated entries (e.g. `Arc, Chrome, curl`):
      - If all entries are exclusions (`!foo`), appends default VPN exclusions as well.
      - If positive app names are given (e.g. `Arc, Chrome`), captures only those apps (never loops Surge).
    """
    raw = (app_filter or "").strip()
    if not raw:
        return "local:" + ",".join(DEFAULT_LOCAL_EXCLUDES)

    tokens = [tok.strip() for tok in raw.split(",") if tok.strip()]
    if not tokens:
        return "local:" + ",".join(DEFAULT_LOCAL_EXCLUDES)

    # Validate individual tokens (mitmproxy forbids mixing positive and negated process names)
    has_pos = any(not t.startswith("!") for t in tokens)
    has_neg = any(t.startswith("!") for t in tokens)
    if has_pos and has_neg:
        raise ValueError(
            "Cannot mix included apps (e.g. 'Arc') and excluded apps (e.g. '!Safari') in the same filter."
        )

    if has_neg:
        merged = list(tokens)
        existing = set(merged)
        for exc in DEFAULT_LOCAL_EXCLUDES:
            if exc not in existing:
                merged.append(exc)
                existing.add(exc)
        spec = "local:" + ",".join(merged)
    else:
        spec = "local:" + ",".join(tokens)

    # Validate directly with mitmproxy's parser
    mode_specs.ProxyMode.parse(spec)
    return spec


class _LogErrorCollector(logging.Handler):
    """Captures ERROR logs emitted during mitmproxy startup or server mode transitions."""

    def __init__(self) -> None:
        super().__init__(logging.ERROR)
        self.messages: list[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.messages.append(record.getMessage())


class EngineRunner:
    """Runs mitmproxy and the loopback control server on a single asyncio event loop."""

    def __init__(self, config: EngineConfig) -> None:
        self.config = config
        self.session_id: str = uuid.uuid4().hex
        self.recording: bool = True
        self.proxy_host: str = config.proxy_host
        self.proxy_port: int = config.proxy_port
        self.upstream_proxy: str | None = config.upstream_proxy
        self.local_capture: bool = False
        self.local_capture_filter: str = ""
        self.wireguard_enabled: bool = False
        self.wireguard_port: int = DEFAULT_WIREGUARD_PORT
        self.control_port: int = 0
        self.max_sessions: int = max(1, int(config.max_sessions))
        self.max_storage_mb: int = max(50, int(config.max_storage_mb))

        self._base_mode_obj: mode_specs.ProxyMode | None = None
        self._local_mode_obj: mode_specs.ProxyMode | None = None
        self._wireguard_mode_obj: mode_specs.ProxyMode | None = None
        self._modes_lock = asyncio.Lock()
        self._session_lock = asyncio.Lock()
        self.ssl_rules = SslRuleStore(config.ssl_rules_path)
        self.rewrite_rules = RewriteRuleStore(config.rewrite_rules_path)
        self.breakpoints = BreakpointManager(config.breakpoints_path)
        self.proto_schemas = ProtoSchemaStore(config.proto_schemas_dir)
        self.decrypt_hooks = DecryptHookStore(config.hooks_path)
        self.host_mapping = HostMappingStore(config.host_mapping_path)
        self.network_profile = NetworkProfileStore(config.network_profile_path)
        self._cert_portal = CertPortalServer(certs_dir=config.certs_dir, get_proxy_port=lambda: self.proxy_port)
        self._blob_store: BlobStore | None = None
        self._writer: StorageWriter | None = None
        self._reader: StorageReader | None = None
        self._ws_hub: WsHub | None = None
        self._control_server: ControlServer | None = None
        self._addon: GlassAddon | None = None
        self._master: dump.DumpMaster | None = None
        self._shutdown_requested = asyncio.Event()
        self._parent_died_unexpectedly = False
        self._parent_pid: int = config.parent_pid if config.parent_pid is not None else os.getppid()

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled
        if self._addon is not None:
            self._addon.set_recording(enabled)

    @property
    def cert_portal_port(self) -> int:
        return self._cert_portal.bound_port if self._cert_portal.running else 0

    @property
    def wireguard_conf_path(self) -> Path:
        return self.config.certs_dir / "wireguard.conf"

    def _compose_active_modes(self) -> list[mode_specs.ProxyMode]:
        assert self._base_mode_obj is not None
        modes: list[mode_specs.ProxyMode] = [self._base_mode_obj]
        if self._local_mode_obj is not None:
            modes.append(self._local_mode_obj)
        if self._wireguard_mode_obj is not None:
            modes.append(self._wireguard_mode_obj)
        return modes

    async def _apply_modes(self, modes: list[mode_specs.ProxyMode]) -> tuple[bool, list[str]]:
        if self._master is None:
            raise RuntimeError("Proxy engine is not initialized yet")
        ps = self._master.addons.get("proxyserver")
        if ps is None:
            raise RuntimeError("mitmproxy proxyserver addon unavailable")
        collector = _LogErrorCollector()
        root_logger = logging.getLogger()
        root_logger.addHandler(collector)
        try:
            ok = await ps.servers.update(modes)
            return ok, collector.messages
        finally:
            root_logger.removeHandler(collector)

    async def set_local_capture(self, enabled: bool, app_filter: str | None = None) -> dict[str, Any]:
        """Hot-toggle mitmproxy OS-level transparent local capture without restarting the sidecar."""
        async with self._modes_lock:
            if self._master is None or self._base_mode_obj is None:
                raise RuntimeError("Proxy engine is not initialized yet")

            prev_local = self._local_mode_obj
            normalized_filter = (app_filter if app_filter is not None else self.local_capture_filter).strip()
            self._local_mode_obj = (
                mode_specs.ProxyMode.parse(build_local_mode_spec(normalized_filter)) if enabled else None
            )

            ok, errors = await self._apply_modes(self._compose_active_modes())
            if not ok:
                self._local_mode_obj = prev_local
                rb_ok, rb_errors = await self._apply_modes(self._compose_active_modes())
                if not rb_ok:
                    self._local_mode_obj = None
                    self.local_capture = False
                    errors = [*errors, f"rollback also failed: {' | '.join(rb_errors) or 'unknown error'}"]
                detail = " | ".join(errors) or (
                    "Failed to start OS transparent capture (Mitmproxy Redirector). "
                    "Please approve the Network Extension / permission prompt in macOS System Settings."
                )
                raise RuntimeError(detail)

            self.local_capture = enabled
            self.local_capture_filter = normalized_filter
            return {
                "enabled": self.local_capture,
                "app_filter": self.local_capture_filter,
            }

    async def set_wireguard(self, enabled: bool, port: int | None = None) -> dict[str, Any]:
        """Hot-toggle mitmproxy WireGuard mode for zero-friction iOS/Android/Flutter capture."""
        async with self._modes_lock:
            if self._master is None or self._base_mode_obj is None:
                raise RuntimeError("Proxy engine is not initialized yet")

            target_port = port if port is not None else self.wireguard_port
            prev_wg = self._wireguard_mode_obj
            if enabled:
                ensure_wireguard_keys(self.wireguard_conf_path)
                spec = build_wireguard_mode_spec(self.wireguard_conf_path, target_port)
                self._wireguard_mode_obj = mode_specs.ProxyMode.parse(spec)
            else:
                self._wireguard_mode_obj = None

            ok, errors = await self._apply_modes(self._compose_active_modes())
            if not ok:
                self._wireguard_mode_obj = prev_wg
                rb_ok, rb_errors = await self._apply_modes(self._compose_active_modes())
                if not rb_ok:
                    self._wireguard_mode_obj = None
                    self.wireguard_enabled = False
                    errors = [*errors, f"rollback also failed: {' | '.join(rb_errors) or 'unknown error'}"]
                detail = " | ".join(errors) or f"Failed to start WireGuard server on UDP port {target_port}"
                raise RuntimeError(detail)

            self.wireguard_enabled = enabled
            if enabled:
                self.wireguard_port = target_port
            return {
                "enabled": self.wireguard_enabled,
                "port": self.wireguard_port,
            }

    def get_wireguard_client_config(self, endpoint_ip: str) -> dict[str, Any]:
        info = build_wireguard_client_conf(
            conf_path=self.wireguard_conf_path,
            endpoint_ip=endpoint_ip,
            port=self.wireguard_port,
        )
        return {
            "enabled": self.wireguard_enabled,
            **info,
        }

    async def set_cert_portal(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            port = await self._cert_portal.start(host="0.0.0.0", port=0)
            return {"enabled": True, "port": port}
        await self._cert_portal.stop()
        return {"enabled": False, "port": 0}

    def get_android_cert_hash(self) -> dict[str, str]:
        pem = self.config.certs_dir / "mitmproxy-ca-cert.pem"
        if not pem.exists():
            raise FileNotFoundError("CA certificate not generated yet")
        h = compute_android_subject_hash_old(pem)
        return {"hash": h, "filename": f"{h}.0", "pem_path": str(pem)}

    async def clear_session(self) -> str:
        async with self._session_lock:
            old_session_id = self.session_id
            new_session_id = uuid.uuid4().hex
            if self._writer is not None:
                await self._writer.rotate_session(old_session_id, new_session_id, "Default Session")
            self.session_id = new_session_id
            if self._addon is not None:
                self._addon.reset_session_state(new_session_id)
            if self._ws_hub is not None:
                self._ws_hub.clear_pending()
            return new_session_id

    async def create_new_session(self, name: str | None = None) -> dict[str, Any]:
        async with self._session_lock:
            if self._writer is None or self._reader is None:
                raise RuntimeError("Engine storage is not initialized yet")
            old_session_id = self.session_id
            new_session_id = uuid.uuid4().hex
            clean_name = (name or "").strip()[:120] or "Session"
            await self._writer.archive_and_start_session(old_session_id, new_session_id, clean_name)
            self.session_id = new_session_id
            if self._addon is not None:
                self._addon.reset_session_state(new_session_id)
            if self._ws_hub is not None:
                self._ws_hub.clear_pending()
            await self._writer.prune_storage(
                active_session_id=self.session_id,
                max_sessions=self.max_sessions,
                max_total_bytes=self.max_storage_mb * 1024 * 1024,
            )
            created = await asyncio.to_thread(
                self._reader.get_session,
                new_session_id,
                active_session_id=self.session_id,
            )
            return created or {
                "id": new_session_id,
                "name": clean_name,
                "source": "live",
                "pinned": False,
                "is_active": True,
                "flow_count": 0,
                "total_bytes": 0,
            }

    async def update_session(
        self,
        session_id: str,
        *,
        name: str | None = None,
        pinned: bool | None = None,
    ) -> dict[str, Any] | None:
        if self._writer is None or self._reader is None:
            raise RuntimeError("Engine storage is not initialized yet")
        updated = await self._writer.update_session(session_id, name=name, pinned=pinned)
        if not updated:
            return None
        return await asyncio.to_thread(
            self._reader.get_session,
            session_id,
            active_session_id=self.session_id,
        )

    async def delete_session(self, session_id: str) -> bool:
        async with self._session_lock:
            if session_id == self.session_id:
                raise ValueError("Cannot delete the currently active live session; use Clear instead.")
            if self._writer is None:
                raise RuntimeError("Engine storage is not initialized yet")
            return await self._writer.delete_session(session_id)

    async def import_har(self, raw_bytes: bytes, *, filename: str | None = None) -> dict[str, Any]:
        if self._writer is None or self._reader is None:
            raise RuntimeError("Engine storage is not initialized yet")
        default_name = "Imported HAR"
        if filename and filename.strip():
            stem = Path(filename.strip()).stem
            if stem:
                default_name = f"HAR: {stem}"[:120]
        session_name, entries = await asyncio.to_thread(
            parse_har_archive,
            raw_bytes,
            default_name=default_name,
        )
        await self._writer.prune_storage(
            active_session_id=self.session_id,
            max_sessions=max(1, self.max_sessions - 1),
            max_total_bytes=self.max_storage_mb * 1024 * 1024,
        )
        new_session_id = uuid.uuid4().hex
        imported_count = await self._writer.import_har_session(new_session_id, session_name, entries)
        session = await asyncio.to_thread(
            self._reader.get_session,
            new_session_id,
            active_session_id=self.session_id,
        )
        return {
            "session": session,
            "imported_count": imported_count,
        }

    async def export_har(
        self,
        session_id: str,
        *,
        flow_ids: list[str] | None = None,
        q: str | None = None,
        host: str | None = None,
        client_ip: str | None = None,
        protocol: str | None = None,
        status_group: str | None = None,
        sanitize: bool = False,
    ) -> tuple[dict[str, Any], int]:
        if self._writer is None or self._reader is None:
            raise RuntimeError("Engine storage is not initialized yet")
        await self._writer.flush()
        sess = await asyncio.to_thread(self._reader.get_session, session_id, active_session_id=self.session_id)
        if sess is None:
            raise KeyError(f"Session '{session_id}' not found")
        return await asyncio.to_thread(
            export_session_to_har,
            self._reader,
            session_id,
            flow_ids=flow_ids,
            q=q,
            host=host,
            client_ip=client_ip,
            protocol=protocol,
            status_group=status_group,
            sanitize=sanitize,
        )

    async def prune_storage(self) -> dict[str, Any]:
        if self._writer is None or self._reader is None:
            raise RuntimeError("Engine storage is not initialized yet")
        result = await self._writer.prune_storage(
            active_session_id=self.session_id,
            max_sessions=self.max_sessions,
            max_total_bytes=self.max_storage_mb * 1024 * 1024,
        )
        stats = await asyncio.to_thread(
            self._reader.get_storage_stats,
            max_sessions=self.max_sessions,
            max_storage_mb=self.max_storage_mb,
        )
        return {**result, "storage": stats}

    async def update_storage_quotas(self, *, max_sessions: int | None = None, max_storage_mb: int | None = None) -> dict[str, Any]:
        if max_sessions is not None:
            if not (1 <= max_sessions <= 200):
                raise ValueError("max_sessions must be between 1 and 200")
            self.max_sessions = max_sessions
        if max_storage_mb is not None:
            if not (50 <= max_storage_mb <= 51200):
                raise ValueError("max_storage_mb must be between 50 and 51200")
            self.max_storage_mb = max_storage_mb
        return await self.prune_storage()

    async def compose_request(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self._writer is None or self._ws_hub is None:
            raise RuntimeError("Engine storage is not initialized yet")
        return await execute_composed_request(
            session_id=self.session_id,
            writer=self._writer,
            ws_hub=self._ws_hub,
            method=str(payload.get("method", "GET")),
            url=str(payload.get("url", "")),
            headers=payload.get("headers"),
            body_text=payload.get("body_text"),
            body_base64=payload.get("body_base64"),
            follow_redirects=bool(payload.get("follow_redirects", False)),
            verify_ssl=not bool(payload.get("insecure_ssl", False)),
            timeout_s=float(payload.get("timeout_s", 30.0)),
            upstream_proxy=self.upstream_proxy,
            upstream_auth=self.config.upstream_auth,
            get_active_session_id=lambda: self.session_id,
        )

    async def repeat_flow(self, flow_id: str) -> dict[str, Any]:
        if self._reader is None or self._writer is None or self._ws_hub is None:
            raise RuntimeError("Engine storage is not initialized yet")
        return await repeat_existing_flow(
            flow_id=flow_id,
            session_id=self.session_id,
            reader=self._reader,
            writer=self._writer,
            ws_hub=self._ws_hub,
            upstream_proxy=self.upstream_proxy,
            upstream_auth=self.config.upstream_auth,
            get_active_session_id=lambda: self.session_id,
        )

    async def send_ws_message(
        self,
        flow_id: str,
        *,
        direction: str,
        opcode: str,
        payload_bytes: bytes,
    ) -> dict[str, Any]:
        if self._addon is None or self._master is None:
            raise RuntimeError("Proxy engine is not initialized yet")
        flow = self._addon.get_active_ws_flow(flow_id)
        if flow is None:
            raise LookupError("WebSocket connection is closed or no longer active.")
        ps = self._master.addons.get("proxyserver")
        if ps is None or not hasattr(ps, "inject_websocket"):
            raise RuntimeError("mitmproxy proxyserver inject_websocket is unavailable")
        to_client = direction == "to_client"
        is_text = opcode == "text"
        ps.inject_websocket(flow, to_client, payload_bytes, is_text)
        return {
            "sent": True,
            "flow_id": flow_id,
            "direction": direction,
            "opcode": opcode,
            "size_bytes": len(payload_bytes),
        }

    def request_shutdown(self) -> None:
        if not self._shutdown_requested.is_set():
            self._shutdown_requested.set()
            self.breakpoints.resume_all(action="resume")
            if self._master is not None:
                self._master.shutdown()

    def _start_stdin_watchdog(self, loop: asyncio.AbstractEventLoop) -> None:
        """Monitors stdin pipe EOF so sidecar exits immediately if parent dies unexpectedly."""

        def _watch() -> None:
            try:
                while True:
                    line = sys.stdin.readline()
                    if line == "":
                        # Parent died (e.g. SIGKILL/OOM) without sending cooperative shutdown!
                        # Restore OS system proxy immediately before initiating engine shutdown.
                        self._parent_died_unexpectedly = True
                        restore_system_proxy_if_dirty(
                            self.config.proxy_guard_state_path,
                            expected_owner_pid=self._parent_pid,
                        )
                        loop.call_soon_threadsafe(self.request_shutdown)
                        return
                    stripped = line.strip()
                    if stripped == '{"command":"shutdown"}':
                        loop.call_soon_threadsafe(self.request_shutdown)
                        return
            except Exception:  # noqa: BLE001
                self._parent_died_unexpectedly = True
                restore_system_proxy_if_dirty(
                    self.config.proxy_guard_state_path,
                    expected_owner_pid=self._parent_pid,
                )
                loop.call_soon_threadsafe(self.request_shutdown)

        t = threading.Thread(target=_watch, name="glass-stdin-watchdog", daemon=True)
        t.start()

    async def run(self, on_ready: Callable[[dict[str, Any]], None] | None = None) -> None:
        _install_mitmproxy_close_connection_guard()
        loop = asyncio.get_running_loop()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.config.certs_dir.mkdir(parents=True, exist_ok=True)

        self._blob_store = BlobStore(self.config.blobs_dir, threshold_bytes=self.config.blob_threshold_bytes)
        self._writer = StorageWriter(self.config.db_path, self._blob_store)
        await self._writer.create_session(self.session_id, "Default Session")
        await self._writer.prune_storage(
            active_session_id=self.session_id,
            max_sessions=self.max_sessions,
            max_total_bytes=self.max_storage_mb * 1024 * 1024,
        )
        self._reader = StorageReader(self.config.db_path, self._blob_store)

        self._ws_hub = WsHub(
            session_token=self.config.session_token,
            get_state=lambda: {
                "session_id": self.session_id,
                "recording": self.recording,
                "local_capture": self.local_capture,
                "local_capture_filter": self.local_capture_filter,
                "wireguard_enabled": self.wireguard_enabled,
                "wireguard_port": self.wireguard_port,
                "cert_portal_port": self.cert_portal_port,
                "ssl_rules": self.ssl_rules.snapshot(),
                "rewrite_rules": self.rewrite_rules.snapshot(),
                "breakpoints": self.breakpoints.snapshot(),
                "paused_breakpoints": self.breakpoints.list_paused(),
                "decrypt_hooks": self.decrypt_hooks.snapshot(),
                "host_mapping": self.host_mapping.snapshot(),
                "network_profile": self.network_profile.snapshot(),
            },
        )
        self._control_server = ControlServer(
            config=self.config,
            controller=self,
            writer=self._writer,
            reader=self._reader,
            ws_hub=self._ws_hub,
        )
        self.control_port = await self._control_server.start()

        proxy_ready = asyncio.Event()

        def _on_mitm_running() -> None:
            proxy_ready.set()

        self._addon = GlassAddon(
            session_id=self.session_id,
            writer=self._writer,
            ws_hub=self._ws_hub,
            ssl_rules=self.ssl_rules,
            rewrite_rules=self.rewrite_rules,
            breakpoints=self.breakpoints,
            host_mapping=self.host_mapping,
            network_profile=self.network_profile,
            certs_dir=self.config.certs_dir,
            get_proxy_port=lambda: self.proxy_port,
            control_port=self.control_port,
            on_running=_on_mitm_running,
        )

        startup_errors = _LogErrorCollector()
        root_logger = logging.getLogger()
        root_logger.addHandler(startup_errors)

        listen_spec = f"{self.config.proxy_host}:{self.config.proxy_port}"
        if self.config.upstream_proxy:
            mode_spec = f"upstream:{self.config.upstream_proxy}@{listen_spec}"
        else:
            mode_spec = f"regular@{listen_spec}"
        self._base_mode_obj = mode_specs.ProxyMode.parse(mode_spec)

        opts = options.Options(
            mode=[mode_spec],
            confdir=str(self.config.certs_dir),
            ssl_insecure=False,
        )
        self._master = dump.DumpMaster(opts, loop=loop, with_termlog=False, with_dumper=False)
        # Remove mitmproxy's CLI ErrorCheck addon because it calls `sys.exit(1)` directly on startup
        # errors instead of letting us emit a structured JSON error over stdout.
        errorcheck = self._master.addons.get("errorcheck")
        if errorcheck is not None:
            errorcheck.finish()
            self._master.addons.remove(errorcheck)

        update_opts: dict[str, Any] = {"stream_large_bodies": self.config.stream_large_bodies}
        if self.config.upstream_proxy and self.config.upstream_auth:
            update_opts["upstream_auth"] = self.config.upstream_auth
        self._master.options.update(**update_opts)
        self._master.addons.add(self._addon)

        for sig in (signal.SIGINT, signal.SIGTERM, getattr(signal, "SIGHUP", None)):
            if sig is None:
                continue
            try:
                loop.add_signal_handler(sig, self.request_shutdown)
            except (NotImplementedError, ValueError):
                pass

        if self.config.enable_stdin_watchdog:
            self._start_stdin_watchdog(loop)

        master_task = asyncio.create_task(self._master.run(), name="glass-mitmproxy")
        try:
            ready_waiter = asyncio.create_task(proxy_ready.wait())
            done, pending = await asyncio.wait(
                {ready_waiter, master_task},
                return_when=asyncio.FIRST_COMPLETED,
                timeout=15.0,
            )
            for p in pending:
                if p is ready_waiter:
                    p.cancel()

            if master_task in done:
                self._raise_startup_failure(master_task.exception(), startup_errors.messages)

            if not proxy_ready.is_set():
                raise TimeoutError("Timed out waiting for mitmproxy proxyserver to start")

            actual_port = await self._wait_for_proxy_port(timeout=5.0, startup_errors=startup_errors.messages)
            self.proxy_port = actual_port
            root_logger.removeHandler(startup_errors)

            ready_payload = {
                "event": "ready",
                "protocol_version": self.config.protocol_version,
                "control_host": "127.0.0.1",
                "control_port": self.control_port,
                "proxy_host": self.proxy_host,
                "proxy_port": self.proxy_port,
                "upstream_proxy": self.upstream_proxy,
                "session_id": self.session_id,
                "engine_pid": os.getpid(),
            }
            if on_ready is not None:
                on_ready(ready_payload)

            await master_task
        finally:
            root_logger.removeHandler(startup_errors)
            # Stop accepting new captures and release any paused breakpoints so shutdown never hangs
            if self._addon is not None:
                self._addon.set_recording(False)
            self.breakpoints.resume_all(action="resume")
            # 1. Immediately clear transparent local capture rules and close Mitmproxy Redirector cleanly
            await self._shutdown_local_redirector_cleanly()
            # 2. Safety net: if parent died unexpectedly (SIGKILL/OOM), ensure OS proxy is restored
            if self._parent_died_unexpectedly:
                restore_system_proxy_if_dirty(
                    self.config.proxy_guard_state_path,
                    expected_owner_pid=self._parent_pid,
                )
            if not master_task.done():
                self._master.shutdown()
                try:
                    await asyncio.wait_for(master_task, timeout=2.5)
                except (asyncio.TimeoutError, asyncio.CancelledError):
                    master_task.cancel()
            await self._cert_portal.stop()
            await self._control_server.stop()
            await self._writer.close()

    async def _shutdown_local_redirector_cleanly(self) -> None:
        """Ensure OS transparent proxy stops intercepting and Mitmproxy Redirector tears down cleanly."""
        self.local_capture = False
        server = mode_servers.LocalRedirectorInstance._server
        if server is None:
            return
        try:
            server.set_intercept("")
        except Exception:  # noqa: BLE001
            pass
        try:
            server.close()
            await asyncio.wait_for(server.wait_closed(), timeout=2.0)
        except Exception:  # noqa: BLE001
            pass
        finally:
            mode_servers.LocalRedirectorInstance._server = None
            mode_servers.LocalRedirectorInstance._instance = None

    def _raise_startup_failure(self, exc: BaseException | None, messages: list[str]) -> None:
        combined = " | ".join(messages)
        low = combined.lower()
        if "address already in use" in low or "errno 48" in low or "errno 98" in low or "10048" in low:
            raise OSError(errno.EADDRINUSE, combined or f"Port {self.config.proxy_port} is already in use")
        if exc is not None:
            raise exc
        raise RuntimeError(combined or "mitmproxy exited prematurely during startup")

    async def _wait_for_proxy_port(self, *, timeout: float, startup_errors: list[str]) -> int:
        assert self._master is not None
        ps = self._master.addons.get("proxyserver")
        deadline = asyncio.get_running_loop().time() + timeout
        while asyncio.get_running_loop().time() < deadline:
            if startup_errors:
                self._raise_startup_failure(None, startup_errors)
            if ps is not None:
                addrs = ps.listen_addrs()
                if addrs:
                    return int(addrs[0][1])
            await asyncio.sleep(0.05)
        if startup_errors:
            self._raise_startup_failure(None, startup_errors)
        raise RuntimeError(f"Proxy server failed to bind {self.config.proxy_host}:{self.config.proxy_port}")
