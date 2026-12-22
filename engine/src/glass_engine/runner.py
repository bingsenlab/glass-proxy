"""Unified asyncio runner orchestrating mitmproxy DumpMaster, SQLite storage, and aiohttp control plane."""

from __future__ import annotations

import asyncio
import errno
import logging
import os
import signal
import stat
import sys
import threading
import uuid
from pathlib import Path
from typing import Any, Callable

from mitmproxy import options
from mitmproxy.proxy import mode_servers, mode_specs
from mitmproxy.tools import dump

from .addon import GlassAddon, _install_mitmproxy_quic_ignore_guard
from .breakpoints import BreakpointManager
from .ca_bundle import (
    CaBundleError,
    build_mitmproxy_certstore,
    export_ca_bundle as build_ca_export_bundle,
    get_active_ca_fingerprint,
    install_ca_bundle as write_ca_bundle_files,
    parse_and_validate_ca_bundle,
    sync_derived_ca_files,
)
from .composer import execute_composed_request, repeat_existing_flow
from .config import EngineConfig
from .control.server import ControlServer
from .control.ws_hub import WsHub
from .har import export_session_to_har, parse_har_archive
from .host_mapping import HostMappingStore
from .network_profile import NetworkProfileStore
from .onboarding import (
    CertPortalServer,
    compute_android_subject_hash_old,
    load_authoritative_public_cert_pem,
)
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
    WireGuardKeysError,
    build_wireguard_client_conf,
    build_wireguard_keys_export,
    build_wireguard_mode_spec,
    ensure_wireguard_keys,
    ensure_wireguard_keys_strict,
    install_wireguard_keys,
    parse_and_validate_wireguard_keys,
    read_wireguard_key_identity,
)

logger = logging.getLogger("glass_engine")

# Valid non-empty positive spec whose Swift `InterceptConf.defaultAction` is `false` (reject all flows).
# Used on macOS instead of `""`, which causes mitmproxy-rs 0.12.x's Network Extension to trap/skip clearing
# `self.spec` and silently blackhole local traffic.
_MACOS_NOOP_INTERCEPT_SPEC = "__glassproxy_noop_disabled__"
_LOCAL_REDIRECTOR_SOCKET_DIR = Path("/tmp")
_MACOS_SILENCE_FLUSH_SECONDS = 0.05
# Set to True while `set_local_capture(...)` runs `_apply_modes` on macOS so `_guarded_stop()` only
# detaches `_instance`: filter updates reuse the live `_server` in-place without dropping active flows,
# and manual disable performs strict teardown + error reporting right after `_apply_modes`.
_DEFER_LOCAL_REDIRECTOR_CLOSE = False


def _cleanup_own_local_redirector_socket(
    pid: int | None = None,
    socket_dir: Path | None = None,
) -> bool:
    """Remove this process's own `/tmp/mitmproxy-<pid>` Unix socket after shutdown so same-PID re-enable succeeds."""
    target_pid = os.getpid() if pid is None else pid
    base_dir = _LOCAL_REDIRECTOR_SOCKET_DIR if socket_dir is None else socket_dir
    sock_path = base_dir / f"mitmproxy-{target_pid}"
    try:
        st = sock_path.lstat()
    except FileNotFoundError:
        return False
    except OSError:
        return False
    if not stat.S_ISSOCK(st.st_mode):
        return False
    try:
        sock_path.unlink(missing_ok=True)
        return True
    except OSError:
        return False


def _install_mitmproxy_local_stop_guard() -> None:
    """Fix macOS LocalRedirectorInstance._stop() for both filter updates and full teardown.

    - When updating the Local Capture filter while keeping capture enabled (`_REUSING_LOCAL_REDIRECTOR`),
      only clear `_instance` so the immediately following `_start()` reuses the existing `_server` and
      calls `set_intercept(new_spec)` atomically without disconnecting live flows.
    - When genuinely disabling Local Capture or shutting down on macOS, silence the Network Extension
      with `_MACOS_NOOP_INTERCEPT_SPEC` (avoiding upstream's broken `set_intercept("")`), flush briefly,
      close IPC, wait for `wait_closed()`, and unlink our own `/tmp/mitmproxy-<pid>` socket.
    """
    orig_stop = mode_servers.LocalRedirectorInstance._stop
    if getattr(orig_stop, "_glass_local_stop_guarded", False):
        return

    async def _guarded_stop(self: Any) -> None:
        if sys.platform != "darwin":
            if self.__class__._instance is None or self.__class__._server is None:
                self.__class__._instance = None
                return
            await orig_stop(self)
            return

        cls = self.__class__
        server = cls._server
        cls._instance = None
        if _DEFER_LOCAL_REDIRECTOR_CLOSE and server is not None:
            # Caller (`set_local_capture`) either reuses `_server` for an updated filter or runs
            # strict teardown immediately after `_apply_modes` completes.
            return
        if server is None:
            _cleanup_own_local_redirector_socket()
            return
        try:
            server.set_intercept(_MACOS_NOOP_INTERCEPT_SPEC)
        except Exception:  # noqa: BLE001
            pass
        await asyncio.sleep(_MACOS_SILENCE_FLUSH_SECONDS)
        wait_ok = False
        try:
            server.close()
            await asyncio.wait_for(server.wait_closed(), timeout=2.0)
            wait_ok = True
        except Exception:  # noqa: BLE001
            pass
        finally:
            cls._instance = None
            if wait_ok:
                cls._server = None
                _cleanup_own_local_redirector_socket()

    setattr(_guarded_stop, "_glass_local_stop_guarded", True)
    mode_servers.LocalRedirectorInstance._stop = _guarded_stop  # type: ignore[method-assign]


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

# Always excluded in "all apps" local transparent capture mode to avoid VPN loops,
# macOS mDNSResponder/Surge Fake-IP DNS poisoning on NE teardown, and system daemon breakage.
DEFAULT_LOCAL_EXCLUDES = (
    "!Surge",
    "!surge-mac",
    "!Clash",
    "!mihomo",
    "!Tailscale",
    "!tailscale",
    "!sing-box",
    "!Shadowrocket",
    "!AdGuard",
    "!adguard",
    "!AdLock",
    "!adlock",
    "!CloudflareWARP",
    "!warp-svc",
    "!GlassProxy",
    "!glass-proxy",
    "!glass-engine",
    "!mDNSResponder",
    "!trustd",
    "!ocspd",
    "!apsd",
    "!usbmuxd",
    "!AMPDeviceDiscoveryAgent",
    "!timed",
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
        self.wireguard_port: int = config.wireguard_port
        self.wireguard_restore_state: str = "restoring" if config.wireguard_enabled else "idle"
        self._wg_user_touched: bool = False
        self._wg_restore_task: asyncio.Task[None] | None = None
        self._ephemeral_prune_task: asyncio.Task[None] | None = None
        self.control_port: int = 0
        self.mcp_port: int = 0
        self.max_sessions: int = max(1, int(config.max_sessions))
        self.max_storage_mb: int = max(50, int(config.max_storage_mb))

        self._base_mode_obj: mode_specs.ProxyMode | None = None
        self._local_mode_obj: mode_specs.ProxyMode | None = None
        self._wireguard_mode_obj: mode_specs.ProxyMode | None = None
        self._modes_lock = asyncio.Lock()
        self._session_lock = asyncio.Lock()
        self._cert_lock = asyncio.Lock()
        self.ssl_rules = SslRuleStore(config.ssl_rules_path)
        root_dir = config.data_dir.parent
        self.rewrite_rules = RewriteRuleStore(
            config.rewrite_rules_path,
            protected_paths=[
                config.certs_dir,
                root_dir / "runtime.json",
                root_dir / "settings.json",
                root_dir / "mcp_lan_secret.json",
            ],
        )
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
        self._master_task: asyncio.Task[None] | None = None
        self._silenced_redirector: Any = None
        self._closed_redirector: Any = None
        self._delayed_close_handle: asyncio.TimerHandle | None = None
        self._shutdown_requested = asyncio.Event()
        self._parent_died_unexpectedly = False
        self._parent_pid: int = config.parent_pid if config.parent_pid is not None else os.getppid()

    def set_recording(self, enabled: bool) -> None:
        self.recording = enabled
        if self._addon is not None:
            self._addon.set_recording(enabled)

    def set_mcp_port(self, port: int) -> None:
        self.mcp_port = max(0, int(port))
        if self._addon is not None:
            self._addon.set_mcp_port(self.mcp_port)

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

        # mitmproxy's AsyncioServerInstance._stop() calls `s.close()` without awaiting
        # `wait_closed()` (working around CPython #104344 on TCP servers). Rust-backed
        # WireGuardServer UDP sockets release asynchronously on Tokio, so an immediate
        # rebind on the same UDP port can fail with EADDRINUSE unless we await `wait_closed()`.
        target_modes = set(modes)
        stopping_wg: list[tuple[Any, list[Any]]] = []
        for inst in ps.servers:
            if (
                isinstance(inst, mode_servers.WireGuardServerInstance)
                and inst.mode not in target_modes
            ):
                servers = list(getattr(inst, "_servers", ()) or ())
                if servers:
                    stopping_wg.append((inst, servers))

        collector = _LogErrorCollector()
        root_logger = logging.getLogger()
        root_logger.addHandler(collector)
        try:
            ok = await ps.servers.update(modes)
        finally:
            root_logger.removeHandler(collector)
            for inst, servers in stopping_wg:
                # Only wait on instances whose `_stop()` actually ran and cleared `_servers`.
                if getattr(inst, "_servers", None):
                    continue
                for srv in servers:
                    wait_closed = getattr(srv, "wait_closed", None)
                    if callable(wait_closed):
                        try:
                            await asyncio.wait_for(wait_closed(), timeout=1.5)
                        except Exception as exc:  # noqa: BLE001
                            logger.debug("WireGuardServer.wait_closed() did not finish cleanly: %s", exc)
        return ok, collector.messages

    async def set_local_capture(self, enabled: bool, app_filter: str | None = None) -> dict[str, Any]:
        """Hot-toggle mitmproxy OS-level transparent local capture without restarting the sidecar."""
        global _DEFER_LOCAL_REDIRECTOR_CLOSE
        async with self._modes_lock:
            if self._master is None or self._base_mode_obj is None:
                raise RuntimeError("Proxy engine is not initialized yet")

            prev_local = self._local_mode_obj
            normalized_filter = (app_filter if app_filter is not None else self.local_capture_filter).strip()
            self._local_mode_obj = (
                mode_specs.ProxyMode.parse(build_local_mode_spec(normalized_filter)) if enabled else None
            )

            # Before starting a brand-new Local Capture redirector on macOS, clear any stale socket
            # for our own PID and reset lifecycle sentinels so a newly allocated server is never skipped.
            if enabled and sys.platform == "darwin" and mode_servers.LocalRedirectorInstance._server is None:
                self._silenced_redirector = None
                self._closed_redirector = None
                _cleanup_own_local_redirector_socket()

            # Defer closing `_server` inside `_guarded_stop()` during `set_local_capture` on macOS:
            # - When updating filter while staying enabled, `_start()` reuses the live `_server` in-place.
            # - When manually disabling, `_shutdown_local_redirector_cleanly(strict=True)` below executes
            #   the teardown and propagates any silence/close error instead of swallowing it.
            defer_close = bool(
                sys.platform == "darwin"
                and mode_servers.LocalRedirectorInstance._server is not None
            )
            _DEFER_LOCAL_REDIRECTOR_CLOSE = defer_close
            try:
                ok, errors = await self._apply_modes(self._compose_active_modes())
                if not ok:
                    self._local_mode_obj = prev_local
                    rb_ok, rb_errors = await self._apply_modes(self._compose_active_modes())
                    if not rb_ok:
                        self._local_mode_obj = None
                        self.local_capture = False
                        if sys.platform == "darwin":
                            await self._shutdown_local_redirector_cleanly()
                        errors = [*errors, f"rollback also failed: {' | '.join(rb_errors) or 'unknown error'}"]
                    detail = " | ".join(errors) or (
                        "Failed to start OS transparent capture (Mitmproxy Redirector). "
                        "Please approve the Network Extension / permission prompt in macOS System Settings."
                    )
                    raise RuntimeError(detail)
            finally:
                _DEFER_LOCAL_REDIRECTOR_CLOSE = False

            if not enabled and sys.platform == "darwin":
                # Manual disable must verify clean redirector teardown and surface IPC/close failures
                # instead of silently reporting success to the UI.
                await self._shutdown_local_redirector_cleanly(strict=True)

            self.local_capture = enabled
            self.local_capture_filter = normalized_filter
            return {
                "enabled": self.local_capture,
                "app_filter": self.local_capture_filter,
            }

    async def _set_wireguard_locked(
        self,
        enabled: bool,
        port: int | None = None,
        *,
        strict_existing_keys: bool = False,
    ) -> dict[str, Any]:
        if self._master is None or self._base_mode_obj is None:
            raise RuntimeError("Proxy engine is not initialized yet")

        target_port = port if port is not None else self.wireguard_port
        prev_wg = self._wireguard_mode_obj
        if enabled:
            spec = build_wireguard_mode_spec(self.wireguard_conf_path, target_port)
            parsed_mode = mode_specs.ProxyMode.parse(spec)
            key_loader = ensure_wireguard_keys_strict if strict_existing_keys else ensure_wireguard_keys
            await asyncio.to_thread(key_loader, self.wireguard_conf_path)
            self._wireguard_mode_obj = parsed_mode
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
        self.wireguard_restore_state = "ok" if enabled else "idle"
        return {
            "enabled": self.wireguard_enabled,
            "port": self.wireguard_port,
            "restore_state": self.wireguard_restore_state,
        }

    async def _acquire_modes_lock_bounded(self, timeout: float = 8.0) -> None:
        try:
            await asyncio.wait_for(self._modes_lock.acquire(), timeout=timeout)
        except asyncio.TimeoutError as exc:
            raise WireGuardKeysError(
                "mode_busy",
                "Another capture mode operation (such as Local Capture authorization) is still in progress. Wait for it to finish and retry.",
            ) from exc

    async def set_wireguard(self, enabled: bool, port: int | None = None) -> dict[str, Any]:
        """Hot-toggle mitmproxy WireGuard mode for zero-friction iOS/Android/Flutter capture."""
        self._wg_user_touched = True
        await self._acquire_modes_lock_bounded()
        try:
            return await self._set_wireguard_locked(enabled, port)
        finally:
            self._modes_lock.release()

    async def _auto_restore_wireguard(self) -> None:
        """Restore persisted WireGuard tunnel asynchronously after sidecar `ready`."""
        async with self._modes_lock:
            if self._wg_user_touched or self._shutdown_requested.is_set():
                return
            try:
                await self._set_wireguard_locked(
                    True,
                    self.config.wireguard_port,
                    strict_existing_keys=True,
                )
            except Exception as exc:  # noqa: BLE001
                logger.warning(
                    "Failed to auto-restore WireGuard tunnel on UDP port %s: %s",
                    self.config.wireguard_port,
                    exc,
                )
                self.wireguard_enabled = False
                self.wireguard_restore_state = "failed"
            if self._ws_hub is not None:
                await self._ws_hub.broadcast_immediate(
                    {
                        "type": "wireguard.changed",
                        "enabled": self.wireguard_enabled,
                        "port": self.wireguard_port,
                        "restore_state": self.wireguard_restore_state,
                    }
                )

    async def get_wireguard_client_config(self, endpoint_ip: str) -> dict[str, Any]:
        await self._acquire_modes_lock_bounded()
        try:
            info = await asyncio.to_thread(
                build_wireguard_client_conf,
                conf_path=self.wireguard_conf_path,
                endpoint_ip=endpoint_ip,
                port=self.wireguard_port,
            )
            return {
                "enabled": self.wireguard_enabled,
                **info,
            }
        finally:
            self._modes_lock.release()

    async def get_wireguard_key_identity(self) -> dict[str, str]:
        await self._acquire_modes_lock_bounded()
        try:
            return await asyncio.to_thread(read_wireguard_key_identity, self.wireguard_conf_path)
        finally:
            self._modes_lock.release()

    async def export_wireguard_keys(
        self,
        *,
        expected_server_public_key: str | None = None,
        expected_client_public_key: str | None = None,
    ) -> tuple[bytes, str]:
        await self._acquire_modes_lock_bounded()
        try:
            return await asyncio.to_thread(
                build_wireguard_keys_export,
                self.wireguard_conf_path,
                expected_server_public_key=expected_server_public_key,
                expected_client_public_key=expected_client_public_key,
            )
        finally:
            self._modes_lock.release()

    async def validate_wireguard_keys(self, raw: bytes) -> dict[str, Any]:
        await self._acquire_modes_lock_bounded()
        try:
            validated = await asyncio.to_thread(parse_and_validate_wireguard_keys, raw)
            return {
                "valid": True,
                "imported": False,
                "server_public_key": validated["server_public_key"],
                "client_public_key": validated["client_public_key"],
                "enabled": self.wireguard_enabled,
                "port": self.wireguard_port,
            }
        finally:
            self._modes_lock.release()

    async def import_wireguard_keys(
        self,
        raw: bytes,
        *,
        expected_server_public_key: str | None = None,
        expected_client_public_key: str | None = None,
    ) -> dict[str, Any]:
        await self._acquire_modes_lock_bounded()
        try:
            validated = await asyncio.to_thread(parse_and_validate_wireguard_keys, raw)
            if (
                expected_server_public_key
                and validated["server_public_key"] != expected_server_public_key.strip()
            ) or (
                expected_client_public_key
                and validated["client_public_key"] != expected_client_public_key.strip()
            ):
                raise WireGuardKeysError(
                    "key_mismatch",
                    "Imported WireGuard keypair changed between confirmation and commit.",
                )

            conf_path = self.wireguard_conf_path
            prev_keys: dict[str, str] | None = None
            if conf_path.exists():
                try:
                    prev_keys = await asyncio.to_thread(
                        parse_and_validate_wireguard_keys,
                        conf_path.read_bytes(),
                    )
                except Exception:  # noqa: BLE001
                    prev_keys = None

            meta = await asyncio.to_thread(install_wireguard_keys, conf_path, validated)

            # Hot-reload running WireGuard listener so mitmproxy picks up the imported keypair.
            if self.wireguard_enabled and self._master is not None and self._base_mode_obj is not None:
                spec = build_wireguard_mode_spec(conf_path, self.wireguard_port)
                self._wireguard_mode_obj = None
                await self._apply_modes(self._compose_active_modes())
                self._wireguard_mode_obj = mode_specs.ProxyMode.parse(spec)
                ok, errors = await self._apply_modes(self._compose_active_modes())
                if not ok:
                    rollback_errors: list[str] = []
                    if prev_keys is not None:
                        try:
                            await asyncio.to_thread(install_wireguard_keys, conf_path, prev_keys)
                            self._wireguard_mode_obj = None
                            await self._apply_modes(self._compose_active_modes())
                            self._wireguard_mode_obj = mode_specs.ProxyMode.parse(spec)
                            rb_ok, rb_errs = await self._apply_modes(self._compose_active_modes())
                            if not rb_ok:
                                self._wireguard_mode_obj = None
                                await self._apply_modes(self._compose_active_modes())
                                self.wireguard_enabled = False
                                rollback_errors.append(f"rollback restart failed: {' | '.join(rb_errs)}")
                        except Exception as rb_exc:  # noqa: BLE001
                            self._wireguard_mode_obj = None
                            self.wireguard_enabled = False
                            rollback_errors.append(f"rollback failed: {rb_exc}")
                    else:
                        self._wireguard_mode_obj = None
                        await self._apply_modes(self._compose_active_modes())
                        self.wireguard_enabled = False

                    if not self.wireguard_enabled and self._ws_hub is not None:
                        await self._ws_hub.broadcast_immediate(
                            {
                                "type": "wireguard.changed",
                                "enabled": False,
                                "port": self.wireguard_port,
                                "restore_state": self.wireguard_restore_state,
                            }
                        )
                    detail = " | ".join([*errors, *rollback_errors]) or (
                        "Failed to reload WireGuard server with imported keys"
                    )
                    raise RuntimeError(detail)

            return {
                "valid": True,
                "imported": True,
                "server_public_key": meta["server_public_key"],
                "client_public_key": meta["client_public_key"],
                "enabled": self.wireguard_enabled,
                "port": self.wireguard_port,
            }
        finally:
            self._modes_lock.release()

    async def set_cert_portal(self, enabled: bool) -> dict[str, Any]:
        if enabled:
            port = await self._cert_portal.start(host="0.0.0.0", port=0)
            return {"enabled": True, "port": port}
        await self._cert_portal.stop()
        return {"enabled": False, "port": 0}

    def get_android_cert_hash(self) -> dict[str, str]:
        pem_bytes = load_authoritative_public_cert_pem(self.config.certs_dir)
        if pem_bytes is None:
            raise FileNotFoundError("CA certificate not generated yet")
        pem = self.config.certs_dir / "mitmproxy-ca-cert.pem"
        h = compute_android_subject_hash_old(pem_bytes)
        return {"hash": h, "filename": f"{h}.0", "pem_path": str(pem)}

    async def export_ca_bundle(
        self,
        password: str,
        *,
        expected_fingerprint: str | None = None,
    ) -> tuple[bytes, str]:
        async with self._cert_lock:
            return await asyncio.to_thread(
                build_ca_export_bundle,
                self.config.certs_dir,
                password,
                expected_fingerprint=expected_fingerprint,
            )

    async def validate_ca_bundle(
        self,
        raw: bytes,
        *,
        filename: str = "",
        password: str | None = None,
    ) -> dict[str, Any]:
        bundle = await asyncio.to_thread(
            parse_and_validate_ca_bundle,
            raw,
            filename=filename,
            password=password,
        )
        return bundle.to_metadata_dict(imported=False)

    async def import_ca_bundle(
        self,
        raw: bytes,
        *,
        filename: str = "",
        password: str | None = None,
        expected_fingerprint: str | None = None,
        expected_current_fingerprint: str | None = None,
    ) -> dict[str, Any]:
        async with self._cert_lock:
            # Snapshot mitmproxy options on the event loop so all crypto, disk fsync, and CertStore
            # construction execute off-loop without stalling active TLS/HTTP traffic.
            tlsconfig = self._master.addons.get("tlsconfig") if self._master is not None else None
            should_prepare_store = tlsconfig is not None
            key_size = 2048
            passphrase: bytes | None = None
            custom_certspecs: list[str] = []
            if self._master is not None:
                opts = getattr(self._master, "options", None)
                if opts is not None:
                    raw_key_size = getattr(opts, "key_size", 2048)
                    if isinstance(raw_key_size, int) and raw_key_size > 0:
                        key_size = raw_key_size
                    raw_pass = getattr(opts, "cert_passphrase", None)
                    if isinstance(raw_pass, str) and raw_pass:
                        passphrase = raw_pass.encode("utf-8")
                    raw_certs = getattr(opts, "certs", None)
                    if isinstance(raw_certs, (list, tuple)):
                        custom_certspecs = [str(c) for c in raw_certs]

            expected_fp_upper = expected_fingerprint.strip().upper() if expected_fingerprint else None
            expected_cur_upper = (
                expected_current_fingerprint.strip().upper()
                if expected_current_fingerprint
                else None
            )

            def _validate_install_and_build() -> tuple[dict[str, Any], Any]:
                if expected_cur_upper is not None:
                    live_fp = get_active_ca_fingerprint(self.config.certs_dir)
                    if expected_cur_upper == "NONE":
                        if live_fp is not None:
                            raise CaBundleError(
                                "fingerprint_mismatch",
                                "An active CA certificate was created before import completed. Please confirm and retry.",
                            )
                    elif (live_fp or "") != expected_cur_upper:
                        raise CaBundleError(
                            "fingerprint_mismatch",
                            "Active CA certificate changed before import completed. Please confirm and retry.",
                        )

                bundle = parse_and_validate_ca_bundle(
                    raw,
                    filename=filename,
                    password=password,
                )
                if expected_fp_upper and bundle.fingerprint_sha256.upper() != expected_fp_upper:
                    raise CaBundleError(
                        "fingerprint_mismatch",
                        "Certificate fingerprint changed between confirmation and import.",
                    )
                prepared_store: list[Any] = []

                def _prepare_certstore() -> None:
                    prepared_store.clear()
                    prepared_store.append(
                        build_mitmproxy_certstore(
                            self.config.certs_dir,
                            key_size=key_size,
                            passphrase=passphrase,
                            custom_certspecs=custom_certspecs,
                        )
                    )

                result = write_ca_bundle_files(
                    self.config.certs_dir,
                    bundle,
                    on_after_replace=_prepare_certstore if should_prepare_store else None,
                )
                return result, (prepared_store[0] if prepared_store else None)

            result, new_store = await asyncio.to_thread(_validate_install_and_build)

            # Perform only the pointer swap back on the event loop (sub-microsecond, zero I/O).
            if self._master is not None:
                live_tlsconfig = self._master.addons.get("tlsconfig")
                if live_tlsconfig is not None:
                    if new_store is not None and hasattr(live_tlsconfig, "certstore"):
                        live_tlsconfig.certstore = new_store
                    else:
                        live_tlsconfig.configure({"confdir"})

            return result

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
        if not entries:
            raise ValueError("HAR archive contains no valid request entries.")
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
        exclude_patterns: list[str] | None = None,
        focus_patterns: list[str] | None = None,
        sanitize: bool = False,
        reveal_headers: set[str] | None = None,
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
            exclude_patterns=exclude_patterns,
            focus_patterns=focus_patterns,
            sanitize=sanitize,
            reveal_headers=reveal_headers,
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

    async def compose_request(
        self,
        payload: dict[str, Any],
        *,
        extra_tags: list[str] | None = None,
    ) -> dict[str, Any]:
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
            tags=extra_tags,
            control_port=self.control_port,
            extra_blocked_ports=(self.mcp_port,) if self.mcp_port > 0 else (),
            get_active_session_id=lambda: self.session_id,
        )

    async def repeat_flow(
        self,
        flow_id: str,
        *,
        extra_tags: list[str] | None = None,
    ) -> dict[str, Any]:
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
            extra_tags=extra_tags,
            control_port=self.control_port,
            extra_blocked_ports=(self.mcp_port,) if self.mcp_port > 0 else (),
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

    def _silence_local_redirector_now(self, *, strict: bool = False) -> tuple[Any, bool, Exception | None]:
        """Synchronously switch OS redirector to intercept nothing BEFORE closing its IPC channel.

        Returns `(server, newly_silenced, intercept_error)`. On macOS, uses `_MACOS_NOOP_INTERCEPT_SPEC`
        so the Swift Network Extension sets `defaultAction = false` without hitting its empty-spec trap.
        """
        self.local_capture = False
        server = mode_servers.LocalRedirectorInstance._server
        mode_servers.LocalRedirectorInstance._instance = None
        if server is None:
            return None, False, None
        if self._silenced_redirector is server:
            return server, False, None
        spec = _MACOS_NOOP_INTERCEPT_SPEC if sys.platform == "darwin" else ""
        intercept_error: Exception | None = None
        try:
            server.set_intercept(spec)
        except Exception as exc:  # noqa: BLE001
            intercept_error = exc
            if not strict:
                logger.warning("Failed to silence local redirector before close: %s", exc)
        self._silenced_redirector = server
        return server, True, intercept_error

    def _close_local_redirector_now(self, server: Any) -> Exception | None:
        if server is None:
            return None
        if self._closed_redirector is server:
            return None
        self._closed_redirector = server
        try:
            server.close()
            return None
        except Exception as exc:  # noqa: BLE001
            return exc

    def request_shutdown(self) -> None:
        if not self._shutdown_requested.is_set():
            self._shutdown_requested.set()
            self.breakpoints.resume_all(action="resume")
            # 1. Immediately switch the redirector to reject all new flows BEFORE closing IPC,
            #    then schedule closing the IPC socket after a short flush window in case active
            #    connections delay `master_task` from reaching `finally:`.
            server, _, _ = self._silence_local_redirector_now(strict=False)
            if server is not None:
                try:
                    loop = asyncio.get_running_loop()
                    self._delayed_close_handle = loop.call_later(
                        _MACOS_SILENCE_FLUSH_SECONDS,
                        self._close_local_redirector_now,
                        server,
                    )
                except RuntimeError:
                    self._close_local_redirector_now(server)
            if self._master is not None:
                self._master.shutdown()
        elif self._master_task is not None and not self._master_task.done():
            # Escalated shutdown signal (e.g. SIGTERM fallback after stdin shutdown timed out):
            # cancel master_task so `finally:` cleanup runs instead of hitting SIGKILL.
            self._master_task.cancel()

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
        _install_mitmproxy_quic_ignore_guard()
        _install_mitmproxy_local_stop_guard()
        loop = asyncio.get_running_loop()
        self.config.data_dir.mkdir(parents=True, exist_ok=True)
        self.config.certs_dir.mkdir(parents=True, exist_ok=True)
        # Best-effort crash recovery: ensure derived CA files match authoritative mitmproxy-ca.pem
        # before serving, without blocking startup when certs_dir is read-only and capture files exist.
        try:
            await asyncio.to_thread(sync_derived_ca_files, self.config.certs_dir)
        except OSError as exc:
            logger.warning(
                "Could not synchronize derived CA artifacts in %s (capture will still start if mitmproxy-ca.pem is readable): %s",
                self.config.certs_dir,
                exc,
            )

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
            cli_token=self.config.cli_token,
            agent_access_mode=self.config.agent_access_mode,
            get_state=lambda: {
                "session_id": self.session_id,
                "recording": self.recording,
                "local_capture": self.local_capture,
                "local_capture_filter": self.local_capture_filter,
                "wireguard_enabled": self.wireguard_enabled,
                "wireguard_port": self.wireguard_port,
                "wireguard_restore_state": self.wireguard_restore_state,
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
        self._master_task = master_task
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

            if self.config.wireguard_enabled and not self._wg_user_touched:
                self._wg_restore_task = asyncio.create_task(
                    self._auto_restore_wireguard(),
                    name="glass-wireguard-restore",
                )

            async def _ephemeral_prune_loop() -> None:
                while not self._shutdown_requested.is_set():
                    await asyncio.sleep(15.0)
                    if self.rewrite_rules.prune_expired() and self._ws_hub is not None:
                        await self._ws_hub.broadcast_immediate(
                            {
                                "type": "rewrite_rules.changed",
                                "rewrite_rules": self.rewrite_rules.snapshot(),
                            }
                        )

            self._ephemeral_prune_task = asyncio.create_task(
                _ephemeral_prune_loop(),
                name="glass-ephemeral-prune",
            )

            try:
                await master_task
            except asyncio.CancelledError:
                if not self._shutdown_requested.is_set():
                    raise
        finally:
            if self._ephemeral_prune_task is not None and not self._ephemeral_prune_task.done():
                self._ephemeral_prune_task.cancel()
                try:
                    await self._ephemeral_prune_task
                except asyncio.CancelledError:
                    pass
            self._ephemeral_prune_task = None
            if self._wg_restore_task is not None and not self._wg_restore_task.done():
                self._wg_restore_task.cancel()
                try:
                    await self._wg_restore_task
                except asyncio.CancelledError:
                    pass
            self._wg_restore_task = None
            self._master_task = None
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
            if self._writer is not None:
                try:
                    await asyncio.wait_for(
                        self._writer.finalize_session_on_shutdown(self.session_id),
                        timeout=5.0,
                    )
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Failed to finalize session on shutdown: %s", exc)
                await self._writer.close()

    async def _shutdown_local_redirector_cleanly(self, *, strict: bool = False) -> None:
        """Ensure OS transparent proxy stops intercepting, closes IPC, and unlinks our per-PID socket.

        When `strict=True` (manual `set_local_capture(False)`), raises `RuntimeError` if silencing,
        closing, or waiting for IPC teardown fails instead of silently reporting success to the UI.
        """
        if self._delayed_close_handle is not None:
            self._delayed_close_handle.cancel()
            self._delayed_close_handle = None

        server, _newly_silenced, intercept_error = self._silence_local_redirector_now(strict=strict)
        if server is None:
            if sys.platform == "darwin":
                _cleanup_own_local_redirector_socket()
            return

        # Give the noop intercept spec a brief window to flush to the Network Extension before
        # dropping the control channel socket.
        if sys.platform == "darwin" and self._closed_redirector is not server:
            await asyncio.sleep(_MACOS_SILENCE_FLUSH_SECONDS)

        close_error = self._close_local_redirector_now(server)
        wait_error: Exception | None = None
        try:
            await asyncio.wait_for(server.wait_closed(), timeout=2.0)
        except Exception as exc:  # noqa: BLE001
            wait_error = exc
        finally:
            mode_servers.LocalRedirectorInstance._instance = None
            if wait_error is None:
                # Only clear `_server` and unlink the Unix socket once `wait_closed()` confirms
                # teardown completed; on timeout keep `_server` intact so retries can wait again.
                mode_servers.LocalRedirectorInstance._server = None
                if self._silenced_redirector is server:
                    self._silenced_redirector = None
                if self._closed_redirector is server:
                    self._closed_redirector = None
                if sys.platform == "darwin":
                    _cleanup_own_local_redirector_socket()

        if strict:
            failures = [
                f"{label}: {err}"
                for label, err in (
                    ("set_intercept", intercept_error),
                    ("close", close_error),
                    ("wait_closed", wait_error),
                )
                if err is not None
            ]
            if failures:
                raise RuntimeError(
                    "Failed to cleanly disable OS transparent capture (Mitmproxy Redirector): "
                    + "; ".join(failures)
                )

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
