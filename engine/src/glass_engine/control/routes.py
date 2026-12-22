"""REST API route handlers for GlassProxy local control plane."""

from __future__ import annotations

import asyncio
import base64
import json
import os
from typing import Any, Protocol

from aiohttp import web
from mitmproxy.version import VERSION as MITMPROXY_VERSION

from ..attachments import (
    MAX_ATTACHMENT_BODY_BYTES,
    MultipartIndexCache,
    analyze_and_index_body_attachments,
    build_content_disposition,
    build_multipart_spans,
    decode_part_slice,
    extract_body_attachment,
    resolve_effective_content_type,
)
from ..breakpoints import BreakpointManager, PauseIdMismatchError
from ..ca_bundle import CaBundleError, MAX_CA_IMPORT_BYTES
from ..code_export import export_flow_code
from ..config import BLOB_THRESHOLD_DEFAULT
from ..har import MAX_HAR_EXPORT_ENTRIES, MAX_HAR_IMPORT_BYTES
from ..host_mapping import HostMappingStore
from ..network_profile import NetworkProfileStore
from ..profile_bundle import export_rule_bundle, import_rule_bundle
from ..protobuf_codec import ProtoSchemaStore
from ..redaction import (
    build_json_outline,
    is_binary_for_redaction,
    redact_attachments_analysis,
    redact_body_text,
    redact_decoded_binary_json,
    redact_event_record,
    redact_flow_detail,
    redact_flow_summary,
    redact_headers,
    redact_protobuf_decode_result,
    redact_rewrite_rules_snapshot,
)
from ..rewrite_rules import RewriteRuleStore
from ..script_hooks import DecryptHookStore
from ..ssl_rules import SslRuleStore
from ..storage.reader import (
    MAX_SCOPE_PATTERN_LENGTH,
    MAX_SCOPE_PATTERNS,
    StorageReader,
    _trim_incomplete_utf8_tail,
)
from ..storage.writer import StorageWriter
from ..wireguard import MAX_WIREGUARD_KEYS_BYTES, WireGuardKeysError
from ..ws_decode import VALID_DECODE_MODES, VALID_EVENT_VIEWS
from .ws_hub import WsHub


class EngineController(Protocol):
    session_id: str
    recording: bool
    proxy_host: str
    proxy_port: int
    upstream_proxy: str | None
    local_capture: bool
    local_capture_filter: str
    wireguard_enabled: bool
    wireguard_port: int
    wireguard_restore_state: str
    cert_portal_port: int
    max_sessions: int
    max_storage_mb: int
    ssl_rules: SslRuleStore
    rewrite_rules: RewriteRuleStore
    breakpoints: BreakpointManager
    proto_schemas: ProtoSchemaStore
    decrypt_hooks: DecryptHookStore
    host_mapping: HostMappingStore
    network_profile: NetworkProfileStore

    def set_recording(self, enabled: bool) -> None: ...
    async def set_local_capture(self, enabled: bool, app_filter: str | None = None) -> dict[str, Any]: ...
    async def set_wireguard(self, enabled: bool, port: int | None = None) -> dict[str, Any]: ...
    async def get_wireguard_client_config(self, endpoint_ip: str) -> dict[str, Any]: ...
    async def get_wireguard_key_identity(self) -> dict[str, str]: ...
    async def export_wireguard_keys(
        self,
        *,
        expected_server_public_key: str | None = None,
        expected_client_public_key: str | None = None,
    ) -> tuple[bytes, str]: ...
    async def validate_wireguard_keys(self, raw: bytes) -> dict[str, Any]: ...
    async def import_wireguard_keys(
        self,
        raw: bytes,
        *,
        expected_server_public_key: str | None = None,
        expected_client_public_key: str | None = None,
    ) -> dict[str, Any]: ...
    async def set_cert_portal(self, enabled: bool) -> dict[str, Any]: ...
    def get_android_cert_hash(self) -> dict[str, str]: ...
    async def export_ca_bundle(
        self,
        password: str,
        *,
        expected_fingerprint: str | None = None,
    ) -> tuple[bytes, str]: ...
    async def validate_ca_bundle(
        self,
        raw: bytes,
        *,
        filename: str = "",
        password: str | None = None,
    ) -> dict[str, Any]: ...
    async def import_ca_bundle(
        self,
        raw: bytes,
        *,
        filename: str = "",
        password: str | None = None,
        expected_fingerprint: str | None = None,
        expected_current_fingerprint: str | None = None,
    ) -> dict[str, Any]: ...
    async def clear_session(self) -> str: ...
    async def create_new_session(self, name: str | None = None) -> dict[str, Any]: ...
    async def update_session(
        self,
        session_id: str,
        *,
        name: str | None = None,
        pinned: bool | None = None,
    ) -> dict[str, Any] | None: ...
    async def delete_session(self, session_id: str) -> bool: ...
    async def import_har(self, raw_bytes: bytes, *, filename: str | None = None) -> dict[str, Any]: ...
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
    ) -> tuple[dict[str, Any], int]: ...
    async def prune_storage(self) -> dict[str, Any]: ...
    async def update_storage_quotas(
        self,
        *,
        max_sessions: int | None = None,
        max_storage_mb: int | None = None,
    ) -> dict[str, Any]: ...
    async def compose_request(self, payload: dict[str, Any], *, extra_tags: list[str] | None = None) -> dict[str, Any]: ...
    async def repeat_flow(self, flow_id: str, *, extra_tags: list[str] | None = None) -> dict[str, Any]: ...
    async def send_ws_message(
        self,
        flow_id: str,
        *,
        direction: str,
        opcode: str,
        payload_bytes: bytes,
    ) -> dict[str, Any]: ...


def _parse_int(value: str | None, default: int) -> int:
    if value is None or value == "":
        return default
    try:
        return int(value)
    except ValueError:
        return default


AUTH_PRINCIPAL_KEY = web.RequestKey("auth_principal", str)
AGENT_ACCESS_MODE_KEY = web.RequestKey("agent_access_mode", str)
ALLOW_CLI_UNREDACTED_KEY = web.RequestKey("allow_cli_unredacted", bool)

_SAFE_READ_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})


def _parse_bool_flag(raw: str | None) -> bool | None:
    if raw is None or raw == "":
        return None
    low = raw.strip().lower()
    if low in ("1", "true", "yes"):
        return True
    if low in ("0", "false", "no"):
        return False
    return None


def _resolve_redaction(
    request: web.Request,
    *,
    default_for_session: bool = False,
    query_key: str = "redact",
) -> tuple[bool, set[str] | None, web.Response | None]:
    principal = request.get(AUTH_PRINCIPAL_KEY, "session")
    allow_unredacted = bool(request.get(ALLOW_CLI_UNREDACTED_KEY, True))
    qs = request.rel_url.query

    explicit = _parse_bool_flag(qs.get(query_key))
    if explicit is None and query_key != "sanitize":
        explicit = _parse_bool_flag(qs.get("sanitize"))

    reveal_raw = (qs.get("reveal_headers") or "").strip()
    reveal_set = (
        {item.strip().lower() for item in reveal_raw.split(",") if item.strip()}
        if reveal_raw
        else None
    )

    if principal == "cli":
        redact = True if explicit is None else explicit
        if (not redact or reveal_set) and not allow_unredacted:
            return (
                True,
                None,
                web.json_response(
                    {
                        "error": "Unredacted CLI responses are disabled in GlassProxy settings (allow_cli_unredacted=false).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                ),
            )
        return redact, reveal_set, None

    redact = default_for_session if explicit is None else explicit
    return redact, reveal_set, None


def register_routes(
    app: web.Application,
    *,
    controller: EngineController,
    writer: StorageWriter,
    reader: StorageReader,
    ws_hub: WsHub,
    control_server: Any = None,
) -> None:
    multipart_index_cache = MultipartIndexCache(max_entries=32)

    async def health(_request: web.Request) -> web.Response:
        flow_count = await asyncio.to_thread(reader.count_flows, controller.session_id)
        ssl_store = getattr(controller, "ssl_rules", None)
        rewrite_store = getattr(controller, "rewrite_rules", None)
        ssl_snap = ssl_store.snapshot() if ssl_store is not None else {}
        return web.json_response(
            {
                "status": "ok",
                "protocol_version": 1,
                "mitmproxy_version": MITMPROXY_VERSION,
                "engine_pid": os.getpid(),
                "session_id": controller.session_id,
                "recording": controller.recording,
                "proxy_host": controller.proxy_host,
                "proxy_port": controller.proxy_port,
                "upstream_proxy": controller.upstream_proxy,
                "local_capture": controller.local_capture,
                "local_capture_filter": controller.local_capture_filter,
                "wireguard_enabled": controller.wireguard_enabled,
                "wireguard_port": controller.wireguard_port,
                "wireguard_restore_state": getattr(controller, "wireguard_restore_state", "idle"),
                "cert_portal_port": controller.cert_portal_port,
                "flow_count": flow_count,
                "ssl_mode": ssl_snap.get("mode", "allowlist"),
                "ephemeral_ssl_count": ssl_store.ephemeral_count() if ssl_store is not None and hasattr(ssl_store, "ephemeral_count") else 0,
                "ephemeral_rewrite_count": rewrite_store.ephemeral_count() if rewrite_store is not None and hasattr(rewrite_store, "ephemeral_count") else 0,
                "agent_access_mode": getattr(control_server, "agent_access_mode", "debug"),
                "allow_cli_unredacted": getattr(control_server, "allow_cli_unredacted", True),
            }
        )

    async def update_host_agent_access(request: web.Request) -> web.Response:
        if control_server is None:
            return web.json_response({"error": "control server reference unavailable"}, status=500)
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)

        access_mode = body.get("access_mode")
        if access_mode is not None and not isinstance(access_mode, str):
            return web.json_response({"error": "field 'access_mode' must be a string"}, status=400)
        allow_unredacted = body.get("allow_cli_unredacted")
        if allow_unredacted is not None and not isinstance(allow_unredacted, bool):
            return web.json_response({"error": "field 'allow_cli_unredacted' must be a boolean"}, status=400)
        cli_token = body.get("cli_token")
        if cli_token is not None and not isinstance(cli_token, str):
            return web.json_response({"error": "field 'cli_token' must be a string"}, status=400)
        mcp_port = body.get("mcp_port")
        if mcp_port is not None and (isinstance(mcp_port, bool) or not isinstance(mcp_port, int)):
            return web.json_response({"error": "field 'mcp_port' must be an integer"}, status=400)

        try:
            result = await control_server.update_agent_access(
                access_mode=access_mode,
                allow_cli_unredacted=allow_unredacted,
                cli_token=cli_token,
                mcp_port=mcp_port,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        return web.json_response(result)

    async def get_agent_activity(request: web.Request) -> web.Response:
        if control_server is None:
            return web.json_response({"items": []})
        limit = max(1, min(_parse_int(request.rel_url.query.get("limit"), 100), 100))
        return web.json_response({"items": control_server.get_agent_activity(limit=limit)})

    async def clear_agent_activity(_request: web.Request) -> web.Response:
        if control_server is None:
            return web.json_response({"cleared": 0})
        cleared = control_server.clear_agent_activity()
        return web.json_response({"cleared": cleared})

    async def set_recording(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("recording"), bool):
            return web.json_response({"error": "boolean field 'recording' is required"}, status=400)

        controller.set_recording(body["recording"])
        await ws_hub.broadcast_immediate({"type": "recording.changed", "recording": controller.recording})
        return web.json_response({"recording": controller.recording})

    async def set_local_capture(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return web.json_response({"error": "boolean field 'enabled' is required"}, status=400)

        app_filter = body.get("app_filter")
        if app_filter is not None and not isinstance(app_filter, str):
            return web.json_response({"error": "field 'app_filter' must be a string"}, status=400)

        try:
            result = await controller.set_local_capture(body["enabled"], app_filter)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except Exception as exc:  # noqa: BLE001
            # Sync actual engine state to all connected UIs even on partial teardown failures
            # (e.g. LocalMode already removed while strict redirector cleanup raised an error).
            await ws_hub.broadcast_immediate(
                {
                    "type": "local_capture.changed",
                    "enabled": controller.local_capture,
                    "app_filter": controller.local_capture_filter,
                }
            )
            return web.json_response(
                {
                    "error": str(exc),
                    "enabled": controller.local_capture,
                    "app_filter": controller.local_capture_filter,
                },
                status=500,
            )

        await ws_hub.broadcast_immediate(
            {
                "type": "local_capture.changed",
                "enabled": result["enabled"],
                "app_filter": result["app_filter"],
            }
        )
        return web.json_response(result)

    async def set_wireguard(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return web.json_response({"error": "boolean field 'enabled' is required"}, status=400)
        port_raw = body.get("port")
        port: int | None = None
        if port_raw is not None:
            if isinstance(port_raw, bool) or not isinstance(port_raw, int) or not (1 <= port_raw <= 65535):
                return web.json_response({"error": "field 'port' must be an integer 1..65535"}, status=400)
            port = port_raw
        try:
            result = await controller.set_wireguard(body["enabled"], port)
        except WireGuardKeysError as exc:
            return _wg_keys_error_response(exc)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except Exception as exc:  # noqa: BLE001
            await ws_hub.broadcast_immediate(
                {
                    "type": "wireguard.changed",
                    "enabled": controller.wireguard_enabled,
                    "port": controller.wireguard_port,
                    "restore_state": getattr(controller, "wireguard_restore_state", "idle"),
                }
            )
            return web.json_response({"error": str(exc)}, status=500)
        await ws_hub.broadcast_immediate(
            {
                "type": "wireguard.changed",
                "enabled": result["enabled"],
                "port": result["port"],
                "restore_state": result.get(
                    "restore_state",
                    getattr(controller, "wireguard_restore_state", "idle"),
                ),
            }
        )
        return web.json_response(result)

    async def get_wireguard_config(request: web.Request) -> web.Response:
        endpoint_ip = request.rel_url.query.get("endpoint_ip", "127.0.0.1")
        try:
            result = await controller.get_wireguard_client_config(endpoint_ip)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(result)

    def _wg_keys_error_response(exc: WireGuardKeysError) -> web.Response:
        if exc.code == "file_too_large":
            status = 413
        elif exc.code == "key_mismatch":
            status = 409
        elif exc.code == "mode_busy":
            status = 409
        elif exc.code == "invalid_keys":
            status = 422
        else:
            status = 400
        return web.json_response({"error": exc.message, "code": exc.code}, status=status)

    async def get_wireguard_keys_identity_handler(_request: web.Request) -> web.Response:
        try:
            return web.json_response(await controller.get_wireguard_key_identity())
        except WireGuardKeysError as exc:
            return _wg_keys_error_response(exc)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)

    async def export_wireguard_keys_handler(request: web.Request) -> web.Response:
        expected_srv: str | None = None
        expected_cli: str | None = None
        raw_body = await request.read()
        if raw_body.strip():
            try:
                body = json.loads(raw_body.decode("utf-8"))
            except Exception:  # noqa: BLE001
                return web.json_response(
                    {"error": "invalid json body", "code": "invalid_format"},
                    status=400,
                )
            if not isinstance(body, dict):
                return web.json_response(
                    {"error": "expected json object", "code": "invalid_format"},
                    status=400,
                )
            if body.get("expected_server_public_key") is not None:
                if not isinstance(body["expected_server_public_key"], str):
                    return web.json_response(
                        {"error": "field 'expected_server_public_key' must be a string", "code": "invalid_format"},
                        status=400,
                    )
                expected_srv = body["expected_server_public_key"].strip() or None
            if body.get("expected_client_public_key") is not None:
                if not isinstance(body["expected_client_public_key"], str):
                    return web.json_response(
                        {"error": "field 'expected_client_public_key' must be a string", "code": "invalid_format"},
                        status=400,
                    )
                expected_cli = body["expected_client_public_key"].strip() or None
        try:
            payload, filename = await controller.export_wireguard_keys(
                expected_server_public_key=expected_srv,
                expected_client_public_key=expected_cli,
            )
        except WireGuardKeysError as exc:
            return _wg_keys_error_response(exc)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.Response(
            body=payload,
            content_type="application/json",
            headers={
                "Content-Disposition": build_content_disposition(filename),
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
            },
        )

    async def import_wireguard_keys_handler(request: web.Request) -> web.Response:
        buf = bytearray()
        async for chunk in request.content.iter_chunked(16384):
            buf.extend(chunk)
            if len(buf) > MAX_WIREGUARD_KEYS_BYTES * 2:
                return web.json_response(
                    {"error": "WireGuard key import payload is too large.", "code": "file_too_large"},
                    status=413,
                )
        try:
            body = json.loads(buf.decode("utf-8"))
        except Exception:  # noqa: BLE001
            return web.json_response(
                {"error": "invalid json body", "code": "invalid_format"},
                status=400,
            )
        if not isinstance(body, dict) or not isinstance(body.get("raw_text"), str):
            return web.json_response(
                {"error": "string field 'raw_text' is required", "code": "invalid_format"},
                status=400,
            )
        dry_run = bool(body.get("dry_run", False))
        expected_srv = body.get("expected_server_public_key")
        expected_cli = body.get("expected_client_public_key")
        if expected_srv is not None and not isinstance(expected_srv, str):
            return web.json_response(
                {"error": "field 'expected_server_public_key' must be a string", "code": "invalid_format"},
                status=400,
            )
        if expected_cli is not None and not isinstance(expected_cli, str):
            return web.json_response(
                {"error": "field 'expected_client_public_key' must be a string", "code": "invalid_format"},
                status=400,
            )

        raw_bytes = body["raw_text"].encode("utf-8")
        try:
            if dry_run:
                res = await controller.validate_wireguard_keys(raw_bytes)
            else:
                res = await controller.import_wireguard_keys(
                    raw_bytes,
                    expected_server_public_key=expected_srv,
                    expected_client_public_key=expected_cli,
                )
                await ws_hub.broadcast_immediate(
                    {
                        "type": "wireguard.changed",
                        "enabled": res["enabled"],
                        "port": res["port"],
                        "server_public_key": res["server_public_key"],
                        "restore_state": getattr(controller, "wireguard_restore_state", "idle"),
                    }
                )
        except WireGuardKeysError as exc:
            return _wg_keys_error_response(exc)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(res)

    async def set_cert_portal(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return web.json_response({"error": "boolean field 'enabled' is required"}, status=400)
        try:
            result = await controller.set_cert_portal(body["enabled"])
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(result)

    async def get_android_cert_hash(_request: web.Request) -> web.Response:
        try:
            return web.json_response(controller.get_android_cert_hash())
        except FileNotFoundError as exc:
            return web.json_response({"error": str(exc)}, status=404)

    def _ca_bundle_error_response(exc: CaBundleError) -> web.Response:
        if exc.code == "file_too_large":
            status = 413
        elif exc.code == "missing_ca":
            status = 404
        elif exc.code == "fingerprint_mismatch":
            status = 409
        elif exc.code in {
            "missing_private_key",
            "missing_certificate",
            "key_cert_mismatch",
            "not_ca_cert",
            "not_root_ca",
            "cert_expired",
            "cert_not_yet_valid",
            "unsupported_key",
            "mitmproxy_incompatible",
        }:
            status = 422
        else:
            status = 400
        return web.json_response({"error": exc.message, "code": exc.code}, status=status)

    async def export_ca_bundle_handler(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response(
                {"error": "invalid json body", "code": "invalid_format"},
                status=400,
            )
        password = body.get("password") if isinstance(body, dict) else None
        if not isinstance(password, str):
            return web.json_response(
                {"error": "string field 'password' is required", "code": "invalid_password"},
                status=400,
            )
        expected_fp_raw = body.get("expected_fingerprint") if isinstance(body, dict) else None
        expected_fp: str | None = None
        if expected_fp_raw is not None:
            if not isinstance(expected_fp_raw, str):
                return web.json_response(
                    {"error": "field 'expected_fingerprint' must be a string", "code": "invalid_format"},
                    status=400,
                )
            expected_fp = expected_fp_raw.strip().upper() or None
        try:
            p12_bytes, filename = await controller.export_ca_bundle(
                password,
                expected_fingerprint=expected_fp,
            )
        except CaBundleError as exc:
            return _ca_bundle_error_response(exc)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.Response(
            body=p12_bytes,
            content_type="application/x-pkcs12",
            headers={
                "Content-Disposition": build_content_disposition(filename),
                "Cache-Control": "no-store",
                "Pragma": "no-cache",
            },
        )

    async def import_ca_bundle_handler(request: web.Request) -> web.Response:
        if not request.content_type.startswith("multipart/"):
            return web.json_response(
                {"error": "Expected multipart/form-data upload.", "code": "invalid_format"},
                status=400,
            )
        try:
            reader = await request.multipart()
        except Exception:  # noqa: BLE001
            return web.json_response(
                {"error": "Malformed multipart/form-data payload.", "code": "invalid_format"},
                status=400,
            )

        file_bytes: bytes | None = None
        filename = ""
        password: str | None = None
        dry_run = False
        expected_fingerprint: str | None = None
        expected_current_fingerprint: str | None = None
        part_count = 0
        max_password_field_bytes = 4096

        try:
            async for part in reader:
                part_count += 1
                if part_count > 8:
                    return web.json_response(
                        {"error": "Too many multipart fields.", "code": "invalid_format"},
                        status=400,
                    )
                if not hasattr(part, "read_chunk"):
                    return web.json_response(
                        {"error": "Nested multipart fields are not supported.", "code": "invalid_format"},
                        status=400,
                    )
                if part.name == "file":
                    if file_bytes is not None:
                        return web.json_response(
                            {"error": "Multiple certificate files are not supported.", "code": "invalid_format"},
                            status=400,
                        )
                    filename = part.filename or ""
                    buf = bytearray()
                    while True:
                        chunk = await part.read_chunk(65536)
                        if not chunk:
                            break
                        buf.extend(chunk)
                        if len(buf) > MAX_CA_IMPORT_BYTES:
                            return web.json_response(
                                {
                                    "error": f"Certificate file exceeds the {MAX_CA_IMPORT_BYTES // (1024 * 1024)} MiB size limit.",
                                    "code": "file_too_large",
                                },
                                status=413,
                            )
                    file_bytes = bytes(buf)
                elif part.name == "password":
                    pbuf = bytearray()
                    while True:
                        chunk = await part.read_chunk(8192)
                        if not chunk:
                            break
                        pbuf.extend(chunk)
                        if len(pbuf) > max_password_field_bytes:
                            return web.json_response(
                                {"error": "Password field is too long.", "code": "invalid_password"},
                                status=400,
                            )
                    try:
                        password = pbuf.decode("utf-8")
                    except UnicodeDecodeError:
                        return web.json_response(
                            {"error": "Password must be valid UTF-8.", "code": "invalid_password"},
                            status=400,
                        )
                elif part.name == "dry_run":
                    dbuf = bytearray()
                    while True:
                        chunk = await part.read_chunk(8192)
                        if not chunk:
                            break
                        dbuf.extend(chunk)
                        if len(dbuf) > 64:
                            return web.json_response(
                                {"error": "Invalid dry_run flag.", "code": "invalid_format"},
                                status=400,
                            )
                    try:
                        flag = dbuf.decode("utf-8").strip().lower()
                    except UnicodeDecodeError:
                        return web.json_response(
                            {"error": "Invalid dry_run flag.", "code": "invalid_format"},
                            status=400,
                        )
                    if flag in ("1", "true"):
                        dry_run = True
                    elif flag in ("0", "false"):
                        dry_run = False
                    else:
                        return web.json_response(
                            {"error": "Invalid dry_run flag; expected 'true', 'false', '1', or '0'.", "code": "invalid_format"},
                            status=400,
                        )
                elif part.name == "expected_fingerprint":
                    fbuf = bytearray()
                    while True:
                        chunk = await part.read_chunk(8192)
                        if not chunk:
                            break
                        fbuf.extend(chunk)
                        if len(fbuf) > 256:
                            return web.json_response(
                                {"error": "Invalid expected_fingerprint field.", "code": "invalid_format"},
                                status=400,
                            )
                    fp_val = fbuf.decode("utf-8", errors="ignore").strip().upper()
                    expected_fingerprint = fp_val or None
                elif part.name == "expected_current_fingerprint":
                    cbuf = bytearray()
                    while True:
                        chunk = await part.read_chunk(8192)
                        if not chunk:
                            break
                        cbuf.extend(chunk)
                        if len(cbuf) > 256:
                            return web.json_response(
                                {"error": "Invalid expected_current_fingerprint field.", "code": "invalid_format"},
                                status=400,
                            )
                    cur_val = cbuf.decode("utf-8", errors="ignore").strip().upper()
                    expected_current_fingerprint = cur_val or None
                else:
                    # Drain unknown small parts safely without unbounded buffering
                    skipped = 0
                    while True:
                        chunk = await part.read_chunk(8192)
                        if not chunk:
                            break
                        skipped += len(chunk)
                        if skipped > 65536:
                            return web.json_response(
                                {"error": "Unexpected oversized form field.", "code": "invalid_format"},
                                status=400,
                            )
        except Exception:  # noqa: BLE001
            return web.json_response(
                {"error": "Failed to read uploaded multipart certificate payload.", "code": "invalid_format"},
                status=400,
            )

        if not file_bytes:
            return web.json_response(
                {"error": "Missing certificate file.", "code": "invalid_format"},
                status=400,
            )

        try:
            if dry_run:
                preview = await controller.validate_ca_bundle(
                    file_bytes,
                    filename=filename,
                    password=password if password else None,
                )
                return web.json_response(preview)
            if not expected_fingerprint:
                return web.json_response(
                    {
                        "error": "Committing a CA import requires 'expected_fingerprint' matching the confirmed certificate.",
                        "code": "invalid_format",
                    },
                    status=400,
                )
            result = await controller.import_ca_bundle(
                file_bytes,
                filename=filename,
                password=password if password else None,
                expected_fingerprint=expected_fingerprint,
                expected_current_fingerprint=expected_current_fingerprint,
            )
        except CaBundleError as exc:
            return _ca_bundle_error_response(exc)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)

        await ws_hub.broadcast_immediate(
            {
                "type": "ca_cert.changed",
                "fingerprint_sha256": result["fingerprint_sha256"],
            }
        )
        return web.json_response(result)

    async def get_ssl_rules(_request: web.Request) -> web.Response:
        return web.json_response(controller.ssl_rules.snapshot())

    async def update_ssl_rules(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        mode = body.get("mode", "allowlist")
        include_rules = body.get("include_rules", [])
        exclude_rules = body.get("exclude_rules", [])
        if not isinstance(include_rules, list) or not isinstance(exclude_rules, list):
            return web.json_response({"error": "include_rules and exclude_rules must be arrays"}, status=400)
        try:
            snap = controller.ssl_rules.replace(
                mode=mode,
                include_rules=include_rules,
                exclude_rules=exclude_rules,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "ssl_rules.changed", "ssl_rules": snap})
        return web.json_response(snap)

    async def toggle_ssl_domain(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("host"), str) or not isinstance(body.get("enable"), bool):
            return web.json_response({"error": "fields 'host' (str) and 'enable' (bool) are required"}, status=400)
        wildcard = bool(body.get("wildcard", False))
        principal = request.get(AUTH_PRINCIPAL_KEY, "session")
        ephemeral_raw = body.get("ephemeral")
        if ephemeral_raw is not None and not isinstance(ephemeral_raw, bool):
            return web.json_response({"error": "field 'ephemeral' must be a boolean"}, status=400)
        ephemeral = (principal == "cli") if ephemeral_raw is None else ephemeral_raw
        port_raw = body.get("port")
        port: int | None = None
        if port_raw is not None:
            if isinstance(port_raw, bool) or not isinstance(port_raw, int) or not (1 <= port_raw <= 65535):
                return web.json_response({"error": "field 'port' must be an integer 1..65535"}, status=400)
            port = port_raw
        try:
            snap = controller.ssl_rules.toggle_domain(
                host=body["host"],
                enable=body["enable"],
                wildcard=wildcard,
                port=port,
                ephemeral=ephemeral,
                source="agent" if principal == "cli" else "user",
                allow_blanket_wildcard=(principal != "cli"),
            )
        except PermissionError as exc:
            return web.json_response({"error": str(exc), "code": "CLI_FORBIDDEN"}, status=403)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "ssl_rules.changed", "ssl_rules": snap})
        return web.json_response(snap)

    async def clear_ephemeral_ssl_rules(_request: web.Request) -> web.Response:
        removed_count, snap = controller.ssl_rules.clear_ephemeral()
        await ws_hub.broadcast_immediate({"type": "ssl_rules.changed", "ssl_rules": snap})
        return web.json_response({"cleared": removed_count, "ssl_rules": snap})

    async def clear_session(_request: web.Request) -> web.Response:
        new_session_id = await controller.clear_session()
        await ws_hub.broadcast_immediate({"type": "session.cleared", "session_id": new_session_id})
        return web.json_response({"cleared": True, "session_id": new_session_id})

    def _validate_scope_list(
        raw_items: Any, field_name: str
    ) -> tuple[list[str] | None, web.Response | None]:
        if raw_items is None:
            return None, None
        if not isinstance(raw_items, list):
            return None, web.json_response({"error": f"field '{field_name}' must be an array"}, status=400)
        cleaned: list[str] = []
        for item in raw_items:
            if not isinstance(item, str):
                return None, web.json_response(
                    {"error": f"field '{field_name}' entries must be strings"}, status=400
                )
            val = item.strip()
            if not val:
                continue
            if len(val) > MAX_SCOPE_PATTERN_LENGTH:
                return None, web.json_response(
                    {"error": f"'{field_name}' pattern exceeds {MAX_SCOPE_PATTERN_LENGTH} characters"},
                    status=400,
                )
            cleaned.append(val)
        if len(cleaned) > MAX_SCOPE_PATTERNS:
            return None, web.json_response(
                {"error": f"'{field_name}' exceeds maximum of {MAX_SCOPE_PATTERNS} patterns"},
                status=400,
            )
        return (cleaned or None), None

    async def list_flows(request: web.Request) -> web.Response:
        redact, _reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp

        qs = request.rel_url.query
        cursor_seq: int | None = None
        since_ms: int | None = None
        target_session_id = controller.session_id
        limit = 200
        q_param: str | None = None
        host_param: str | None = None
        client_ip_param: str | None = None
        protocol_param: str | None = None
        status_group_param: str | None = None
        method_param: str | None = None
        exclude_patterns: list[str] | None = None
        focus_patterns: list[str] | None = None

        if request.method == "POST":
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001
                return web.json_response({"error": "invalid json body"}, status=400)
            if not isinstance(body, dict):
                return web.json_response({"error": "expected json object"}, status=400)
            raw_sid = body.get("session_id")
            if isinstance(raw_sid, str) and raw_sid.strip():
                target_session_id = raw_sid.strip()
            raw_cursor = body.get("cursor_seq")
            if isinstance(raw_cursor, int) and not isinstance(raw_cursor, bool) and raw_cursor >= 0:
                cursor_seq = raw_cursor
            raw_since = body.get("since_ms")
            if isinstance(raw_since, int) and not isinstance(raw_since, bool) and raw_since > 0:
                since_ms = raw_since
            raw_limit = body.get("limit")
            if isinstance(raw_limit, int) and not isinstance(raw_limit, bool):
                limit = raw_limit
            if isinstance(body.get("q"), str):
                q_param = body["q"]
            if isinstance(body.get("host"), str):
                host_param = body["host"]
            if isinstance(body.get("client_ip"), str):
                client_ip_param = body["client_ip"]
            if isinstance(body.get("protocol"), str):
                protocol_param = body["protocol"]
            if isinstance(body.get("status_group"), str):
                status_group_param = body["status_group"]
            if isinstance(body.get("method"), str):
                method_param = body["method"]
            exclude_patterns, err = _validate_scope_list(body.get("exclude"), "exclude")
            if err is not None:
                return err
            focus_patterns, err = _validate_scope_list(body.get("focus"), "focus")
            if err is not None:
                return err
        else:
            cursor_raw = qs.get("cursor_seq")
            cursor_seq = _parse_int(cursor_raw, -1) if cursor_raw else None
            if cursor_seq is not None and cursor_seq < 0:
                cursor_seq = None

            since_raw = qs.get("since_ms")
            since_ms = _parse_int(since_raw, -1) if since_raw else None
            if since_ms is not None and since_ms <= 0:
                since_ms = None

            target_session_id = (qs.get("session_id") or "").strip() or controller.session_id
            limit = _parse_int(qs.get("limit"), 200)
            q_param = qs.get("q")
            host_param = qs.get("host")
            client_ip_param = qs.get("client_ip")
            protocol_param = qs.get("protocol")
            status_group_param = qs.get("status_group")
            method_param = qs.get("method")
            exclude_patterns, err = _validate_scope_list(qs.getall("exclude", []) or None, "exclude")
            if err is not None:
                return err
            focus_patterns, err = _validate_scope_list(qs.getall("focus", []) or None, "focus")
            if err is not None:
                return err

        try:
            result = await asyncio.to_thread(
                reader.query_flows,
                session_id=target_session_id,
                cursor_seq=cursor_seq,
                limit=limit,
                q=q_param,
                host=host_param,
                client_ip=client_ip_param,
                protocol=protocol_param,
                status_group=status_group_param,
                method=method_param,
                since_ms=since_ms,
                exclude_patterns=exclude_patterns,
                focus_patterns=focus_patterns,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        if redact:
            result = {
                **result,
                "items": [redact_flow_summary(item) for item in result["items"]],
                "redacted": True,
            }
        return web.json_response(result)

    async def get_facets(request: web.Request) -> web.Response:
        target_session_id = (request.rel_url.query.get("session_id") or "").strip() or controller.session_id
        result = await asyncio.to_thread(reader.get_facets, target_session_id)
        return web.json_response(result)

    # --- P1: Sessions, HAR 1.2 Import/Export, Storage Quotas ---

    async def list_sessions(_request: web.Request) -> web.Response:
        await writer.flush()
        sessions = await asyncio.to_thread(reader.list_sessions, active_session_id=controller.session_id)
        storage = await asyncio.to_thread(
            reader.get_storage_stats,
            max_sessions=controller.max_sessions,
            max_storage_mb=controller.max_storage_mb,
        )
        return web.json_response(
            {
                "active_session_id": controller.session_id,
                "sessions": sessions,
                "storage": storage,
            }
        )

    async def create_session(request: web.Request) -> web.Response:
        name: str | None = None
        if request.can_read_body:
            raw_body = await request.read()
            if raw_body.strip():
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    return web.json_response({"error": "invalid json body"}, status=400)
                if not isinstance(body, dict):
                    return web.json_response({"error": "expected json object"}, status=400)
                if body.get("name") is not None:
                    if not isinstance(body["name"], str):
                        return web.json_response({"error": "field 'name' must be a string"}, status=400)
                    name = body["name"]
        try:
            session = await controller.create_new_session(name)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        await ws_hub.broadcast_immediate({"type": "session.cleared", "session_id": controller.session_id})
        return web.json_response({"session": session, "active_session_id": controller.session_id})

    async def patch_session(request: web.Request) -> web.Response:
        session_id = request.match_info["session_id"]
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        name = body.get("name")
        pinned = body.get("pinned")
        if name is not None and not isinstance(name, str):
            return web.json_response({"error": "field 'name' must be a string"}, status=400)
        if pinned is not None and not isinstance(pinned, bool):
            return web.json_response({"error": "field 'pinned' must be a boolean"}, status=400)
        updated = await controller.update_session(session_id, name=name, pinned=pinned)
        if updated is None:
            return web.json_response({"error": "session not found"}, status=404)
        return web.json_response({"session": updated})

    async def delete_session(request: web.Request) -> web.Response:
        session_id = request.match_info["session_id"]
        try:
            deleted = await controller.delete_session(session_id)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        if not deleted:
            return web.json_response({"error": "session not found"}, status=404)
        return web.json_response({"deleted": True, "session_id": session_id})

    def _parse_export_flow_ids(raw_ids: Any) -> tuple[list[str] | None, web.Response | None]:
        if not isinstance(raw_ids, list):
            return None, web.json_response({"error": "field 'flow_ids' must be an array"}, status=400)
        cleaned_ids: list[str] = []
        for fid in raw_ids:
            if not isinstance(fid, str) or not fid.strip():
                return None, web.json_response(
                    {"error": "field 'flow_ids' must contain only non-empty strings"},
                    status=400,
                )
            cleaned_ids.append(fid.strip())
        if not cleaned_ids:
            return None, web.json_response(
                {"error": "field 'flow_ids' must contain at least one flow id"},
                status=400,
            )
        if len(cleaned_ids) > MAX_HAR_EXPORT_ENTRIES:
            return None, web.json_response(
                {"error": f"flow_ids exceeds maximum of {MAX_HAR_EXPORT_ENTRIES} entries"},
                status=400,
            )
        return cleaned_ids, None

    async def export_har(request: web.Request) -> web.Response:
        sanitize, reveal_headers, err_resp = _resolve_redaction(request, default_for_session=False, query_key="sanitize")
        if err_resp is not None:
            return err_resp
        session_id = request.match_info["session_id"]
        qs = request.rel_url.query
        flow_ids: list[str] | None = None
        if "flow_ids" in qs:
            flow_ids_raw = qs.get("flow_ids") or ""
            cleaned_qs_ids = [fid.strip() for fid in flow_ids_raw.split(",") if fid.strip()]
            flow_ids, err = _parse_export_flow_ids(cleaned_qs_ids)
            if err is not None:
                return err

        q_param = qs.get("q")
        host_param = qs.get("host")
        client_ip_param = qs.get("client_ip")
        protocol_param = qs.get("protocol")
        status_group_param = qs.get("status_group")
        exclude_patterns, err = _validate_scope_list(qs.getall("exclude", []) or None, "exclude")
        if err is not None:
            return err
        focus_patterns, err = _validate_scope_list(qs.getall("focus", []) or None, "focus")
        if err is not None:
            return err

        if request.method == "POST":
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001
                return web.json_response({"error": "invalid json body"}, status=400)
            if not isinstance(body, dict):
                return web.json_response({"error": "expected json object"}, status=400)
            if "flow_ids" in body:
                flow_ids, err = _parse_export_flow_ids(body["flow_ids"])
                if err is not None:
                    return err
            if isinstance(body.get("q"), str):
                q_param = body["q"]
            if isinstance(body.get("host"), str):
                host_param = body["host"]
            if isinstance(body.get("client_ip"), str):
                client_ip_param = body["client_ip"]
            if isinstance(body.get("protocol"), str):
                protocol_param = body["protocol"]
            if isinstance(body.get("status_group"), str):
                status_group_param = body["status_group"]
            if "exclude" in body:
                exclude_patterns, err = _validate_scope_list(body.get("exclude"), "exclude")
                if err is not None:
                    return err
            if "focus" in body:
                focus_patterns, err = _validate_scope_list(body.get("focus"), "focus")
                if err is not None:
                    return err
            if isinstance(body.get("sanitize"), bool) and request.get(AUTH_PRINCIPAL_KEY, "session") != "cli":
                sanitize = body["sanitize"]

        try:
            har_doc, count = await controller.export_har(
                session_id,
                flow_ids=flow_ids,
                q=q_param,
                host=host_param,
                client_ip=client_ip_param,
                protocol=protocol_param,
                status_group=status_group_param,
                exclude_patterns=exclude_patterns,
                focus_patterns=focus_patterns,
                sanitize=sanitize,
                reveal_headers=reveal_headers,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except KeyError as exc:
            return web.json_response({"error": str(exc)}, status=404)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        raw_text = json.dumps(har_doc, ensure_ascii=False, indent=2)
        safe_id = "".join(ch for ch in session_id[:16] if ch.isalnum() or ch in ("-", "_")) or "session"
        return web.Response(
            text=raw_text,
            content_type="application/json",
            headers={
                "Content-Disposition": f'attachment; filename="glassproxy-{safe_id}.har"',
                "X-Glass-Har-Entries": str(count),
            },
        )

    async def import_har(request: web.Request) -> web.Response:
        # Stream chunks to bypass global 1 MiB client_max_size while enforcing 64 MiB hard cap
        buf = bytearray()
        async for chunk in request.content.iter_chunked(65536):
            buf.extend(chunk)
            if len(buf) > MAX_HAR_IMPORT_BYTES:
                return web.json_response(
                    {"error": f"HAR upload exceeds {MAX_HAR_IMPORT_BYTES // (1024 * 1024)} MiB limit"},
                    status=413,
                )
        if not buf:
            return web.json_response({"error": "empty HAR payload"}, status=400)
        filename = request.rel_url.query.get("filename") or request.headers.get("X-Filename")
        try:
            result = await controller.import_har(bytes(buf), filename=filename)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(result)

    async def prune_storage(_request: web.Request) -> web.Response:
        try:
            result = await controller.prune_storage()
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(result)

    async def update_storage_quotas(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        max_sessions = body.get("max_sessions")
        max_storage_mb = body.get("max_storage_mb")
        if max_sessions is not None and (isinstance(max_sessions, bool) or not isinstance(max_sessions, int)):
            return web.json_response({"error": "field 'max_sessions' must be an integer"}, status=400)
        if max_storage_mb is not None and (isinstance(max_storage_mb, bool) or not isinstance(max_storage_mb, int)):
            return web.json_response({"error": "field 'max_storage_mb' must be an integer"}, status=400)
        try:
            result = await controller.update_storage_quotas(
                max_sessions=max_sessions,
                max_storage_mb=max_storage_mb,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        return web.json_response(result)

    async def get_flow_detail(request: web.Request) -> web.Response:
        redact, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        # Ensure recent writes for this flow are visible before detail read
        await writer.flush()
        detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if detail is None:
            return web.json_response({"error": "flow not found"}, status=404)
        if redact:
            detail = redact_flow_detail(detail, reveal_headers=reveal_headers)
            detail["redacted"] = True
        return web.json_response(detail)

    async def _load_body_payload(
        *,
        flow_id: str,
        side: str,
        view: str,
        offset: int,
        limit: int,
        redact: bool,
        fallback_content_type: str | None = None,
    ) -> tuple[dict[str, Any] | None, web.Response | None]:
        """Single authoritative flow-body loader & redaction pipeline shared by
        `get_flow_body` and `get_flow_debug_context`.
        """
        payload = await asyncio.to_thread(
            reader.get_flow_body,
            flow_id=flow_id,
            side=side,
            view=view,
            offset=offset,
            limit=limit,
        )
        if payload is None:
            return None, None

        if "total_bytes" not in payload:
            payload = {**payload, "total_bytes": int(payload.get("decoded_size_bytes") or 0)}

        effective_ct = payload.get("content_type") or fallback_content_type
        if effective_ct and not payload.get("content_type"):
            payload = {**payload, "content_type": effective_ct}

        effective_binary = is_binary_for_redaction(bool(payload.get("is_binary")), effective_ct)
        if redact and effective_binary:
            if view != "text":
                return None, web.json_response(
                    {
                        "error": f"Binary body view '{view}' cannot be redacted; pass redact=false (requires allow_cli_unredacted=true).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                )
            total_bin = int(payload.get("total_bytes") or 0)
            return {
                **payload,
                "is_binary": True,
                "content": f"<{total_bin} bytes binary>",
                "returned_bytes": 0,
                "has_more": False,
                "redacted": True,
            }, None

        if redact and view in ("text", "raw"):
            raw_full = await asyncio.to_thread(
                reader.get_flow_body_raw, flow_id=flow_id, side=side, max_bytes=2 * 1024 * 1024
            )
            if raw_full is not None and raw_full.get("data"):
                payload = _apply_paged_text_redaction(
                    payload,
                    raw_bytes=raw_full["data"],
                    total_raw=int(raw_full["total_bytes"]),
                    raw_truncated=bool(raw_full.get("is_truncated")),
                    content_type=effective_ct,
                    offset=offset,
                    limit=limit,
                )
                if payload["has_more"] or payload.get("is_truncated"):
                    outline = build_json_outline(raw_full["data"], effective_ct, redact=True)
                    if outline is not None:
                        payload["json_outline"] = outline
            else:
                payload = {
                    **payload,
                    "content": redact_body_text(str(payload.get("content") or ""), effective_ct),
                    "redacted": True,
                }
        elif payload.get("has_more") and view in ("text", "raw") and not payload.get("is_binary"):
            raw_full = await asyncio.to_thread(
                reader.get_flow_body_raw, flow_id=flow_id, side=side, max_bytes=2 * 1024 * 1024
            )
            if raw_full is not None and raw_full.get("data"):
                outline = build_json_outline(raw_full["data"], effective_ct, redact=redact)
                if outline is not None:
                    payload = {**payload, "json_outline": outline}

        return payload, None

    async def get_flow_debug_context(request: web.Request) -> web.Response:
        """Build a strictly redacted, token-budgeted Markdown debug context for pasting to a Coding Agent."""
        flow_id = request.match_info["flow_id"]
        max_bytes = max(256, min(_parse_int(request.rel_url.query.get("max_bytes"), 8192), 32768))
        await writer.flush()
        raw_detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if raw_detail is None:
            return web.json_response({"error": "flow not found"}, status=404)

        detail = redact_flow_detail(raw_detail, reveal_headers=None)

        req_body, _ = await _load_body_payload(
            flow_id=flow_id,
            side="request",
            view="text",
            offset=0,
            limit=max_bytes,
            redact=True,
            fallback_content_type=detail.get("req_content_type"),
        )
        res_body, _ = await _load_body_payload(
            flow_id=flow_id,
            side="response",
            view="text",
            offset=0,
            limit=max_bytes,
            redact=True,
            fallback_content_type=detail.get("res_content_type"),
        )

        events_preview: list[dict[str, Any]] = []
        if int(detail.get("event_count") or 0) > 0:
            raw_evts = await asyncio.to_thread(
                reader.get_flow_events, flow_id=flow_id, after_seq=0, limit=15
            )
            events_preview = [redact_event_record(e) for e in raw_evts]

        def _fmt_headers(hdrs: Any) -> str:
            if not isinstance(hdrs, list) or not hdrs:
                return "(none)"
            lines: list[str] = []
            for pair in hdrs[:40]:
                if isinstance(pair, (list, tuple)) and len(pair) >= 2:
                    k_str = str(pair[0])[:128]
                    v_str = str(pair[1])
                    if len(v_str) > 512:
                        v_str = v_str[:512] + "...[truncated]"
                    lines.append(f"{k_str}: {v_str}")
            if len(hdrs) > 40:
                lines.append(f"... ({len(hdrs) - 40} more headers omitted)")
            return "\n".join(lines)

        def _fence_lang(ct: str | None) -> str:
            low = (ct or "").lower()
            if "json" in low:
                return "json"
            if "xml" in low or "html" in low:
                return "xml"
            return "text"

        seq_id = detail.get("seq_id")
        method = detail.get("method") or "GET"
        raw_url = str(detail.get("url") or "")
        url = (raw_url[:512] + "...[truncated]") if len(raw_url) > 512 else raw_url
        status_code = detail.get("status_code")
        state = detail.get("state") or ""
        protocol = detail.get("protocol") or ""
        duration_ms = detail.get("duration_ms")
        client_ip = detail.get("client_ip") or "-"
        tags = detail.get("tags") or []
        tls_err = detail.get("tls_error_category")
        err_msg = detail.get("error_message")

        md_parts: list[str] = [
            f"### GlassProxy Flow #{seq_id} — `{method} {url}`",
            "",
            f"- **Flow ID**: `{flow_id}`",
            f"- **Status**: `{status_code if status_code is not None else state}` ({state}) | **Protocol**: `{protocol}` | **Duration**: `{duration_ms if duration_ms is not None else '-'} ms`",
            f"- **Client**: `{client_ip}` | **Tags**: `{', '.join(tags) if tags else 'none'}`",
        ]
        if tls_err or err_msg:
            md_parts.append(f"- **Error**: `{tls_err or ''}` {err_msg or ''}".strip())

        md_parts.extend(
            [
                "",
                "#### Request Headers (Redacted)",
                "```http",
                _fmt_headers(detail.get("req_headers")),
                "```",
            ]
        )

        if req_body and req_body.get("content"):
            lang = _fence_lang(req_body.get("content_type"))
            trunc_note = (
                f" (truncated to {req_body.get('returned_bytes', len(req_body['content']))} / {req_body.get('total_bytes', 0)} bytes)"
                if req_body.get("has_more") or req_body.get("is_truncated")
                else ""
            )
            md_parts.extend(
                [
                    "",
                    f"#### Request Body{trunc_note}",
                    f"```{lang}",
                    str(req_body["content"]),
                    "```",
                ]
            )
            if req_body.get("json_outline") is not None:
                md_parts.extend(
                    [
                        "Request JSON outline:",
                        "```json",
                        json.dumps(req_body["json_outline"], ensure_ascii=False, indent=2),
                        "```",
                    ]
                )

        md_parts.extend(
            [
                "",
                "#### Response Headers (Redacted)",
                "```http",
                _fmt_headers(detail.get("res_headers")),
                "```",
            ]
        )

        if res_body and res_body.get("content"):
            lang = _fence_lang(res_body.get("content_type"))
            trunc_note = (
                f" (truncated to {res_body.get('returned_bytes', len(res_body['content']))} / {res_body.get('total_bytes', 0)} bytes)"
                if res_body.get("has_more") or res_body.get("is_truncated")
                else ""
            )
            md_parts.extend(
                [
                    "",
                    f"#### Response Body{trunc_note}",
                    f"```{lang}",
                    str(res_body["content"]),
                    "```",
                ]
            )
            if res_body.get("json_outline") is not None:
                md_parts.extend(
                    [
                        "Response JSON outline:",
                        "```json",
                        json.dumps(res_body["json_outline"], ensure_ascii=False, indent=2),
                        "```",
                    ]
                )

        if events_preview:
            md_parts.append("")
            md_parts.append(f"#### Stream Events (first {len(events_preview)} of {detail.get('event_count')})")
            for ev in events_preview:
                ev_dir = ev.get("direction") or ev.get("kind") or "evt"
                if ev.get("is_binary"):
                    preview = f"<{int(ev.get('size_bytes') or 0)} bytes binary>"
                else:
                    raw_ev_text = str(ev.get("payload_text") or ev.get("preview_text") or "")
                    preview = raw_ev_text.replace("\r", " ").replace("\n", " ")[:200]
                md_parts.append(f"- `#{ev.get('seq')}` [{ev_dir}]: `{preview}`")

        footer = f"> Redacted by GlassProxy. Follow up via MCP `inspect_flow(flow_id=\"{flow_id}\")` or `glassproxy flows get {flow_id} --json`."
        body_md = "\n".join(md_parts)
        max_total_chars = max(4096, max_bytes * 2 + 4096)
        truncated_overall = False
        if len(body_md) + len(footer) + 2 > max_total_chars:
            keep = max(512, max_total_chars - len(footer) - 64)
            body_md = body_md[:keep] + "\n\n... [debug context truncated to token budget]"
            truncated_overall = True
        markdown = f"{body_md}\n\n{footer}"
        return web.json_response(
            {
                "flow_id": flow_id,
                "seq_id": seq_id,
                "redacted": True,
                "truncated": truncated_overall,
                "markdown": markdown,
            }
        )

    def _apply_paged_text_redaction(
        base_payload: dict[str, Any],
        *,
        raw_bytes: bytes,
        total_raw: int,
        raw_truncated: bool,
        content_type: str | None,
        offset: int,
        limit: int,
    ) -> dict[str, Any]:
        """Redact a bounded text payload from offset 0 before slicing so caller offsets never bypass redaction."""
        full_text = raw_bytes.decode("utf-8", errors="replace")
        redacted_full = redact_body_text(full_text, content_type)
        redacted_bytes = redacted_full.encode("utf-8")
        sliced = redacted_bytes[offset : offset + limit]
        effective_total = int(total_raw) if raw_truncated else len(redacted_bytes)
        effective_has_more = raw_truncated or ((offset + len(sliced)) < len(redacted_bytes))
        out = {
            **base_payload,
            "offset": offset,
            "content": sliced.decode("utf-8", errors="replace"),
            "returned_bytes": len(sliced),
            "total_bytes": effective_total,
            "has_more": effective_has_more,
            "redacted": True,
        }
        if "is_truncated" in base_payload or raw_truncated:
            out["is_truncated"] = bool(base_payload.get("is_truncated")) or raw_truncated
        return out

    async def get_flow_body(request: web.Request) -> web.Response:
        redact, _reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        side = request.match_info["side"]
        if side not in ("request", "response"):
            return web.json_response({"error": "side must be 'request' or 'response'"}, status=400)
        qs = request.rel_url.query
        view = qs.get("view", "text")
        if view not in ("text", "raw", "hex", "base64"):
            return web.json_response({"error": "invalid view parameter"}, status=400)
        offset = max(0, _parse_int(qs.get("offset"), 0))
        limit_raw = qs.get("max_bytes") or qs.get("limit")
        limit = max(1, _parse_int(limit_raw, BLOB_THRESHOLD_DEFAULT))

        if redact and view in ("hex", "base64"):
            return web.json_response(
                {
                    "error": f"Body view '{view}' cannot be redacted; pass redact=false (requires allow_cli_unredacted=true).",
                    "code": "REDACTION_ENFORCED",
                },
                status=403,
            )

        await writer.flush()
        payload, err = await _load_body_payload(
            flow_id=flow_id,
            side=side,
            view=view,
            offset=offset,
            limit=limit,
            redact=redact,
        )
        if err is not None:
            return err
        if payload is None:
            return web.json_response({"error": "body not found"}, status=404)

        return web.json_response(payload)

    async def get_flow_attachments(request: web.Request) -> web.Response:
        redact, _reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        side = request.match_info["side"]
        if side not in ("request", "response"):
            return web.json_response({"error": "side must be 'request' or 'response'"}, status=400)

        await writer.flush()
        detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if detail is None:
            return web.json_response({"error": "flow not found"}, status=404)
        body_meta = await asyncio.to_thread(reader.get_flow_body_meta, flow_id=flow_id, side=side)
        if body_meta is None:
            return web.json_response({"error": "body not found"}, status=404)

        headers_list = detail["req_headers"] if side == "request" else detail["res_headers"]
        effective_ct = resolve_effective_content_type(body_meta["content_type"], headers_list)
        if body_meta["is_truncated"] or body_meta["decoded_size_bytes"] > MAX_ATTACHMENT_BODY_BYTES:
            return web.json_response(
                {
                    "flow_id": flow_id,
                    "side": side,
                    "kind": "none",
                    "content_type": effective_ct,
                    "boundary": None,
                    "total_bytes": body_meta["decoded_size_bytes"],
                    "is_truncated": True,
                    "fields": [],
                    "attachments": [],
                }
            )

        raw_body = await asyncio.to_thread(
            reader.get_flow_body_raw,
            flow_id=flow_id,
            side=side,
            max_bytes=MAX_ATTACHMENT_BODY_BYTES,
        )
        if raw_body is None:
            return web.json_response({"error": "body not found"}, status=404)

        analysis, spans = await asyncio.to_thread(
            analyze_and_index_body_attachments,
            flow_id=flow_id,
            side=side,
            data=raw_body["data"],
            content_type=raw_body["content_type"],
            is_binary=raw_body["is_binary"],
            is_truncated=raw_body["is_truncated"],
            headers=headers_list,
            url=detail["url"],
            total_bytes=raw_body["total_bytes"],
        )
        if spans is not None and not raw_body["is_truncated"]:
            cache_key = (flow_id, side, raw_body.get("sha256"), raw_body["total_bytes"])
            multipart_index_cache.put(cache_key, spans)
        if redact:
            analysis = redact_attachments_analysis(analysis)
        return web.json_response(analysis)

    async def get_flow_attachment_content(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        side = request.match_info["side"]
        attachment_id = request.match_info["attachment_id"]
        if side not in ("request", "response"):
            return web.json_response({"error": "side must be 'request' or 'response'"}, status=400)

        await writer.flush()
        detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if detail is None:
            return web.json_response({"error": "flow not found"}, status=404)
        body_meta = await asyncio.to_thread(reader.get_flow_body_meta, flow_id=flow_id, side=side)
        if body_meta is None:
            return web.json_response({"error": "body not found"}, status=404)
        if body_meta["is_truncated"] or body_meta["decoded_size_bytes"] > MAX_ATTACHMENT_BODY_BYTES:
            return web.json_response(
                {"error": "Cannot export attachment because the stored body is truncated."},
                status=409,
            )

        headers_list = detail["req_headers"] if side == "request" else detail["res_headers"]
        extracted: tuple[bytes, str, str] | None = None

        if attachment_id.startswith("part-") and attachment_id[5:].isdigit():
            target_idx = int(attachment_id[5:])
            cache_key = (flow_id, side, body_meta.get("sha256"), body_meta["decoded_size_bytes"])
            cached_spans = multipart_index_cache.get(cache_key)
            if cached_spans is not None:
                if 0 <= target_idx < len(cached_spans):
                    span = cached_spans[target_idx]
                    part_len = max(0, span.payload_end - span.payload_start)
                    sliced = await asyncio.to_thread(
                        reader.read_flow_body_slice,
                        flow_id=flow_id,
                        side=side,
                        offset=span.payload_start,
                        limit=part_len,
                    )
                    if sliced is None:
                        return web.json_response({"error": "body not found"}, status=404)
                    if sliced["is_truncated"] or sliced["total_bytes"] != body_meta["decoded_size_bytes"]:
                        return web.json_response(
                            {"error": "Cannot export attachment because the stored body changed or is truncated."},
                            status=409,
                        )
                    extracted = await asyncio.to_thread(decode_part_slice, sliced["data"], span)
                else:
                    return web.json_response({"error": "attachment not found"}, status=404)
            else:
                raw_body = await asyncio.to_thread(
                    reader.get_flow_body_raw,
                    flow_id=flow_id,
                    side=side,
                    max_bytes=MAX_ATTACHMENT_BODY_BYTES,
                )
                if raw_body is None:
                    return web.json_response({"error": "body not found"}, status=404)
                if raw_body["is_truncated"]:
                    return web.json_response(
                        {"error": "Cannot export attachment because the stored body is truncated."},
                        status=409,
                    )
                spans = await asyncio.to_thread(
                    build_multipart_spans,
                    data=raw_body["data"],
                    content_type=raw_body["content_type"],
                    headers=headers_list,
                    side=side,
                    url=detail["url"],
                )
                if spans is not None:
                    multipart_index_cache.put(
                        (flow_id, side, raw_body.get("sha256"), raw_body["total_bytes"]),
                        spans,
                    )
                    if 0 <= target_idx < len(spans):
                        span = spans[target_idx]
                        extracted = await asyncio.to_thread(
                            decode_part_slice,
                            raw_body["data"][span.payload_start : span.payload_end],
                            span,
                        )
        else:
            raw_body = await asyncio.to_thread(
                reader.get_flow_body_raw,
                flow_id=flow_id,
                side=side,
                max_bytes=MAX_ATTACHMENT_BODY_BYTES,
            )
            if raw_body is None:
                return web.json_response({"error": "body not found"}, status=404)
            if raw_body["is_truncated"]:
                return web.json_response(
                    {"error": "Cannot export attachment because the stored body is truncated."},
                    status=409,
                )
            extracted = await asyncio.to_thread(
                extract_body_attachment,
                data=raw_body["data"],
                content_type=raw_body["content_type"],
                headers=headers_list,
                attachment_id=attachment_id,
                side=side,
                url=detail["url"],
            )

        if extracted is None:
            return web.json_response({"error": "attachment not found"}, status=404)

        payload_bytes, detected_mime, filename = extracted
        safe_mime = detected_mime if "/" in detected_mime and ";" not in detected_mime else "application/octet-stream"
        return web.Response(
            body=payload_bytes,
            content_type=safe_mime,
            headers={
                "Content-Disposition": build_content_disposition(filename),
                "X-Content-Type-Options": "nosniff",
                "Cache-Control": "no-store",
            },
        )

    async def get_flow_events(request: web.Request) -> web.Response:
        redact, _reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        qs = request.rel_url.query
        after_seq = max(0, _parse_int(qs.get("after_seq"), 0))
        limit = max(1, _parse_int(qs.get("limit"), 200))

        await writer.flush()
        events = await asyncio.to_thread(
            reader.get_flow_events,
            flow_id=flow_id,
            after_seq=after_seq,
            limit=limit,
        )
        if redact:
            events = [redact_event_record(e) for e in events]
            return web.json_response({"flow_id": flow_id, "events": events, "redacted": True})
        return web.json_response({"flow_id": flow_id, "events": events})

    async def get_event_payload(request: web.Request) -> web.Response:
        redact, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        event_id = _parse_int(request.match_info["event_id"], -1)
        if event_id <= 0:
            return web.json_response({"error": "invalid event_id"}, status=400)
        qs = request.rel_url.query
        offset = max(0, _parse_int(qs.get("offset"), 0))
        limit = max(1, _parse_int(qs.get("limit"), BLOB_THRESHOLD_DEFAULT))
        decode_mode = (qs.get("decode") or "none").strip().lower()
        if decode_mode not in VALID_DECODE_MODES:
            return web.json_response({"error": "invalid decode parameter"}, status=400)
        view_mode = (qs.get("view") or "auto").strip().lower()
        if view_mode not in VALID_EVENT_VIEWS:
            return web.json_response({"error": "invalid view parameter"}, status=400)
        message_type = qs.get("message_type") or None
        force_blind = qs.get("force_blind", "").lower() in ("1", "true", "yes")

        proto_schemas = getattr(controller, "proto_schemas", None)

        if redact:
            if view_mode == "hex":
                return web.json_response(
                    {
                        "error": "Hex event payloads cannot be redacted; pass redact=false (requires allow_cli_unredacted=true).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                )
            if view_mode == "protobuf":
                if message_type is not None or force_blind:
                    return web.json_response(
                        {
                            "error": "Overriding Protobuf message_type or force_blind on event payloads is forbidden while redaction is active; pass redact=false (requires allow_cli_unredacted=true).",
                            "code": "REDACTION_ENFORCED",
                        },
                        status=403,
                    )
                pb_payload = await asyncio.to_thread(
                    reader.get_event_payload,
                    event_id,
                    0,
                    2 * 1024 * 1024,
                    decode=decode_mode,
                    view="protobuf",
                    proto_schemas=proto_schemas,
                    message_type=None,
                    force_blind=force_blind,
                )
                if pb_payload is None:
                    return web.json_response({"error": "event not found"}, status=404)
                pb_payload = dict(pb_payload)
                pb_res = pb_payload.get("protobuf")
                if isinstance(pb_res, dict):
                    redacted_pb = redact_protobuf_decode_result(
                        pb_res, reveal_headers=reveal_headers
                    )
                    pb_payload["protobuf"] = redacted_pb
                    pb_payload["content"] = str(redacted_pb.get("formatted_json") or "") if redacted_pb.get("ok") else ""
                pb_payload["redacted"] = True
                return web.json_response(pb_payload)

            # Always load from offset 0 (bounded to 2 MiB) and redact BEFORE slicing so `?offset=1`
            # cannot drop leading `{` and bypass JSON redaction.
            full_payload = await asyncio.to_thread(
                reader.get_event_payload,
                event_id,
                0,
                2 * 1024 * 1024,
                decode=decode_mode,
                view=view_mode,
                proto_schemas=proto_schemas,
            )
            if full_payload is None:
                return web.json_response({"error": "event not found"}, status=404)
            is_opaque_binary = (
                full_payload.get("view") == "hex"
                or (
                    bool(full_payload.get("is_binary"))
                    and full_payload.get("applied_decode") == "none"
                )
                or (
                    full_payload.get("applied_decode") != "none"
                    and full_payload.get("is_readable_text") is False
                )
            )
            if is_opaque_binary:
                return web.json_response(
                    {
                        "error": "Binary event payloads cannot be redacted; pass redact=false (requires allow_cli_unredacted=true).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                )
            if bool(full_payload.get("is_binary")):
                # Default-deny decoded binary payloads unless complete structured JSON was parsed and redacted.
                if bool(full_payload.get("has_more")):
                    return web.json_response(
                        {
                            "error": "Truncated decoded binary event payloads cannot be safely redacted; pass redact=false (requires allow_cli_unredacted=true).",
                            "code": "REDACTION_ENFORCED",
                        },
                        status=403,
                    )
                redacted_json = redact_decoded_binary_json(str(full_payload.get("content") or ""))
                if redacted_json is None:
                    return web.json_response(
                        {
                            "error": "Non-JSON decoded binary event payloads cannot be safely redacted; pass redact=false (requires allow_cli_unredacted=true).",
                            "code": "REDACTION_ENFORCED",
                        },
                        status=403,
                    )
                redacted_bytes = redacted_json.encode("utf-8")
                sliced = redacted_bytes[offset : offset + limit]
                if (offset + len(sliced)) < len(redacted_bytes):
                    sliced = _trim_incomplete_utf8_tail(sliced)
                return web.json_response(
                    {
                        **full_payload,
                        "offset": offset,
                        "content": sliced.decode("utf-8", errors="replace"),
                        "returned_bytes": len(sliced),
                        "total_bytes": len(redacted_bytes),
                        "has_more": (offset + len(sliced)) < len(redacted_bytes),
                        "redacted": True,
                    }
                )
            raw_content = str(full_payload.get("content") or "").encode("utf-8")
            payload = _apply_paged_text_redaction(
                full_payload,
                raw_bytes=raw_content,
                total_raw=int(full_payload.get("total_bytes") or len(raw_content)),
                raw_truncated=bool(full_payload.get("has_more")),
                content_type=None,
                offset=offset,
                limit=limit,
            )
            return web.json_response(payload)

        payload = await asyncio.to_thread(
            reader.get_event_payload,
            event_id,
            offset,
            limit,
            decode=decode_mode,
            view=view_mode,
            proto_schemas=proto_schemas,
            message_type=message_type,
            force_blind=force_blind,
        )
        if payload is None:
            return web.json_response({"error": "event not found"}, status=404)
        return web.json_response(payload)

    async def export_curl(request: web.Request) -> web.Response:
        sanitize, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        await writer.flush()
        try:
            curl_cmd = await asyncio.to_thread(
                reader.export_curl,
                flow_id,
                sanitize=sanitize,
                reveal_headers=reveal_headers,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        if curl_cmd is None:
            return web.json_response({"error": "flow not found"}, status=404)
        return web.json_response({"flow_id": flow_id, "curl": curl_cmd, "redacted": sanitize})

    async def export_code(request: web.Request) -> web.Response:
        sanitize, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        lang = request.rel_url.query.get("lang", "curl")
        await writer.flush()
        try:
            code = await asyncio.to_thread(
                export_flow_code,
                reader,
                flow_id,
                lang,
                sanitize=sanitize,
                reveal_headers=reveal_headers,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        if code is None:
            return web.json_response({"error": "flow not found"}, status=404)
        return web.json_response({"flow_id": flow_id, "lang": lang.lower(), "code": code, "redacted": sanitize})

    # --- Phase 3: Map Local / Map Remote ---

    async def get_rewrite_rules(request: web.Request) -> web.Response:
        redact, reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        snap = controller.rewrite_rules.snapshot()
        if redact:
            snap = redact_rewrite_rules_snapshot(snap, reveal_headers=reveal)
        return web.json_response(snap)

    async def list_ephemeral_rewrite_rules(request: web.Request) -> web.Response:
        redact, reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        ephemeral = controller.rewrite_rules.list_ephemeral()
        if redact:
            ephemeral = redact_rewrite_rules_snapshot(ephemeral, reveal_headers=reveal)
        return web.json_response(ephemeral)

    async def add_ephemeral_rewrite_rule(request: web.Request) -> web.Response:
        redact, reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)

        kind = str(body.get("kind") or ("map_remote" if body.get("target_url") else "map_local"))
        ttl_seconds = body.get("ttl_seconds")
        principal = request.get(AUTH_PRINCIPAL_KEY, "session")
        source = str(body.get("source") or ("agent" if principal == "cli" else "user"))
        rule_payload = body.get("rule") if isinstance(body.get("rule"), dict) else body
        try:
            rule_dict, snap = controller.rewrite_rules.add_ephemeral_rule(
                kind=kind,
                payload=rule_payload,
                source=source,
                ttl_seconds=ttl_seconds,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snap})
        if redact:
            resp_snap = redact_rewrite_rules_snapshot(snap, reveal_headers=reveal)
            bucket_key = "map_remote_rules" if kind == "map_remote" else "map_local_rules"
            redacted_bucket = redact_rewrite_rules_snapshot({bucket_key: [rule_dict]}, reveal_headers=reveal)
            resp_rule = (redacted_bucket.get(bucket_key) or [rule_dict])[0]
        else:
            resp_snap = snap
            resp_rule = rule_dict
        return web.json_response({"rule": resp_rule, "rewrite_rules": resp_snap}, status=201)

    async def delete_ephemeral_rewrite_rule(request: web.Request) -> web.Response:
        redact, reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        rule_id = request.match_info["rule_id"]
        removed, snap = controller.rewrite_rules.remove_ephemeral(rule_id)
        if not removed:
            return web.json_response({"error": f"ephemeral rule '{rule_id}' not found"}, status=404)
        await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snap})
        resp_snap = redact_rewrite_rules_snapshot(snap, reveal_headers=reveal) if redact else snap
        return web.json_response({"deleted": True, "rule_id": rule_id, "rewrite_rules": resp_snap})

    async def clear_ephemeral_rewrite_rules(request: web.Request) -> web.Response:
        redact, reveal, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        cleared, snap = controller.rewrite_rules.clear_ephemeral()
        await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snap})
        resp_snap = redact_rewrite_rules_snapshot(snap, reveal_headers=reveal) if redact else snap
        return web.json_response({"cleared": cleared, "rewrite_rules": resp_snap})

    async def update_rewrite_rules(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)

        map_local_enabled: bool | None = None
        if "map_local_enabled" in body:
            if not isinstance(body["map_local_enabled"], bool):
                return web.json_response({"error": "field 'map_local_enabled' must be a boolean"}, status=400)
            map_local_enabled = body["map_local_enabled"]

        map_remote_enabled: bool | None = None
        if "map_remote_enabled" in body:
            if not isinstance(body["map_remote_enabled"], bool):
                return web.json_response({"error": "field 'map_remote_enabled' must be a boolean"}, status=400)
            map_remote_enabled = body["map_remote_enabled"]

        map_local_rules: list[Any] | None = None
        if "map_local_rules" in body:
            if not isinstance(body["map_local_rules"], list):
                return web.json_response({"error": "field 'map_local_rules' must be an array"}, status=400)
            map_local_rules = body["map_local_rules"]

        map_remote_rules: list[Any] | None = None
        if "map_remote_rules" in body:
            if not isinstance(body["map_remote_rules"], list):
                return web.json_response({"error": "field 'map_remote_rules' must be an array"}, status=400)
            map_remote_rules = body["map_remote_rules"]

        modify_enabled: bool | None = None
        if "modify_enabled" in body:
            if not isinstance(body["modify_enabled"], bool):
                return web.json_response({"error": "field 'modify_enabled' must be a boolean"}, status=400)
            modify_enabled = body["modify_enabled"]

        modify_rules: list[Any] | None = None
        if "modify_rules" in body:
            if not isinstance(body["modify_rules"], list):
                return web.json_response({"error": "field 'modify_rules' must be an array"}, status=400)
            modify_rules = body["modify_rules"]

        no_caching: dict[str, Any] | None = None
        if "no_caching" in body:
            if not isinstance(body["no_caching"], dict):
                return web.json_response({"error": "field 'no_caching' must be an object"}, status=400)
            no_caching = body["no_caching"]

        try:
            snap = controller.rewrite_rules.replace(
                map_local_enabled=map_local_enabled,
                map_remote_enabled=map_remote_enabled,
                map_local_rules=map_local_rules,
                map_remote_rules=map_remote_rules,
                modify_enabled=modify_enabled,
                modify_rules=modify_rules,
                no_caching=no_caching,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snap})
        return web.json_response(snap)

    async def update_no_caching(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("enabled"), bool):
            return web.json_response({"error": "boolean field 'enabled' is required"}, status=400)
        scope: str | None = None
        if "scope" in body:
            if not isinstance(body["scope"], str):
                return web.json_response({"error": "field 'scope' must be a string"}, status=400)
            scope = body["scope"]
        patterns: list[Any] | None = None
        if "patterns" in body:
            if not isinstance(body["patterns"], list):
                return web.json_response({"error": "field 'patterns' must be an array"}, status=400)
            patterns = body["patterns"]
        try:
            snap = controller.rewrite_rules.update_no_caching(
                enabled=body["enabled"],
                scope=scope,
                patterns=patterns,
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snap})
        return web.json_response(snap)

    # --- Phase 3: Breakpoints ---

    async def get_breakpoints(request: web.Request) -> web.Response:
        principal = request.get(AUTH_PRINCIPAL_KEY, "session")
        return web.json_response(
            {
                **controller.breakpoints.snapshot(),
                "paused": [] if principal == "cli" else controller.breakpoints.list_paused(),
            }
        )

    async def update_breakpoints(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("rules"), list):
            return web.json_response({"error": "fields 'enabled' and 'rules' (array) are required"}, status=400)
        try:
            snap = controller.breakpoints.replace(
                enabled=bool(body.get("enabled", True)),
                rules=body["rules"],
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "breakpoints.changed", "breakpoints": snap})
        return web.json_response(snap)

    async def list_paused_breakpoints(_request: web.Request) -> web.Response:
        return web.json_response({"items": controller.breakpoints.list_paused()})

    async def get_paused_breakpoint(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        detail = controller.breakpoints.get_paused(flow_id)
        if detail is None:
            return web.json_response({"error": "paused flow not found"}, status=404)
        return web.json_response(detail)

    async def resolve_paused_breakpoint(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        action = body.get("action", "resume")
        if action not in ("resume", "abort"):
            return web.json_response({"error": "action must be 'resume' or 'abort'"}, status=400)
        mods = body.get("modifications")
        if mods is not None and not isinstance(mods, dict):
            return web.json_response({"error": "modifications must be an object"}, status=400)
        pause_id: str | None = None
        if "pause_id" in body and body["pause_id"] is not None:
            pause_id_raw = body["pause_id"]
            if not isinstance(pause_id_raw, str) or not pause_id_raw.strip():
                return web.json_response({"error": "field 'pause_id' must be a non-empty string"}, status=400)
            pause_id = pause_id_raw.strip()
        try:
            resolved = controller.breakpoints.resolve(
                flow_id,
                action=action,
                modifications=mods,
                pause_id=pause_id,
            )
        except PauseIdMismatchError as exc:
            return web.json_response({"error": str(exc)}, status=409)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        if resolved is None:
            return web.json_response({"error": "paused flow not found or already resumed"}, status=404)
        return web.json_response({"resolved": True, "item": resolved})

    async def resume_all_breakpoints(request: web.Request) -> web.Response:
        action = "resume"
        raw_body = await request.read()
        if raw_body.strip():
            try:
                body = await request.json()
            except Exception:  # noqa: BLE001
                return web.json_response({"error": "invalid json body"}, status=400)
            if not isinstance(body, dict):
                return web.json_response({"error": "expected json object"}, status=400)
            if "action" in body:
                if body["action"] not in ("resume", "abort"):
                    return web.json_response({"error": "action must be 'resume' or 'abort'"}, status=400)
                action = body["action"]
        resumed = controller.breakpoints.resume_all(action=action)
        return web.json_response(
            {
                "resumed_count": len(resumed),
                "resumed_pause_ids": [item["pause_id"] for item in resumed],
            }
        )

    # --- Phase 3: Compose / Repeat ---

    def _shape_composer_response(
        result: dict[str, Any],
        *,
        redact: bool,
        reveal_headers: set[str] | None,
        max_bytes: int | None,
    ) -> dict[str, Any]:
        out = dict(result)
        if redact and isinstance(out.get("res_headers"), list):
            out["res_headers"] = redact_headers(out["res_headers"], reveal_headers=reveal_headers)
        body_text = out.get("body_text")
        if isinstance(body_text, str) and not out.get("is_binary"):
            if redact:
                body_text = redact_body_text(body_text, out.get("res_content_type"))
            if max_bytes is not None and max_bytes > 0:
                encoded = body_text.encode("utf-8")
                if len(encoded) > max_bytes:
                    out["body_text"] = encoded[:max_bytes].decode("utf-8", errors="ignore")
                    out["body_truncated"] = True
                    out["body_returned_bytes"] = max_bytes
                else:
                    out["body_text"] = body_text
                    out["body_truncated"] = False
            else:
                out["body_text"] = body_text
        if redact:
            out["redacted"] = True
        return out

    async def compose_request(request: web.Request) -> web.Response:
        redact, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("url"), str) or not body["url"].strip():
            return web.json_response({"error": "non-empty 'url' field is required"}, status=400)
        if "insecure_ssl" in body and not isinstance(body["insecure_ssl"], bool):
            return web.json_response({"error": "field 'insecure_ssl' must be a JSON boolean"}, status=400)
        if "follow_redirects" in body and not isinstance(body["follow_redirects"], bool):
            return web.json_response({"error": "field 'follow_redirects' must be a JSON boolean"}, status=400)

        principal = request.get(AUTH_PRINCIPAL_KEY, "session")
        method = str(body.get("method") or "GET").strip().upper() or "GET"
        if principal == "cli" and method not in _SAFE_READ_METHODS and body.get("allow_mutating") is not True:
            return web.json_response(
                {
                    "error": f"HTTP {method} is a mutating request. Re-run with allow_mutating=true (--allow-mutating) to confirm.",
                    "code": "MUTATING_REQUIRES_CONFIRMATION",
                    "method": method,
                },
                status=403,
            )

        max_bytes_raw = body.get("max_bytes")
        max_bytes = max_bytes_raw if isinstance(max_bytes_raw, int) and not isinstance(max_bytes_raw, bool) and max_bytes_raw > 0 else None
        extra_tags = ["agent"] if principal == "cli" else None
        try:
            result = await controller.compose_request(body, extra_tags=extra_tags)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(
            _shape_composer_response(result, redact=redact, reveal_headers=reveal_headers, max_bytes=max_bytes)
        )

    async def repeat_flow(request: web.Request) -> web.Response:
        redact, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        flow_id = request.match_info["flow_id"]
        principal = request.get(AUTH_PRINCIPAL_KEY, "session")

        opts: dict[str, Any] = {}
        if request.can_read_body:
            raw_body = await request.read()
            if raw_body.strip():
                try:
                    parsed = json.loads(raw_body.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    return web.json_response({"error": "invalid json body"}, status=400)
                if not isinstance(parsed, dict):
                    return web.json_response({"error": "expected json object"}, status=400)
                opts = parsed

        await writer.flush()
        if principal == "cli":
            detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
            if detail is None:
                return web.json_response({"error": f"Flow '{flow_id}' not found"}, status=404)
            method = str(detail.get("method") or "GET").strip().upper()
            if method not in _SAFE_READ_METHODS and opts.get("allow_mutating") is not True:
                return web.json_response(
                    {
                        "error": f"Replaying {method} flow '{flow_id}' is a mutating request. Pass allow_mutating=true (--allow-mutating) to confirm.",
                        "code": "MUTATING_REQUIRES_CONFIRMATION",
                        "method": method,
                    },
                    status=403,
                )

        max_bytes_raw = opts.get("max_bytes")
        max_bytes = max_bytes_raw if isinstance(max_bytes_raw, int) and not isinstance(max_bytes_raw, bool) and max_bytes_raw > 0 else None
        extra_tags = ["agent"] if principal == "cli" else None
        try:
            result = await controller.repeat_flow(flow_id, extra_tags=extra_tags)
        except KeyError as exc:
            return web.json_response({"error": str(exc)}, status=404)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(
            _shape_composer_response(result, redact=redact, reveal_headers=reveal_headers, max_bytes=max_bytes)
        )

    # --- Phase 3: Protobuf / gRPC Decoding & .proto Schemas ---

    async def decode_protobuf(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        side = request.match_info["side"]
        if side not in ("request", "response"):
            return web.json_response({"error": "side must be 'request' or 'response'"}, status=400)
        redact, reveal_headers, err_resp = _resolve_redaction(request)
        if err_resp is not None:
            return err_resp
        qs = request.rel_url.query
        message_type = qs.get("message_type") or None
        force_blind = qs.get("force_blind", "").lower() in ("1", "true", "yes")
        if redact and force_blind:
            return web.json_response(
                {
                    "error": "Bypassing Protobuf schema with force_blind is forbidden while redaction is active; pass redact=false (requires allow_cli_unredacted=true).",
                    "code": "REDACTION_ENFORCED",
                },
                status=403,
            )
        resolved_cand: str | None = None
        if redact and message_type is not None:
            with controller.proto_schemas._lock:
                cand = controller.proto_schemas._resolve_type(message_type.strip(), "")
                if cand in controller.proto_schemas._messages:
                    resolved_cand = cand
            if resolved_cand is None:
                return web.json_response(
                    {
                        "error": "Unknown Protobuf message_type (blind fallback) is forbidden while redaction is active; pass redact=false (requires allow_cli_unredacted=true).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                )

        await writer.flush()
        detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if detail is None:
            return web.json_response({"error": "flow not found"}, status=404)
        raw_body = await asyncio.to_thread(reader.get_flow_body_raw, flow_id=flow_id, side=side)
        if raw_body is None:
            return web.json_response({"error": "body not found"}, status=404)

        headers_list = detail["req_headers"] if side == "request" else detail["res_headers"]
        grpc_enc = next((v for k, v in headers_list if k.lower() == "grpc-encoding"), None)
        flow_context = {
            "side": side,
            "method": detail["method"],
            "url": detail["url"],
            "host": detail["host"],
            "path": detail["path"],
        }
        if redact and resolved_cand is not None:
            mapped_msg = controller.proto_schemas.resolve_message_for_flow(
                side=side,
                method=detail["method"],
                url=detail["url"],
                host=detail["host"],
                path=detail["path"],
            )
            if mapped_msg is not None and resolved_cand != mapped_msg:
                return web.json_response(
                    {
                        "error": "Overriding a configured Protobuf schema mapping with a different message_type is forbidden while redaction is active; pass redact=false (requires allow_cli_unredacted=true).",
                        "code": "REDACTION_ENFORCED",
                    },
                    status=403,
                )
        res = await asyncio.to_thread(
            controller.proto_schemas.decode_payload,
            raw_body["data"],
            content_type=raw_body["content_type"],
            grpc_encoding=grpc_enc,
            message_type=message_type,
            force_blind=force_blind,
            flow_context=flow_context,
        )
        if redact and isinstance(res, dict):
            res = redact_protobuf_decode_result(res, reveal_headers=reveal_headers)
        return web.json_response(res)

    async def get_proto_schemas(_request: web.Request) -> web.Response:
        return web.json_response(controller.proto_schemas.snapshot())

    async def add_proto_schema(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("content"), str):
            return web.json_response({"error": "field 'content' (proto source) is required"}, status=400)
        try:
            snap = controller.proto_schemas.add_schema(
                name=str(body.get("name") or body.get("filename") or "schema.proto"),
                filename=body.get("filename"),
                content=body["content"],
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        return web.json_response(snap)

    async def delete_proto_schema(request: web.Request) -> web.Response:
        schema_id = request.match_info["schema_id"]
        return web.json_response(controller.proto_schemas.delete_schema(schema_id))

    async def update_proto_mappings(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("mappings"), list):
            return web.json_response({"error": "field 'mappings' (array) is required"}, status=400)
        try:
            return web.json_response(controller.proto_schemas.replace_mappings(body["mappings"]))
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

    # --- Phase 3: Custom Decrypt Hooks ---

    async def get_decrypt_hooks(_request: web.Request) -> web.Response:
        return web.json_response(controller.decrypt_hooks.snapshot())

    async def update_decrypt_hooks(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("hooks"), list):
            return web.json_response({"error": "fields 'enabled' and 'hooks' (array) are required"}, status=400)
        try:
            snap = controller.decrypt_hooks.replace(
                enabled=bool(body.get("enabled", True)),
                hooks=body["hooks"],
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "hooks.changed", "decrypt_hooks": snap})
        return web.json_response(snap)

    async def run_decrypt_hook_on_flow(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        side = request.match_info["side"]
        if side not in ("request", "response"):
            return web.json_response({"error": "side must be 'request' or 'response'"}, status=400)

        hook_id: str | None = None
        if request.can_read_body:
            try:
                body = await request.json()
                if isinstance(body, dict) and isinstance(body.get("hook_id"), str) and body["hook_id"].strip():
                    hook_id = body["hook_id"].strip()
            except Exception:  # noqa: BLE001
                pass

        await writer.flush()
        detail = await asyncio.to_thread(reader.get_flow_detail, flow_id)
        if detail is None:
            return web.json_response({"error": "flow not found"}, status=404)
        raw_body = await asyncio.to_thread(reader.get_flow_body_raw, flow_id=flow_id, side=side)
        if raw_body is None:
            return web.json_response({"error": "body not found"}, status=404)

        hook = (
            controller.decrypt_hooks.get_hook(hook_id)
            if hook_id
            else controller.decrypt_hooks.find_matching_hook(
                side=side,
                method=detail["method"],
                url=detail["url"],
                host=detail["host"],
                path=detail["path"],
            )
        )
        if hook is None:
            return web.json_response(
                {
                    "ok": True,
                    "matched": False,
                    "hook_id": None,
                    "hook_name": None,
                    "format": "text",
                    "output": "",
                    "logs": "",
                    "error": None,
                    "duration_ms": 0,
                }
            )

        headers_list = detail["req_headers"] if side == "request" else detail["res_headers"]
        res = await controller.decrypt_hooks.execute_for_body(
            hook=hook,
            side=side,
            method=detail["method"],
            url=detail["url"],
            host=detail["host"],
            path=detail["path"],
            status_code=detail["status_code"],
            content_type=raw_body["content_type"],
            headers_list=headers_list,
            body_bytes=raw_body["data"],
        )
        return web.json_response(res)

    async def test_decrypt_hook(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("code"), str):
            return web.json_response({"error": "field 'code' is required"}, status=400)

        timeout_ms = int(body.get("timeout_ms", 2000))
        flow_id = body.get("flow_id")
        side = body.get("side", "response")
        if side not in ("request", "response"):
            side = "response"

        if isinstance(flow_id, str) and flow_id.strip():
            await writer.flush()
            detail = await asyncio.to_thread(reader.get_flow_detail, flow_id.strip())
            raw_body = await asyncio.to_thread(reader.get_flow_body_raw, flow_id=flow_id.strip(), side=side)
            if detail is None or raw_body is None:
                return web.json_response({"error": "selected flow or body not found"}, status=404)
            ctx_payload = {
                "side": side,
                "method": detail["method"],
                "url": detail["url"],
                "host": detail["host"],
                "path": detail["path"],
                "status_code": detail["status_code"],
                "content_type": raw_body["content_type"],
                "headers_list": detail["req_headers"] if side == "request" else detail["res_headers"],
                "body_base64": base64.b64encode(raw_body["data"]).decode("ascii"),
            }
        else:
            sample_text = str(body.get("sample_body_text") or "")
            sample_bytes = sample_text.encode("utf-8")
            ctx_payload = {
                "side": side,
                "method": str(body.get("sample_method") or "POST"),
                "url": str(body.get("sample_url") or "https://api.example.com/v1/demo"),
                "host": "api.example.com",
                "path": "/v1/demo",
                "status_code": 200 if side == "response" else None,
                "content_type": "application/json",
                "headers_list": body.get("sample_headers") or [["Content-Type", "application/json"]],
                "body_base64": base64.b64encode(sample_bytes).decode("ascii"),
            }

        res = await controller.decrypt_hooks.run_code(
            code=body["code"],
            ctx_payload=ctx_payload,
            timeout_ms=timeout_ms,
        )
        return web.json_response(res)

    # --- Phase 4: Host / DNS Mapping & Network Throttling / Chaos ---

    async def get_host_mapping(_request: web.Request) -> web.Response:
        return web.json_response(controller.host_mapping.snapshot())

    async def update_host_mapping(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("rules"), list):
            return web.json_response({"error": "fields 'enabled' and 'rules' (array) are required"}, status=400)
        try:
            snap = controller.host_mapping.replace(
                enabled=bool(body.get("enabled", True)),
                rules=body["rules"],
            )
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "host_mapping.changed", "host_mapping": snap})
        return web.json_response(snap)

    async def import_hosts_file(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("text"), str):
            return web.json_response({"error": "field 'text' (string) is required"}, status=400)
        snap, imported = controller.host_mapping.import_hosts(
            body["text"],
            replace_existing=bool(body.get("replace", False)),
        )
        await ws_hub.broadcast_immediate({"type": "host_mapping.changed", "host_mapping": snap})
        return web.json_response({**snap, "imported_count": imported})

    async def get_network_profile(_request: web.Request) -> web.Response:
        return web.json_response(controller.network_profile.snapshot())

    async def update_network_profile(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        try:
            snap = controller.network_profile.replace(body)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)
        await ws_hub.broadcast_immediate({"type": "network_profile.changed", "network_profile": snap})
        return web.json_response(snap)

    async def export_rules_bundle_handler(request: web.Request) -> web.Response:
        sections: list[str] | None = None
        include_hooks = False
        if request.can_read_body:
            raw_body = await request.read()
            if raw_body.strip():
                try:
                    body = json.loads(raw_body.decode("utf-8"))
                except Exception:  # noqa: BLE001
                    return web.json_response({"error": "invalid json body"}, status=400)
                if isinstance(body, dict):
                    if isinstance(body.get("sections"), list):
                        sections = [str(s) for s in body["sections"]]
                    include_hooks = bool(body.get("include_hooks", False))
        bundle = export_rule_bundle(controller, sections=sections, include_hooks=include_hooks)
        return web.json_response(bundle)

    async def import_rules_bundle_handler(request: web.Request) -> web.Response:
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict) or not isinstance(body.get("bundle"), dict):
            return web.json_response({"error": "field 'bundle' (object) is required"}, status=400)
        mode = str(body.get("mode", "merge"))
        allow_hooks = bool(body.get("allow_hooks", False))
        try:
            result = import_rule_bundle(controller, body["bundle"], mode=mode, allow_hooks=allow_hooks)
        except ValueError as exc:
            return web.json_response({"error": str(exc)}, status=400)

        snaps = result["snapshots"]
        if "ssl_rules" in snaps:
            await ws_hub.broadcast_immediate({"type": "ssl_rules.changed", "ssl_rules": snaps["ssl_rules"]})
        if "rewrite_rules" in snaps:
            await ws_hub.broadcast_immediate({"type": "rewrite_rules.changed", "rewrite_rules": snaps["rewrite_rules"]})
        if "breakpoints" in snaps:
            await ws_hub.broadcast_immediate({"type": "breakpoints.changed", "breakpoints": snaps["breakpoints"]})
        if "host_mapping" in snaps:
            await ws_hub.broadcast_immediate({"type": "host_mapping.changed", "host_mapping": snaps["host_mapping"]})
        if "network_profile" in snaps:
            await ws_hub.broadcast_immediate({"type": "network_profile.changed", "network_profile": snaps["network_profile"]})
        if "decrypt_hooks" in snaps:
            await ws_hub.broadcast_immediate({"type": "hooks.changed", "decrypt_hooks": snaps["decrypt_hooks"]})
        return web.json_response(result)

    async def send_ws_frame(request: web.Request) -> web.Response:
        flow_id = request.match_info["flow_id"]
        try:
            body = await request.json()
        except Exception:  # noqa: BLE001
            return web.json_response({"error": "invalid json body"}, status=400)
        if not isinstance(body, dict):
            return web.json_response({"error": "expected json object"}, status=400)
        direction = str(body.get("direction", "to_server")).strip().lower()
        if direction not in ("to_server", "to_client"):
            return web.json_response({"error": "direction must be 'to_server' or 'to_client'"}, status=400)
        opcode = str(body.get("opcode", "text")).strip().lower()
        if opcode not in ("text", "binary"):
            return web.json_response({"error": "opcode must be 'text' or 'binary'"}, status=400)

        if opcode == "binary":
            raw_b64 = body.get("base64")
            if not isinstance(raw_b64, str):
                return web.json_response({"error": "binary frame requires 'base64' string"}, status=400)
            try:
                payload_bytes = base64.b64decode(raw_b64.strip(), validate=True)
            except Exception:  # noqa: BLE001
                return web.json_response({"error": "invalid base64 payload"}, status=400)
        else:
            text_val = body.get("text")
            if not isinstance(text_val, str):
                return web.json_response({"error": "text frame requires 'text' string"}, status=400)
            payload_bytes = text_val.encode("utf-8")

        try:
            result = await controller.send_ws_message(
                flow_id,
                direction=direction,
                opcode=opcode,
                payload_bytes=payload_bytes,
            )
        except LookupError as exc:
            return web.json_response({"error": str(exc)}, status=409)
        except Exception as exc:  # noqa: BLE001
            return web.json_response({"error": str(exc)}, status=500)
        return web.json_response(result)

    async def ws_endpoint(request: web.Request) -> web.WebSocketResponse:
        return await ws_hub.handle_ws(request)

    app.router.add_get("/api/v1/health", health)
    app.router.add_post("/api/v1/host/agent-access", update_host_agent_access)
    app.router.add_get("/api/v1/agent/activity", get_agent_activity)
    app.router.add_delete("/api/v1/agent/activity", clear_agent_activity)
    app.router.add_post("/api/v1/control/recording", set_recording)
    app.router.add_post("/api/v1/control/local-capture", set_local_capture)
    app.router.add_post("/api/v1/control/wireguard", set_wireguard)
    app.router.add_get("/api/v1/wireguard/config", get_wireguard_config)
    app.router.add_get("/api/v1/wireguard/keys/identity", get_wireguard_keys_identity_handler)
    app.router.add_post("/api/v1/wireguard/keys/export", export_wireguard_keys_handler)
    app.router.add_post("/api/v1/wireguard/keys/import", import_wireguard_keys_handler)
    app.router.add_post("/api/v1/control/cert-portal", set_cert_portal)
    app.router.add_get("/api/v1/cert/android-hash", get_android_cert_hash)
    app.router.add_post("/api/v1/cert/export", export_ca_bundle_handler)
    app.router.add_post("/api/v1/cert/import", import_ca_bundle_handler)
    app.router.add_post("/api/v1/control/clear", clear_session)
    app.router.add_get("/api/v1/ssl-rules", get_ssl_rules)
    app.router.add_put("/api/v1/ssl-rules", update_ssl_rules)
    app.router.add_post("/api/v1/ssl-rules/toggle-domain", toggle_ssl_domain)
    app.router.add_delete("/api/v1/ssl-rules/ephemeral", clear_ephemeral_ssl_rules)
    app.router.add_get("/api/v1/rewrite-rules", get_rewrite_rules)
    app.router.add_put("/api/v1/rewrite-rules", update_rewrite_rules)
    app.router.add_put("/api/v1/rewrite-rules/no-caching", update_no_caching)
    app.router.add_get("/api/v1/rewrite-rules/ephemeral", list_ephemeral_rewrite_rules)
    app.router.add_post("/api/v1/rewrite-rules/ephemeral", add_ephemeral_rewrite_rule)
    app.router.add_delete("/api/v1/rewrite-rules/ephemeral", clear_ephemeral_rewrite_rules)
    app.router.add_delete("/api/v1/rewrite-rules/ephemeral/{rule_id}", delete_ephemeral_rewrite_rule)
    app.router.add_get("/api/v1/breakpoints", get_breakpoints)
    app.router.add_put("/api/v1/breakpoints", update_breakpoints)
    app.router.add_get("/api/v1/breakpoints/paused", list_paused_breakpoints)
    app.router.add_get("/api/v1/breakpoints/paused/{flow_id}", get_paused_breakpoint)
    app.router.add_post("/api/v1/breakpoints/paused/{flow_id}/resolve", resolve_paused_breakpoint)
    app.router.add_post("/api/v1/breakpoints/resume-all", resume_all_breakpoints)
    app.router.add_post("/api/v1/compose", compose_request)
    app.router.add_get("/api/v1/proto-schemas", get_proto_schemas)
    app.router.add_post("/api/v1/proto-schemas", add_proto_schema)
    app.router.add_delete("/api/v1/proto-schemas/{schema_id}", delete_proto_schema)
    app.router.add_put("/api/v1/proto-schemas/mappings", update_proto_mappings)
    app.router.add_get("/api/v1/hooks", get_decrypt_hooks)
    app.router.add_put("/api/v1/hooks", update_decrypt_hooks)
    app.router.add_post("/api/v1/hooks/test", test_decrypt_hook)
    app.router.add_get("/api/v1/host-mapping", get_host_mapping)
    app.router.add_put("/api/v1/host-mapping", update_host_mapping)
    app.router.add_post("/api/v1/host-mapping/import-hosts", import_hosts_file)
    app.router.add_get("/api/v1/network-profile", get_network_profile)
    app.router.add_put("/api/v1/network-profile", update_network_profile)
    app.router.add_post("/api/v1/rules-bundle/export", export_rules_bundle_handler)
    app.router.add_post("/api/v1/rules-bundle/import", import_rules_bundle_handler)
    app.router.add_get("/api/v1/flows", list_flows)
    app.router.add_post("/api/v1/flows/query", list_flows)
    app.router.add_get("/api/v1/flows/facets", get_facets)
    app.router.add_get("/api/v1/sessions", list_sessions)
    app.router.add_post("/api/v1/sessions", create_session)
    app.router.add_patch("/api/v1/sessions/{session_id}", patch_session)
    app.router.add_delete("/api/v1/sessions/{session_id}", delete_session)
    app.router.add_get("/api/v1/sessions/{session_id}/export/har", export_har)
    app.router.add_post("/api/v1/sessions/{session_id}/export/har", export_har)
    app.router.add_post("/api/v1/sessions/import/har", import_har)
    app.router.add_post("/api/v1/storage/prune", prune_storage)
    app.router.add_put("/api/v1/storage/quotas", update_storage_quotas)
    app.router.add_get("/api/v1/flows/{flow_id}", get_flow_detail)
    app.router.add_get("/api/v1/flows/{flow_id}/debug-context", get_flow_debug_context)
    app.router.add_get("/api/v1/flows/{flow_id}/body/{side}", get_flow_body)
    app.router.add_get("/api/v1/flows/{flow_id}/attachments/{side}", get_flow_attachments)
    app.router.add_get("/api/v1/flows/{flow_id}/attachments/{side}/{attachment_id}", get_flow_attachment_content)
    app.router.add_get("/api/v1/flows/{flow_id}/events", get_flow_events)
    app.router.add_get("/api/v1/events/{event_id}/payload", get_event_payload)
    app.router.add_get("/api/v1/flows/{flow_id}/export/curl", export_curl)
    app.router.add_get("/api/v1/flows/{flow_id}/export/code", export_code)
    app.router.add_post("/api/v1/flows/{flow_id}/repeat", repeat_flow)
    app.router.add_post("/api/v1/flows/{flow_id}/ws/send", send_ws_frame)
    app.router.add_get("/api/v1/flows/{flow_id}/decode/protobuf/{side}", decode_protobuf)
    app.router.add_post("/api/v1/flows/{flow_id}/decode/hook/{side}", run_decrypt_hook_on_flow)
    app.router.add_get("/api/v1/ws", ws_endpoint)
