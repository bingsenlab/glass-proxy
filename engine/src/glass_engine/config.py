"""Runtime configuration for GlassProxy capture engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

DEFAULT_ALLOWED_ORIGINS = [
    "http://localhost:1420",
    "http://127.0.0.1:1420",
    "tauri://localhost",
    "http://tauri.localhost",
    "https://tauri.localhost",
]

BLOB_THRESHOLD_DEFAULT = 262_144  # 256 KiB
FTS_BODY_CHAR_LIMIT = 65_536      # 64 KiB text cap per body side in FTS5
PREVIEW_CHAR_LIMIT = 4_096        # 4 KiB quick preview


def normalize_upstream_proxy(raw: str | None, *, local_proxy_port: int) -> str | None:
    if raw is None:
        return None
    val = raw.strip().rstrip("/")
    if not val:
        return None
    if "://" not in val:
        val = f"http://{val}"
    parsed = urlsplit(val)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(
            f"Unsupported upstream proxy scheme '{scheme}'. mitmproxy upstream mode supports http:// or https://."
        )
    if not parsed.hostname or not parsed.port:
        raise ValueError("Upstream proxy must include both host and port (e.g. http://127.0.0.1:6152).")
    host_low = parsed.hostname.lower()
    if local_proxy_port > 0 and host_low in ("127.0.0.1", "localhost", "::1") and parsed.port == local_proxy_port:
        raise ValueError(
            f"Upstream proxy cannot point to GlassProxy's own port ({local_proxy_port}); this would create a loop."
        )
    host_fmt = f"[{parsed.hostname}]" if ":" in parsed.hostname else parsed.hostname
    return f"{scheme}://{host_fmt}:{parsed.port}"


@dataclass(slots=True)
class EngineConfig:
    protocol_version: int = 1
    parent_pid: int | None = None
    session_token: str = ""
    host_token: str = ""
    cli_token: str = ""
    agent_access_mode: str = "debug"
    allow_cli_unredacted: bool = True
    data_dir: Path = field(default_factory=lambda: Path.cwd() / ".glass-proxy-dev" / "data")
    certs_dir: Path = field(default_factory=lambda: Path.cwd() / ".glass-proxy-dev" / "certs")
    proxy_guard_state_path: Path | None = None
    proxy_host: str = "127.0.0.1"
    proxy_port: int = 8888
    control_host: str = "127.0.0.1"
    control_port: int = 0
    upstream_proxy: str | None = None
    upstream_auth: str | None = None
    stream_large_bodies: str = "5m"
    blob_threshold_bytes: int = BLOB_THRESHOLD_DEFAULT
    max_sessions: int = 20
    max_storage_mb: int = 1024
    wireguard_enabled: bool = False
    wireguard_port: int = 51820
    allowed_origins: list[str] = field(default_factory=lambda: list(DEFAULT_ALLOWED_ORIGINS))
    enable_stdin_watchdog: bool = True

    @property
    def db_path(self) -> Path:
        return self.data_dir / "glass_proxy.db"

    @property
    def blobs_dir(self) -> Path:
        return self.data_dir / "blobs"

    @property
    def ssl_rules_path(self) -> Path:
        return self.data_dir / "ssl_rules.json"

    @property
    def rewrite_rules_path(self) -> Path:
        return self.data_dir / "rewrite_rules.json"

    @property
    def breakpoints_path(self) -> Path:
        return self.data_dir / "breakpoints.json"

    @property
    def proto_schemas_dir(self) -> Path:
        return self.data_dir / "proto_schemas"

    @property
    def hooks_path(self) -> Path:
        return self.data_dir / "decrypt_hooks.json"

    @property
    def host_mapping_path(self) -> Path:
        return self.data_dir / "host_mapping.json"

    @property
    def network_profile_path(self) -> Path:
        return self.data_dir / "network_profile.json"

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> EngineConfig:
        origins = raw.get("allowed_origins")
        proxy_port = int(raw.get("proxy_port", 8888))
        upstream_proxy = normalize_upstream_proxy(raw.get("upstream_proxy"), local_proxy_port=proxy_port)
        raw_auth = raw.get("upstream_auth")
        upstream_auth = str(raw_auth).strip() if raw_auth and str(raw_auth).strip() else None

        raw_guard_path = raw.get("proxy_guard_state_path")
        proxy_guard_state_path = Path(raw_guard_path) if raw_guard_path else None

        raw_parent_pid = raw.get("parent_pid")
        parent_pid = int(raw_parent_pid) if isinstance(raw_parent_pid, int) and not isinstance(raw_parent_pid, bool) and raw_parent_pid > 0 else None

        raw_wg_port = raw.get("wireguard_port", 51820)
        if isinstance(raw_wg_port, int) and not isinstance(raw_wg_port, bool) and 1 <= raw_wg_port <= 65535:
            wg_port = raw_wg_port
        else:
            wg_port = 51820

        raw_access_mode = str(raw.get("agent_access_mode", "debug")).strip().lower()
        agent_access_mode = raw_access_mode if raw_access_mode in ("off", "read", "debug") else "debug"
        allow_cli_unredacted = raw.get("allow_cli_unredacted", True) is not False

        return cls(
            protocol_version=int(raw.get("protocol_version", 1)),
            parent_pid=parent_pid,
            session_token=str(raw.get("session_token", "")),
            host_token=str(raw.get("host_token", "")),
            cli_token=str(raw.get("cli_token", "")),
            agent_access_mode=agent_access_mode,
            allow_cli_unredacted=allow_cli_unredacted,
            data_dir=Path(raw["data_dir"]) if raw.get("data_dir") else Path.cwd() / ".glass-proxy-dev" / "data",
            certs_dir=Path(raw["certs_dir"]) if raw.get("certs_dir") else Path.cwd() / ".glass-proxy-dev" / "certs",
            proxy_guard_state_path=proxy_guard_state_path,
            proxy_host=str(raw.get("proxy_host", "127.0.0.1")),
            proxy_port=proxy_port,
            control_host="127.0.0.1",  # Strictly loopback-only for control plane
            control_port=int(raw.get("control_port", 0)),
            upstream_proxy=upstream_proxy,
            upstream_auth=upstream_auth,
            stream_large_bodies=str(raw.get("stream_large_bodies", "5m")),
            blob_threshold_bytes=int(raw.get("blob_threshold_bytes", BLOB_THRESHOLD_DEFAULT)),
            max_sessions=max(1, min(int(raw.get("max_sessions", 20)), 500)),
            max_storage_mb=max(50, min(int(raw.get("max_storage_mb", 1024)), 51200)),
            wireguard_enabled=raw.get("wireguard_enabled", False) is True,
            wireguard_port=wg_port,
            allowed_origins=list(origins) if isinstance(origins, list) and origins else list(DEFAULT_ALLOWED_ORIGINS),
            enable_stdin_watchdog=bool(raw.get("enable_stdin_watchdog", True)),
        )
