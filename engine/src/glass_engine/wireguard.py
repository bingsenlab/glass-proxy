"""WireGuard server configuration management and client .conf generation for mobile capture."""

from __future__ import annotations

import json
import os
import tempfile
import textwrap
from pathlib import Path
from typing import Any

import mitmproxy_rs

DEFAULT_WIREGUARD_PORT = 51820


def ensure_wireguard_keys(conf_path: Path) -> dict[str, str]:
    """Ensure `<certs_dir>/wireguard.conf` exists with valid server_key and client_key."""
    if conf_path.exists():
        try:
            if os.name == "posix":
                os.chmod(conf_path, 0o600)
            data = json.loads(conf_path.read_text(encoding="utf-8"))
            if isinstance(data, dict) and data.get("server_key") and data.get("client_key"):
                # Validate keys via mitmproxy_rs
                _ = mitmproxy_rs.wireguard.pubkey(data["server_key"])
                _ = mitmproxy_rs.wireguard.pubkey(data["client_key"])
                return {"server_key": str(data["server_key"]), "client_key": str(data["client_key"])}
        except Exception:  # noqa: BLE001
            pass

    conf_path.parent.mkdir(parents=True, exist_ok=True)
    keys = {
        "server_key": mitmproxy_rs.wireguard.genkey(),
        "client_key": mitmproxy_rs.wireguard.genkey(),
    }
    content = json.dumps(keys, indent=2).encode("utf-8")
    # Create an exclusive 0600 temp file so stale permissive `.conf.tmp` files can never weaken key permissions
    fd, tmp_name = tempfile.mkstemp(prefix=".wireguard.", suffix=".tmp", dir=conf_path.parent)
    tmp = Path(tmp_name)
    try:
        if os.name == "posix":
            os.fchmod(fd, 0o600)
        try:
            view = memoryview(content)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError("Short write saving wireguard.conf")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
        os.replace(tmp, conf_path)
    except Exception:
        try:
            tmp.unlink(missing_ok=True)
        except OSError:
            pass
        raise
    return keys


def build_wireguard_mode_spec(conf_path: Path, port: int = DEFAULT_WIREGUARD_PORT) -> str:
    if not (1 <= port <= 65535):
        raise ValueError("WireGuard port must be between 1 and 65535")
    return f"wireguard:{conf_path}@0.0.0.0:{port}"


def build_wireguard_client_conf(
    *,
    conf_path: Path,
    endpoint_ip: str,
    port: int = DEFAULT_WIREGUARD_PORT,
    allowed_ips: str = "0.0.0.0/0",
) -> dict[str, Any]:
    """Render a standard WireGuard client .conf ready for QR scanning on iOS / Android."""
    endpoint = endpoint_ip.strip() or "127.0.0.1"
    endpoint_host = (
        f"[{endpoint}]"
        if ":" in endpoint and not (endpoint.startswith("[") and endpoint.endswith("]"))
        else endpoint
    )
    keys = ensure_wireguard_keys(conf_path)
    server_pubkey = mitmproxy_rs.wireguard.pubkey(keys["server_key"])
    client_pubkey = mitmproxy_rs.wireguard.pubkey(keys["client_key"])

    conf_text = textwrap.dedent(
        f"""
        [Interface]
        PrivateKey = {keys["client_key"]}
        Address = 10.0.0.1/32
        DNS = 10.0.0.53

        [Peer]
        PublicKey = {server_pubkey}
        AllowedIPs = {allowed_ips}
        Endpoint = {endpoint_host}:{port}
        PersistentKeepalive = 25
        """
    ).strip()

    return {
        "endpoint": f"{endpoint_host}:{port}",
        "port": port,
        "server_public_key": server_pubkey,
        "client_public_key": client_pubkey,
        "client_config": conf_text,
    }
