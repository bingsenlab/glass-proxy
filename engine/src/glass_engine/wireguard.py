"""WireGuard server configuration management, client .conf generation, and keypair backup/import."""

from __future__ import annotations

import json
import os
import tempfile
import textwrap
from pathlib import Path
from typing import Any

import mitmproxy_rs

DEFAULT_WIREGUARD_PORT = 51820
MAX_WIREGUARD_KEYS_BYTES = 64 * 1024  # 64 KiB cap for wireguard.conf JSON backups


class WireGuardKeysError(ValueError):
    """Typed validation or I/O error raised during WireGuard key export/import."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _write_wireguard_conf_atomic(conf_path: Path, keys: dict[str, str]) -> None:
    """Atomically write `{"server_key", "client_key"}` to `conf_path` with 0600 permissions."""
    conf_path.parent.mkdir(parents=True, exist_ok=True)
    payload = {"server_key": keys["server_key"], "client_key": keys["client_key"]}
    content = (json.dumps(payload, indent=2) + "\n").encode("utf-8")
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


def parse_and_validate_wireguard_keys(raw: bytes) -> dict[str, str]:
    """Parse and validate a WireGuard JSON keypair backup (`server_key` + `client_key`)."""
    if len(raw) > MAX_WIREGUARD_KEYS_BYTES:
        raise WireGuardKeysError(
            "file_too_large",
            f"WireGuard key file exceeds the {MAX_WIREGUARD_KEYS_BYTES // 1024} KiB size limit.",
        )
    if not raw or not raw.strip():
        raise WireGuardKeysError("invalid_format", "WireGuard key file is empty.")

    try:
        data = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise WireGuardKeysError(
            "invalid_format",
            "WireGuard key file must be a valid UTF-8 JSON file containing 'server_key' and 'client_key'.",
        ) from exc

    if not isinstance(data, dict):
        raise WireGuardKeysError("invalid_format", "WireGuard key file must contain a JSON object.")

    server_raw = data.get("server_key")
    client_raw = data.get("client_key")
    if not isinstance(server_raw, str) or not isinstance(client_raw, str):
        raise WireGuardKeysError(
            "invalid_keys",
            "WireGuard key file must include string fields 'server_key' and 'client_key'.",
        )

    server_key = server_raw.strip()
    client_key = client_raw.strip()
    if not server_key or not client_key:
        raise WireGuardKeysError("invalid_keys", "WireGuard 'server_key' and 'client_key' cannot be empty.")

    try:
        server_pub = str(mitmproxy_rs.wireguard.pubkey(server_key))
        client_pub = str(mitmproxy_rs.wireguard.pubkey(client_key))
    except Exception as exc:  # noqa: BLE001
        raise WireGuardKeysError(
            "invalid_keys",
            f"Invalid Curve25519 WireGuard private key material: {exc}",
        ) from exc

    if server_key == client_key or server_pub == client_pub:
        raise WireGuardKeysError(
            "invalid_keys",
            "WireGuard server_key and client_key must be distinct keypairs.",
        )

    return {
        "server_key": server_key,
        "client_key": client_key,
        "server_public_key": server_pub,
        "client_public_key": client_pub,
    }


def _load_or_init_wireguard_keys(conf_path: Path, *, allow_regenerate_invalid: bool) -> dict[str, str]:
    """Load existing `wireguard.conf` or generate a fresh keypair when absent.

    When `allow_regenerate_invalid=False` (used by identity/export/import inspection), an existing
    unreadable or corrupt file raises `WireGuardKeysError` instead of silently replacing keys.
    """
    if conf_path.exists() or conf_path.is_symlink():
        try:
            if os.name == "posix":
                os.chmod(conf_path, 0o600)
            parsed = parse_and_validate_wireguard_keys(conf_path.read_bytes())
            return {"server_key": parsed["server_key"], "client_key": parsed["client_key"]}
        except WireGuardKeysError:
            if not allow_regenerate_invalid:
                raise
        except OSError as exc:
            if not allow_regenerate_invalid:
                raise WireGuardKeysError(
                    "invalid_keys",
                    f"Failed to read existing wireguard.conf: {exc}",
                ) from exc

    keys = {
        "server_key": mitmproxy_rs.wireguard.genkey(),
        "client_key": mitmproxy_rs.wireguard.genkey(),
    }
    _write_wireguard_conf_atomic(conf_path, keys)
    return keys


def ensure_wireguard_keys(conf_path: Path) -> dict[str, str]:
    """Ensure `<certs_dir>/wireguard.conf` exists with valid server_key and client_key."""
    return _load_or_init_wireguard_keys(conf_path, allow_regenerate_invalid=True)


def ensure_wireguard_keys_strict(conf_path: Path) -> dict[str, str]:
    """Ensure `<certs_dir>/wireguard.conf` exists without overwriting a corrupt/unreadable file."""
    return _load_or_init_wireguard_keys(conf_path, allow_regenerate_invalid=False)


def read_wireguard_key_identity(conf_path: Path) -> dict[str, str]:
    """Return the active WireGuard server & client public keys (generating only if file is absent)."""
    keys = _load_or_init_wireguard_keys(conf_path, allow_regenerate_invalid=False)
    return {
        "server_public_key": str(mitmproxy_rs.wireguard.pubkey(keys["server_key"])),
        "client_public_key": str(mitmproxy_rs.wireguard.pubkey(keys["client_key"])),
    }


def build_wireguard_keys_export(
    conf_path: Path,
    *,
    expected_server_public_key: str | None = None,
    expected_client_public_key: str | None = None,
) -> tuple[bytes, str]:
    """Build a portable JSON backup of `<certs_dir>/wireguard.conf` and its suggested filename."""
    keys = _load_or_init_wireguard_keys(conf_path, allow_regenerate_invalid=False)
    server_pub = str(mitmproxy_rs.wireguard.pubkey(keys["server_key"]))
    client_pub = str(mitmproxy_rs.wireguard.pubkey(keys["client_key"]))

    if expected_server_public_key and server_pub != expected_server_public_key.strip():
        raise WireGuardKeysError(
            "key_mismatch",
            "Active WireGuard server key changed before export confirmation completed.",
        )
    if expected_client_public_key and client_pub != expected_client_public_key.strip():
        raise WireGuardKeysError(
            "key_mismatch",
            "Active WireGuard client key changed before export confirmation completed.",
        )

    export_doc = {
        "format": "glassproxy-wireguard-keys-v1",
        "server_key": keys["server_key"],
        "client_key": keys["client_key"],
        "server_public_key": server_pub,
        "client_public_key": client_pub,
    }
    raw_bytes = (json.dumps(export_doc, indent=2) + "\n").encode("utf-8")
    short_tag = "".join(ch for ch in server_pub if ch.isalnum())[:8].lower() or "keys"
    filename = f"glassproxy-wireguard-keys-{short_tag}.json"
    return raw_bytes, filename


def install_wireguard_keys(conf_path: Path, validated_keys: dict[str, str]) -> dict[str, str]:
    """Atomically install validated WireGuard keys into `<certs_dir>/wireguard.conf`."""
    _write_wireguard_conf_atomic(conf_path, validated_keys)
    return {
        "server_public_key": validated_keys["server_public_key"],
        "client_public_key": validated_keys["client_public_key"],
    }


def build_wireguard_mode_spec(conf_path: Path, port: int = DEFAULT_WIREGUARD_PORT) -> str:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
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
