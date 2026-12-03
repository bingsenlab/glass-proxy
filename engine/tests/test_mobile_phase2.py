"""Phase 2 tests: WireGuard config generation, isolated cert portal, Android hash, iOS .mobileconfig, and client_ip filtering."""

from __future__ import annotations

import datetime
from pathlib import Path

import aiohttp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from glass_engine.onboarding import (
    CertPortalServer,
    build_ios_mobileconfig,
    compute_android_subject_hash_old,
)
from glass_engine.storage import BlobStore, StorageReader, StorageWriter
from glass_engine.wireguard import build_wireguard_client_conf, build_wireguard_mode_spec


def _generate_dummy_ca(pem_path: Path) -> None:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "GlassProxy Test CA")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    pem_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def test_wireguard_config_generation_and_spec(tmp_path: Path) -> None:
    conf_path = tmp_path / "wireguard.conf"
    spec = build_wireguard_mode_spec(conf_path, 51820)
    assert spec == f"wireguard:{conf_path}@0.0.0.0:51820"

    res1 = build_wireguard_client_conf(conf_path=conf_path, endpoint_ip="192.168.3.6", port=51820)
    assert conf_path.exists()
    assert "[Interface]" in res1["client_config"]
    assert "Endpoint = 192.168.3.6:51820" in res1["client_config"]
    assert "DNS = 10.0.0.53" in res1["client_config"]

    # Reusing existing conf_path produces identical persistent keys
    res2 = build_wireguard_client_conf(conf_path=conf_path, endpoint_ip="192.168.3.6", port=51820)
    assert res1["server_public_key"] == res2["server_public_key"]
    assert res1["client_public_key"] == res2["client_public_key"]

    # IPv6 endpoints must be bracketed per WireGuard client parser rules
    res_v6 = build_wireguard_client_conf(conf_path=conf_path, endpoint_ip="fd00::10", port=51820)
    assert res_v6["endpoint"] == "[fd00::10]:51820"
    assert "Endpoint = [fd00::10]:51820" in res_v6["client_config"]


@pytest.mark.asyncio
async def test_isolated_cert_portal_and_mobileconfig(tmp_path: Path) -> None:
    certs_dir = tmp_path / "certs"
    certs_dir.mkdir()
    pem_path = certs_dir / "mitmproxy-ca-cert.pem"
    _generate_dummy_ca(pem_path)

    android_hash = compute_android_subject_hash_old(pem_path)
    assert len(android_hash) == 8
    assert all(c in "0123456789abcdef" for c in android_hash)

    mc = build_ios_mobileconfig(pem_path)
    assert b"com.apple.security.root" in mc
    assert b"GlassProxy Root CA" in mc
    assert b"com.bingsenlab.glassproxy.profile." in mc
    assert b"com.bingsenlab.glassproxy.rootca." in mc
    assert b"<string>BingsenLab</string>" in mc

    portal = CertPortalServer(certs_dir=certs_dir, get_proxy_port=lambda: 8888)
    port = await portal.start(host="127.0.0.1", port=0)
    base = f"http://127.0.0.1:{port}"
    try:
        async with aiohttp.ClientSession() as client:
            async with client.get(f"{base}/") as resp:
                assert resp.status == 200
                text = await resp.text()
                assert "GlassProxy CA Setup" in text
                assert f"{android_hash}.0" in text

            async with client.get(f"{base}/glassproxy.mobileconfig") as resp:
                assert resp.status == 200
                assert "apple-aspen-config" in resp.headers.get("Content-Type", "")

            async with client.get(f"{base}/cert.cer") as resp:
                assert resp.status == 200
                assert b"BEGIN CERTIFICATE" in await resp.read()

            async with client.get(f"{base}/android-system-cert") as resp:
                assert resp.status == 200
                assert f"{android_hash}.0" in resp.headers.get("Content-Disposition", "")

            # Security isolation: control plane endpoints MUST NOT exist on the LAN cert portal
            async with client.get(f"{base}/api/v1/health") as resp:
                assert resp.status == 404
    finally:
        await portal.stop()


@pytest.mark.asyncio
async def test_client_ip_facet_and_filtering(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    sid = "sess-p2"
    await writer.create_session(sid, "P2")

    for idx, ip in enumerate(("127.0.0.1", "192.168.3.21", "10.0.0.1"), start=1):
        writer.enqueue_upsert_flow(
            {
                "seq_id": writer.alloc_seq_id(),
                "id": f"f-{idx}",
                "session_id": sid,
                "protocol": "https",
                "http_version": "HTTP/2.0",
                "method": "GET",
                "scheme": "https",
                "host": "api.mobile.dev",
                "port": 443,
                "path": f"/item/{idx}",
                "url": f"https://api.mobile.dev/item/{idx}",
                "status_code": 200,
                "reason": "OK",
                "state": "completed",
                "started_at_ms": 1_700_000_000_000 + idx,
                "client_ip": ip,
            }
        )
    await writer.flush()

    facets = reader.get_facets(sid)
    assert len(facets["clients"]) == 3
    by_exact = reader.query_flows(session_id=sid, client_ip="10.0.0.1")
    assert by_exact["total_matched"] == 1
    assert by_exact["items"][0]["client_ip"] == "10.0.0.1"

    by_syntax = reader.query_flows(session_id=sid, q="client:192.168.3.")
    assert by_syntax["total_matched"] == 1
    assert by_syntax["items"][0]["client_ip"] == "192.168.3.21"

    await writer.close()


@pytest.mark.asyncio
async def test_e2e_sidecar_wireguard_and_onboarding_portal(tmp_path: Path) -> None:
    """Real sidecar E2E test for http://glass.local interception, WireGuard hot-toggle, and cert portal."""
    import asyncio
    import json
    import sys

    # Include a space in the certs path to mirror macOS "~/Library/Application Support/..."
    app_dir = tmp_path / "Application Support" / "com.bingsenlab.glassproxy"
    token = "p2-e2e-token-abcdef012345"

    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "glass_engine",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    try:
        handshake = {
            "protocol_version": 1,
            "session_token": token,
            "data_dir": str(app_dir / "data"),
            "certs_dir": str(app_dir / "certs"),
            "proxy_host": "127.0.0.1",
            "proxy_port": 0,
        }
        proc.stdin.write((json.dumps(handshake) + "\n").encode("utf-8"))
        await proc.stdin.drain()

        ready_line = await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)
        ready = json.loads(ready_line.decode("utf-8"))
        assert ready["event"] == "ready", f"Unexpected ready payload: {ready}"

        control_base = f"http://127.0.0.1:{ready['control_port']}/api/v1"
        proxy_url = f"http://127.0.0.1:{ready['proxy_port']}"
        headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}

        async with aiohttp.ClientSession() as client:
            # 1. Proxy-intercepted http://glass.local onboarding page & .mobileconfig
            async with client.get("http://glass.local/", proxy=proxy_url) as resp:
                assert resp.status == 200
                html = await resp.text()
                assert "GlassProxy CA Setup" in html

            async with client.get("http://glass.local/glassproxy.mobileconfig", proxy=proxy_url) as resp:
                assert resp.status == 200
                assert "apple-aspen-config" in resp.headers.get("Content-Type", "")
                mc_bytes = await resp.read()
                assert b"com.apple.security.root" in mc_bytes

            # Onboarding traffic must not clutter the captured flows table
            await asyncio.sleep(0.1)
            async with client.get(f"{control_base}/flows", headers=headers) as resp:
                flows_data = await resp.json()
            assert flows_data["total_matched"] == 0

            # 2. Hot-toggle WireGuard ON (real mitmproxy_rs UDP listener) and fetch client config
            async with client.post(
                f"{control_base}/control/wireguard",
                json={"enabled": True, "port": 51829},
                headers=headers,
            ) as resp:
                assert resp.status == 200
                wg_state = await resp.json()
                assert wg_state["enabled"] is True
                assert wg_state["port"] == 51829

            async with client.get(
                f"{control_base}/wireguard/config?endpoint_ip=192.168.3.6",
                headers=headers,
            ) as resp:
                assert resp.status == 200
                wg_cfg = await resp.json()
                assert wg_cfg["enabled"] is True
                assert "Endpoint = 192.168.3.6:51829" in wg_cfg["client_config"]

            # Hot-toggle WireGuard OFF cleanly
            async with client.post(
                f"{control_base}/control/wireguard",
                json={"enabled": False},
                headers=headers,
            ) as resp:
                assert resp.status == 200
                assert (await resp.json())["enabled"] is False

            # 3. Isolated LAN cert portal start/stop + Android subject_hash_old endpoint
            async with client.post(
                f"{control_base}/control/cert-portal",
                json={"enabled": True},
                headers=headers,
            ) as resp:
                assert resp.status == 200
                portal_info = await resp.json()
                assert portal_info["enabled"] is True
                assert portal_info["port"] > 0

            async with client.get(f"http://127.0.0.1:{portal_info['port']}/") as resp:
                assert resp.status == 200
                assert "GlassProxy CA Setup" in await resp.text()

            async with client.get(f"http://127.0.0.1:{portal_info['port']}/api/v1/health") as resp:
                assert resp.status == 404

            async with client.post(
                f"{control_base}/control/cert-portal",
                json={"enabled": False},
                headers=headers,
            ) as resp:
                assert resp.status == 200
                assert (await resp.json())["enabled"] is False

            async with client.get(f"{control_base}/cert/android-hash", headers=headers) as resp:
                assert resp.status == 200
                ah = await resp.json()
                assert len(ah["hash"]) == 8
                assert ah["filename"] == f"{ah['hash']}.0"

        proc.stdin.close()
        assert await asyncio.wait_for(proc.wait(), timeout=5.0) == 0
    finally:
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
