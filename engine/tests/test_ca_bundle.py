"""Tests for desktop Root CA export (encrypted PKCS#12), validated import, rollback, crash recovery, and control API."""

from __future__ import annotations

import asyncio
import base64
import datetime
import json
import os
import stat
import tempfile
from pathlib import Path
from typing import Any

import aiohttp
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from mitmproxy import certs as mitm_certs

from glass_engine.ca_bundle import (
    MAX_CA_IMPORT_BYTES,
    CaBundleError,
    export_ca_bundle,
    get_active_ca_fingerprint,
    install_ca_bundle,
    parse_and_validate_ca_bundle,
    sync_derived_ca_files,
)
from glass_engine.config import EngineConfig
from glass_engine.control import ControlServer, WsHub
from glass_engine.onboarding import (
    CertPortalServer,
    build_ios_mobileconfig,
    compute_android_subject_hash_old,
    load_authoritative_public_cert_pem,
)
from glass_engine.runner import EngineRunner
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


def _generate_cert(
    *,
    key: Any | None = None,
    issuer_key: Any | None = None,
    issuer_name: x509.Name | None = None,
    cn: str = "Test GlassProxy CA",
    is_ca: bool = True,
    key_cert_sign: bool | None = True,
    eku: list[x509.ObjectIdentifier] | None = None,
    permitted_dns: list[str] | None = None,
    not_before_delta: datetime.timedelta = datetime.timedelta(days=-1),
    not_after_delta: datetime.timedelta = datetime.timedelta(days=365),
) -> tuple[Any, x509.Certificate]:
    if key is None:
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    signing_key = issuer_key or key
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    issuer = issuer_name or subject
    now = datetime.datetime.now(datetime.timezone.utc)
    builder = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now + not_before_delta)
        .not_valid_after(now + not_after_delta)
        .add_extension(x509.BasicConstraints(ca=is_ca, path_length=None), critical=True)
    )
    if key_cert_sign is not None:
        builder = builder.add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=not is_ca,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=key_cert_sign,
                crl_sign=is_ca,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
    if eku is not None:
        builder = builder.add_extension(x509.ExtendedKeyUsage(eku), critical=False)
    if permitted_dns is not None:
        builder = builder.add_extension(
            x509.NameConstraints(
                permitted_subtrees=[x509.DNSName(d) for d in permitted_dns],
                excluded_subtrees=None,
            ),
            critical=True,
        )
    if isinstance(signing_key, ed25519.Ed25519PrivateKey):
        cert = builder.sign(signing_key, algorithm=None)
    else:
        cert = builder.sign(signing_key, algorithm=hashes.SHA256())
    return key, cert


def _init_mitmproxy_store(certs_dir: Path, *, cn: str = "mitmproxy") -> str:
    mitm_certs.CertStore.create_store(certs_dir, "mitmproxy", 2048, organization=cn, cn=cn)
    cert = x509.load_pem_x509_certificate((certs_dir / "mitmproxy-ca-cert.pem").read_bytes())
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def test_export_and_import_p12_roundtrip_preserves_fingerprint_perms_and_wireguard(tmp_path: Path) -> None:
    src_dir = tmp_path / "mac-a"
    dst_dir = tmp_path / "mac-b"
    src_fp = _init_mitmproxy_store(src_dir, cn="MacA Root CA")
    dst_orig_fp = _init_mitmproxy_store(dst_dir, cn="MacB Original CA")
    assert src_fp != dst_orig_fp

    wg_path = dst_dir / "wireguard.conf"
    wg_content = b"server_key = keep-me-intact\n"
    wg_path.write_bytes(wg_content)

    p12_bytes, suggested_name = export_ca_bundle(src_dir, "sync-pass-1234")
    assert suggested_name == f"glassproxy-ca-{src_fp[:8].lower()}.p12"

    bundle = parse_and_validate_ca_bundle(p12_bytes, filename=suggested_name, password="sync-pass-1234")
    assert bundle.fingerprint_sha256 == src_fp

    reloaded = False

    def _on_reload() -> None:
        nonlocal reloaded
        reloaded = True

    result = install_ca_bundle(dst_dir, bundle, on_after_replace=_on_reload)
    assert reloaded is True
    assert result["imported"] is True
    assert result["fingerprint_sha256"] == src_fp

    # No stray backup or temp files left behind
    stray = [p.name for p in dst_dir.iterdir() if p.name.endswith((".bak", ".tmp"))]
    assert stray == []

    # Unrelated WireGuard state must survive CA import untouched
    assert wg_path.read_bytes() == wg_content

    # File permissions on POSIX: private bundles 0600, public certs 0644
    if os.name == "posix":
        for secret in ("mitmproxy-ca.pem", "mitmproxy-ca.p12"):
            mode = stat.S_IMODE((dst_dir / secret).stat().st_mode)
            assert mode == 0o600, f"{secret} expected 0600, got {oct(mode)}"
        for pub in ("mitmproxy-ca-cert.pem", "mitmproxy-ca-cert.cer", "mitmproxy-ca-cert.p12"):
            mode = stat.S_IMODE((dst_dir / pub).stat().st_mode)
            assert mode == 0o644, f"{pub} expected 0644, got {oct(mode)}"

    # Imported store loads cleanly in mitmproxy and produces identical mobile onboarding artifacts
    store = mitm_certs.CertStore.from_store(dst_dir, "mitmproxy", 2048)
    assert store.default_ca._cert.fingerprint(hashes.SHA256()).hex().upper() == src_fp
    leaf_entry = store.get_cert("api.example.com", [])
    assert leaf_entry.cert.cn == "api.example.com"

    assert compute_android_subject_hash_old(src_dir / "mitmproxy-ca-cert.pem") == compute_android_subject_hash_old(
        dst_dir / "mitmproxy-ca-cert.pem"
    )
    assert build_ios_mobileconfig(src_dir / "mitmproxy-ca-cert.pem") == build_ios_mobileconfig(
        dst_dir / "mitmproxy-ca-cert.pem"
    )


def test_import_formats_unencrypted_pem_encrypted_pem_unencrypted_p12_and_ecdsa(tmp_path: Path) -> None:
    src_dir = tmp_path / "src"
    src_fp = _init_mitmproxy_store(src_dir, cn="Format Test CA")

    # 1. Unencrypted mitmproxy-ca.pem (with no password AND even if stray password supplied)
    ca_pem = (src_dir / "mitmproxy-ca.pem").read_bytes()
    b1 = parse_and_validate_ca_bundle(ca_pem, filename="mitmproxy-ca.pem", password=None)
    b1_stray = parse_and_validate_ca_bundle(ca_pem, filename="mitmproxy-ca.pem", password="unused-password")
    assert b1.fingerprint_sha256 == src_fp
    assert b1_stray.fingerprint_sha256 == src_fp

    # 2. Unencrypted mitmproxy-ca.p12
    ca_p12 = (src_dir / "mitmproxy-ca.p12").read_bytes()
    b2 = parse_and_validate_ca_bundle(ca_p12, filename="mitmproxy-ca.p12", password=None)
    assert b2.fingerprint_sha256 == src_fp

    # 3. Encrypted PEM (PKCS#8 BestAvailableEncryption)
    enc_key, enc_cert = _generate_cert(cn="Encrypted PEM CA")
    enc_pem = enc_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pem-secret"),
    ) + enc_cert.public_bytes(serialization.Encoding.PEM)
    b3 = parse_and_validate_ca_bundle(enc_pem, filename="enc-ca.pem", password="pem-secret")
    assert b3.fingerprint_sha256 == enc_cert.fingerprint(hashes.SHA256()).hex().upper()

    # 4. ECDSA P-256 CA in PKCS#12
    ec_key = ec.generate_private_key(ec.SECP256R1())
    _, ec_cert = _generate_cert(key=ec_key, cn="ECDSA Root CA")
    ec_p12 = pkcs12.serialize_key_and_certificates(
        name=b"ec-ca",
        key=ec_key,
        cert=ec_cert,
        cas=None,
        encryption_algorithm=serialization.BestAvailableEncryption(b"ec-pass"),
    )
    b4 = parse_and_validate_ca_bundle(ec_p12, filename="ec-ca.p12", password="ec-pass")
    ec_dest = tmp_path / "ec-dest"
    install_ca_bundle(ec_dest, b4)
    ec_store = mitm_certs.CertStore.from_store(ec_dest, "mitmproxy", 2048)
    assert ec_store.get_cert("ec.example.com", []).cert.cn == "ec.example.com"

    # 5. NameConstraints-restricted internal Root CA (permitted only for test.internal)
    nc_key, nc_cert = _generate_cert(
        cn="Internal Constrained CA",
        permitted_dns=["test.internal"],
    )
    nc_pem = nc_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + nc_cert.public_bytes(serialization.Encoding.PEM)
    b5 = parse_and_validate_ca_bundle(nc_pem, filename="internal-ca.pem")
    assert b5.fingerprint_sha256 == nc_cert.fingerprint(hashes.SHA256()).hex().upper()


def test_export_and_import_validation_errors(tmp_path: Path) -> None:
    # Missing CA on export
    with pytest.raises(CaBundleError) as exc_info:
        export_ca_bundle(tmp_path / "empty", "valid-pass")
    assert exc_info.value.code == "missing_ca"

    src_dir = tmp_path / "src"
    _init_mitmproxy_store(src_dir)

    # Export password policy (including embedded NUL rejection without leaking secret)
    for bad_pw in ("", "123", "    ", "x" * 257, "secret\x00nul"):
        with pytest.raises(CaBundleError) as exc_info:
            export_ca_bundle(src_dir, bad_pw)
        assert exc_info.value.code == "invalid_password"
        assert "secret" not in exc_info.value.message

    p12_bytes, _ = export_ca_bundle(src_dir, "correct-pw")

    # Import password containing NUL must be rejected BEFORE cryptography's PKCS#12 loader (no panic/leak)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(p12_bytes, password="leaked\x00pw")
    assert exc_info.value.code == "invalid_password"
    assert "leaked" not in exc_info.value.message

    # Public-only PEM
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle((src_dir / "mitmproxy-ca-cert.pem").read_bytes())
    assert exc_info.value.code == "missing_private_key"

    # Public-only DER (.cer)
    pub_cert = x509.load_pem_x509_certificate((src_dir / "mitmproxy-ca-cert.pem").read_bytes())
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(pub_cert.public_bytes(serialization.Encoding.DER))
    assert exc_info.value.code == "missing_private_key"

    # Public-only PKCS#12
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle((src_dir / "mitmproxy-ca-cert.p12").read_bytes())
    assert exc_info.value.code == "missing_private_key"

    # Private-key-only PEM (no cert)
    k_only = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    k_only_pem = k_only.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    )
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(k_only_pem)
    assert exc_info.value.code == "missing_certificate"

    # Encrypted PKCS#12 without password -> password_required
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(p12_bytes, password=None)
    assert exc_info.value.code == "password_required"

    # Encrypted PKCS#12 wrong password -> invalid_password
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(p12_bytes, password="wrong-password")
    assert exc_info.value.code == "invalid_password"

    # Encrypted PEM missing / wrong password
    ek, ec_cert = _generate_cert(cn="Enc PEM")
    enc_pem = ek.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.BestAvailableEncryption(b"pem-pw"),
    ) + ec_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(enc_pem, password=None)
    assert exc_info.value.code == "password_required"
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(enc_pem, password="wrong")
    assert exc_info.value.code == "invalid_password"

    # Key / cert mismatch
    other_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    mismatch_pem = other_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + ec_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(mismatch_pem)
    assert exc_info.value.code == "key_cert_mismatch"

    # Non-CA leaf certificate
    leaf_key, leaf_cert = _generate_cert(cn="leaf.example.com", is_ca=False, key_cert_sign=False)
    leaf_pem = leaf_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + leaf_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(leaf_pem)
    assert exc_info.value.code == "not_ca_cert"

    # CA missing keyCertSign bit
    no_sign_key, no_sign_cert = _generate_cert(cn="NoSign CA", is_ca=True, key_cert_sign=False)
    no_sign_pem = no_sign_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + no_sign_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(no_sign_pem)
    assert exc_info.value.code == "not_ca_cert"

    # Intermediate CA (not self-signed Root CA) rejected cleanly with not_root_ca
    root_key, root_cert = _generate_cert(cn="Corp Root CA")
    inter_key, inter_cert = _generate_cert(
        issuer_key=root_key,
        issuer_name=root_cert.subject,
        cn="Corp Intermediate CA",
    )
    inter_p12 = pkcs12.serialize_key_and_certificates(
        name=b"inter-ca",
        key=inter_key,
        cert=inter_cert,
        cas=[root_cert],
        encryption_algorithm=serialization.BestAvailableEncryption(b"chain-pass"),
    )
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(inter_p12, filename="chain.p12", password="chain-pass")
    assert exc_info.value.code == "not_root_ca"

    # Weak 1024-bit RSA CA rejected by runtime OpenSSL TLS server-context check (ee key too small)
    weak_key = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    _, weak_cert = _generate_cert(key=weak_key, cn="Weak 1024 RSA CA")
    weak_pem = weak_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + weak_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(weak_pem)
    assert exc_info.value.code == "mitmproxy_incompatible"

    # Code-signing-only EKU CA rejected by OpenSSL sslserver purpose verification
    cs_key, cs_cert = _generate_cert(
        cn="CodeSigning Only CA",
        eku=[ExtendedKeyUsageOID.CODE_SIGNING],
    )
    cs_pem = cs_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + cs_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(cs_pem)
    assert exc_info.value.code == "mitmproxy_incompatible"

    # Expired CA
    exp_key, exp_cert = _generate_cert(
        cn="Expired CA",
        not_before_delta=datetime.timedelta(days=-30),
        not_after_delta=datetime.timedelta(days=-1),
    )
    exp_pem = exp_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + exp_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(exp_pem)
    assert exc_info.value.code == "cert_expired"

    # Not-yet-valid CA
    fut_key, fut_cert = _generate_cert(
        cn="Future CA",
        not_before_delta=datetime.timedelta(days=2),
        not_after_delta=datetime.timedelta(days=365),
    )
    fut_pem = fut_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.TraditionalOpenSSL,
        serialization.NoEncryption(),
    ) + fut_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(fut_pem)
    assert exc_info.value.code == "cert_not_yet_valid"

    # Unsupported Ed25519 key
    ed_key = ed25519.Ed25519PrivateKey.generate()
    _, ed_cert = _generate_cert(key=ed_key, cn="Ed25519 CA")
    ed_pem = ed_key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ) + ed_cert.public_bytes(serialization.Encoding.PEM)
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(ed_pem)
    assert exc_info.value.code == "unsupported_key"

    # Oversized payload
    with pytest.raises(CaBundleError) as exc_info:
        parse_and_validate_ca_bundle(b"x" * (MAX_CA_IMPORT_BYTES + 1))
    assert exc_info.value.code == "file_too_large"

    # Non-TLS ECDSA curves (secp256k1 / secp224r1) fail real in-memory TLS handshake negotiation
    for bad_curve in (ec.SECP256K1(), ec.SECP224R1()):
        bad_ec_key = ec.generate_private_key(bad_curve)
        _, bad_ec_cert = _generate_cert(key=bad_ec_key, cn=f"Unsupported {bad_curve.name} CA")
        bad_ec_pem = bad_ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ) + bad_ec_cert.public_bytes(serialization.Encoding.PEM)
        with pytest.raises(CaBundleError) as exc_info:
            parse_and_validate_ca_bundle(bad_ec_pem)
        assert exc_info.value.code == "mitmproxy_incompatible"

    # Truncated/corrupted PKCS#12 container must fail as invalid_format (not infinite password loop)
    truncated_p12 = p12_bytes[: len(p12_bytes) // 2]
    for pw_attempt in (None, "correct-pw"):
        with pytest.raises(CaBundleError) as exc_info:
            parse_and_validate_ca_bundle(truncated_p12, filename="broken.p12", password=pw_attempt)
        assert exc_info.value.code == "invalid_format"

    # get_active_ca_fingerprint distinguishes missing (None) vs unreadable/corrupt (CaBundleError)
    empty_dir = tmp_path / "no-ca-yet"
    empty_dir.mkdir()
    assert get_active_ca_fingerprint(empty_dir) is None
    (empty_dir / "mitmproxy-ca.pem").write_bytes(b"corrupted-not-a-pem")
    with pytest.raises(CaBundleError) as exc_info:
        get_active_ca_fingerprint(empty_dir)
    assert exc_info.value.code == "invalid_format"


def test_sync_derived_ca_files_repairs_interrupted_multi_file_replacement(tmp_path: Path) -> None:
    dir_old = tmp_path / "old"
    dir_new = tmp_path / "new"
    old_fp = _init_mitmproxy_store(dir_old, cn="Old CA")
    new_fp = _init_mitmproxy_store(dir_new, cn="New CA")
    assert old_fp != new_fp

    # Simulate crash right after replacing authoritative mitmproxy-ca.pem:
    # derived files still hold Old CA (or are missing), and orphan .tmp/.bak files remain.
    (dir_old / "mitmproxy-ca.pem").write_bytes((dir_new / "mitmproxy-ca.pem").read_bytes())
    (dir_old / "mitmproxy-ca-cert.cer").unlink()
    orphan_tmp = dir_old / ".glass-ca-tx-deadbeef01234567-mitmproxy-ca.pem.tmp"
    orphan_bak = dir_old / ".glass-ca-tx-deadbeef01234567-mitmproxy-ca.pem.bak"
    wg_keep = dir_old / "wireguard.conf"
    orphan_tmp.write_bytes(b"stale-key-tmp")
    orphan_bak.write_bytes(b"stale-key-bak")
    wg_keep.write_bytes(b"keep-wg")

    assert sync_derived_ca_files(dir_old) is True
    # Orphaned private-key transaction files scrubbed; unrelated files kept
    assert not orphan_tmp.exists()
    assert not orphan_bak.exists()
    assert wg_keep.read_bytes() == b"keep-wg"
    # Second call is a no-op once converged
    assert sync_derived_ca_files(dir_old) is False

    repaired_cert = x509.load_pem_x509_certificate((dir_old / "mitmproxy-ca-cert.pem").read_bytes())
    assert repaired_cert.fingerprint(hashes.SHA256()).hex().upper() == new_fp
    assert (dir_old / "mitmproxy-ca-cert.cer").read_bytes() == (dir_old / "mitmproxy-ca-cert.pem").read_bytes()

    p12_key, p12_cert, _ = pkcs12.load_key_and_certificates((dir_old / "mitmproxy-ca.p12").read_bytes(), None)
    assert p12_key is not None and p12_cert is not None
    assert p12_cert.fingerprint(hashes.SHA256()).hex().upper() == new_fp

    pub_key, pub_cert, pub_extra = pkcs12.load_key_and_certificates(
        (dir_old / "mitmproxy-ca-cert.p12").read_bytes(), None
    )
    pub_certs = ([pub_cert] if pub_cert is not None else []) + list(pub_extra or [])
    assert pub_key is None and len(pub_certs) == 1
    assert pub_certs[0].fingerprint(hashes.SHA256()).hex().upper() == new_fp

    if os.name == "posix":
        assert stat.S_IMODE((dir_old / "mitmproxy-ca.p12").stat().st_mode) == 0o600


@pytest.mark.asyncio
async def test_readonly_certs_dir_with_missing_optional_p12_does_not_block_engine_startup(
    tmp_path: Path,
) -> None:
    if os.name != "posix" or os.geteuid() == 0:
        pytest.skip("POSIX non-root permission test")

    certs_dir = tmp_path / "ro-certs"
    _init_mitmproxy_store(certs_dir, cn="ReadOnly CA")
    (certs_dir / "mitmproxy-ca-cert.p12").unlink()
    os.chmod(certs_dir, 0o500)

    cfg = EngineConfig(
        session_token="ro-test-token",
        host_token="ro-host-token",
        data_dir=tmp_path / "data",
        certs_dir=certs_dir,
        proxy_port=0,
        control_port=0,
        enable_stdin_watchdog=False,
    )
    runner = EngineRunner(cfg)
    ready_event = asyncio.Event()
    ready_payload: dict[str, Any] = {}

    def _on_ready(payload: dict[str, Any]) -> None:
        ready_payload.update(payload)
        ready_event.set()

    task = asyncio.create_task(runner.run(on_ready=_on_ready))
    try:
        await asyncio.wait_for(ready_event.wait(), timeout=10.0)
        assert ready_payload["event"] == "ready"
        assert ready_payload["control_port"] > 0
    finally:
        runner.request_shutdown()
        await asyncio.wait_for(task, timeout=10.0)
        os.chmod(certs_dir, 0o700)


def test_install_ca_bundle_rolls_back_via_rename_and_surfaces_incomplete_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dir_a = tmp_path / "ca-a"
    dir_b = tmp_path / "ca-b"
    _init_mitmproxy_store(dir_a, cn="Original CA")
    _init_mitmproxy_store(dir_b, cn="Replacement CA")

    tracked = (
        "mitmproxy-ca.pem",
        "mitmproxy-ca.p12",
        "mitmproxy-ca-cert.pem",
        "mitmproxy-ca-cert.cer",
        "mitmproxy-ca-cert.p12",
    )
    original_snapshots = {name: (dir_a / name).read_bytes() for name in tracked}
    replacement_bundle = parse_and_validate_ca_bundle((dir_b / "mitmproxy-ca.pem").read_bytes())

    # 1. Rollback succeeds via zero-block rename even when reload fails
    calls = 0

    def _fail_first_reload() -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise RuntimeError("simulated tlsconfig reload crash")

    with pytest.raises(RuntimeError, match="simulated tlsconfig reload crash"):
        install_ca_bundle(dir_a, replacement_bundle, on_after_replace=_fail_first_reload)

    assert calls == 2
    for name, expected_bytes in original_snapshots.items():
        assert (dir_a / name).read_bytes() == expected_bytes
    assert [p.name for p in dir_a.iterdir() if p.name.endswith((".bak", ".tmp"))] == []

    # 2. Incomplete rollback must NEVER be silently swallowed AND must preserve .bak of failed file
    real_replace = os.replace
    real_link = os.link

    def _no_hardlinks(_src: Any, _dst: Any) -> None:
        raise OSError("hardlinks unsupported")

    # Also exercise non-hardlink backup path: live mitmproxy-ca.pem must NEVER be moved aside
    monkeypatch.setattr(os, "link", _no_hardlinks)

    replace_count = 0

    def _fail_swap_and_rollback(src: Any, dst: Any) -> None:
        nonlocal replace_count
        # Allow tx metadata writes & preserved backup renames; intercept live swaps & rollback
        dst_name = Path(dst).name
        if dst_name.endswith(".bak") or dst_name == ".glass-ca-tx.json":
            real_replace(src, dst)
            return
        replace_count += 1
        if replace_count == 2:
            raise OSError("simulated mid-swap I/O failure")
        if replace_count == 3:
            raise OSError("simulated rollback failure")
        real_replace(src, dst)

    monkeypatch.setattr(os, "replace", _fail_swap_and_rollback)
    with pytest.raises(RuntimeError, match="incomplete CA rollback"):
        install_ca_bundle(dir_a, replacement_bundle)

    # Restore real syscalls before simulating next startup boot recovery
    monkeypatch.setattr(os, "replace", real_replace)
    monkeypatch.setattr(os, "link", real_link)

    # Backup of original mitmproxy-ca.pem must be preserved under `.glass-ca-preserved-*`
    preserved_baks = list(dir_a.glob(".glass-ca-preserved-*-mitmproxy-ca.pem.bak"))
    assert len(preserved_baks) == 1
    assert preserved_baks[0].read_bytes() == original_snapshots["mitmproxy-ca.pem"]
    tx_state_path = dir_a / ".glass-ca-tx.json"
    assert tx_state_path.exists()
    tx_state = json.loads(tx_state_path.read_text(encoding="utf-8"))
    assert tx_state["status"] == "rollback_failed"

    # Next-boot startup sync MUST NOT delete the preserved rollback-failed backup or tx marker!
    sync_derived_ca_files(dir_a)
    assert preserved_baks[0].exists()
    assert preserved_baks[0].read_bytes() == original_snapshots["mitmproxy-ca.pem"]
    assert tx_state_path.exists()


def test_sync_derived_ca_files_preserves_user_backups_and_interrupted_tx_backups(tmp_path: Path) -> None:
    certs_dir = tmp_path / "certs"
    _init_mitmproxy_store(certs_dir, cn="Active CA")

    # User-created backup files must NEVER be deleted by startup cleanup
    user_bak_1 = certs_dir / ".mitmproxy-ca-manual.bak"
    user_bak_2 = certs_dir / ".mitmproxy-ca-cert.pem.bak"
    user_bak_1.write_bytes(b"user-manual-backup-1")
    user_bak_2.write_bytes(b"user-manual-backup-2")

    # Orphaned GlassProxy transient files from an aborted pre-replace transaction SHOULD be cleaned
    orphan_tmp = certs_dir / ".glass-ca-tx-0123456789abcdef-mitmproxy-ca.pem.tmp"
    orphan_bak = certs_dir / ".glass-ca-tx-0123456789abcdef-mitmproxy-ca.pem.bak"
    orphan_tmp.write_bytes(b"orphan-tmp")
    orphan_bak.write_bytes(b"orphan-bak")

    # Interrupted `replacing` tx backup (e.g., disk went read-only before rollback_failed could be written)
    # MUST be preserved even without renaming to `.glass-ca-preserved-*`
    interrupted_tx_id = "fedcba9876543210"
    interrupted_bak = certs_dir / f".glass-ca-tx-{interrupted_tx_id}-mitmproxy-ca.pem.bak"
    interrupted_tmp = certs_dir / f".glass-ca-tx-{interrupted_tx_id}-mitmproxy-ca.pem.tmp"
    interrupted_bak.write_bytes(b"previous-ca-key-backup")
    interrupted_tmp.write_bytes(b"incomplete-new-ca-tmp")
    (certs_dir / ".glass-ca-tx.json").write_text(
        json.dumps({"tx_id": interrupted_tx_id, "status": "replacing", "preserved_tx_ids": []}),
        encoding="utf-8",
    )

    assert sync_derived_ca_files(certs_dir) is True

    # User backups preserved
    assert user_bak_1.exists() and user_bak_1.read_bytes() == b"user-manual-backup-1"
    assert user_bak_2.exists() and user_bak_2.read_bytes() == b"user-manual-backup-2"
    # Unprotected orphans cleaned
    assert not orphan_tmp.exists()
    assert not orphan_bak.exists()
    # Interrupted `replacing` tx `.tmp` cleaned, `.bak` and tx marker strictly preserved!
    assert not interrupted_tmp.exists()
    assert interrupted_bak.exists() and interrupted_bak.read_bytes() == b"previous-ca-key-backup"
    assert (certs_dir / ".glass-ca-tx.json").exists()


def test_parse_and_validate_ca_bundle_never_writes_temp_files(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    certs_dir = tmp_path / "certs"
    fp = _init_mitmproxy_store(certs_dir, cn="InMemory Only CA")
    p12_bytes, _ = export_ca_bundle(certs_dir, "mem-only-pass")
    pem_bytes = (certs_dir / "mitmproxy-ca.pem").read_bytes()

    def _forbid_tempfile(*_args: Any, **_kwargs: Any) -> Any:
        raise AssertionError("parse_and_validate_ca_bundle must not create temporary files on disk")

    monkeypatch.setattr(tempfile, "mkstemp", _forbid_tempfile)
    monkeypatch.setattr(tempfile, "NamedTemporaryFile", _forbid_tempfile)
    monkeypatch.setattr(tempfile, "mkdtemp", _forbid_tempfile)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", _forbid_tempfile)

    b_p12 = parse_and_validate_ca_bundle(p12_bytes, filename="backup.p12", password="mem-only-pass")
    b_pem = parse_and_validate_ca_bundle(pem_bytes, filename="mitmproxy-ca.pem")
    assert b_p12.fingerprint_sha256 == fp
    assert b_pem.fingerprint_sha256 == fp


@pytest.mark.asyncio
async def test_onboarding_and_cert_portal_serve_authoritative_public_cert_when_derived_pem_is_stale(
    tmp_path: Path,
) -> None:
    dir_old = tmp_path / "old"
    dir_new = tmp_path / "new"
    old_fp = _init_mitmproxy_store(dir_old, cn="Stale Old CA")
    new_fp = _init_mitmproxy_store(dir_new, cn="Authoritative New CA")
    assert old_fp != new_fp

    # Simulate read-only/interrupted state: authoritative mitmproxy-ca.pem has NEW CA,
    # while derived mitmproxy-ca-cert.pem & .cer still hold STALE OLD CA.
    certs_dir = tmp_path / "mixed"
    certs_dir.mkdir()
    (certs_dir / "mitmproxy-ca.pem").write_bytes((dir_new / "mitmproxy-ca.pem").read_bytes())
    (certs_dir / "mitmproxy-ca-cert.pem").write_bytes((dir_old / "mitmproxy-ca-cert.pem").read_bytes())
    (certs_dir / "mitmproxy-ca-cert.cer").write_bytes((dir_old / "mitmproxy-ca-cert.cer").read_bytes())

    pub_pem = load_authoritative_public_cert_pem(certs_dir)
    assert pub_pem is not None
    assert b"PRIVATE KEY" not in pub_pem
    loaded = x509.load_pem_x509_certificate(pub_pem)
    assert loaded.fingerprint(hashes.SHA256()).hex().upper() == new_fp

    new_android_hash = compute_android_subject_hash_old(dir_new / "mitmproxy-ca-cert.pem")
    old_android_hash = compute_android_subject_hash_old(dir_old / "mitmproxy-ca-cert.pem")
    assert new_android_hash != old_android_hash

    runner = EngineRunner(
        EngineConfig(
            session_token="t",
            host_token="h",
            data_dir=tmp_path / "data",
            certs_dir=certs_dir,
            control_port=0,
        )
    )
    assert runner.get_android_cert_hash()["hash"] == new_android_hash

    portal = CertPortalServer(certs_dir=certs_dir, get_proxy_port=lambda: 8888)
    port = await portal.start(host="127.0.0.1", port=0)
    try:
        async with aiohttp.ClientSession() as client:
            for endpoint in ("/cert.pem", "/cert.cer", "/android-system-cert"):
                async with client.get(f"http://127.0.0.1:{port}{endpoint}") as resp:
                    assert resp.status == 200
                    body = await resp.read()
                    assert b"PRIVATE KEY" not in body
                    cert = x509.load_pem_x509_certificate(body)
                    assert cert.fingerprint(hashes.SHA256()).hex().upper() == new_fp

            async with client.get(f"http://127.0.0.1:{port}/glassproxy.mobileconfig") as resp:
                assert resp.status == 200
                plist_bytes = await resp.read()
                assert b"PRIVATE KEY" not in plist_bytes
                new_der_b64 = base64.b64encode(
                    loaded.public_bytes(serialization.Encoding.DER)
                )
                assert new_der_b64 in plist_bytes
    finally:
        await portal.stop()


class _FakeTlsConfigAddon:
    def __init__(self, certs_dir: Path) -> None:
        self.certs_dir = certs_dir
        self.configure_calls: list[set[str]] = []
        self.certstore = mitm_certs.CertStore.from_store(certs_dir, "mitmproxy", 2048)

    def configure(self, updated: set[str]) -> None:
        self.configure_calls.append(set(updated))
        if "confdir" in updated:
            self.certstore = mitm_certs.CertStore.from_store(self.certs_dir, "mitmproxy", 2048)


class _FakeAddons:
    def __init__(self, tlsconfig: _FakeTlsConfigAddon) -> None:
        self._tlsconfig = tlsconfig

    def get(self, name: str) -> Any:
        return self._tlsconfig if name == "tlsconfig" else None


class _FakeMaster:
    def __init__(self, tlsconfig: _FakeTlsConfigAddon) -> None:
        self.addons = _FakeAddons(tlsconfig)


@pytest.mark.asyncio
async def test_http_api_export_import_host_guard_dry_run_hot_reload_and_ws_broadcast(tmp_path: Path) -> None:
    token = "test-ca-token-123456"
    host_token = "host-only-secret-token-abcdef"
    src_certs = tmp_path / "src-certs"
    dst_certs = tmp_path / "dst-certs"
    src_fp = _init_mitmproxy_store(src_certs, cn="Source Mac CA")
    dst_fp = _init_mitmproxy_store(dst_certs, cn="Target Mac CA")
    assert src_fp != dst_fp

    src_cfg = EngineConfig(
        session_token=token,
        host_token=host_token,
        data_dir=tmp_path / "src-data",
        certs_dir=src_certs,
        control_port=0,
    )
    dst_cfg = EngineConfig(
        session_token=token,
        host_token=host_token,
        data_dir=tmp_path / "dst-data",
        certs_dir=dst_certs,
        control_port=0,
    )

    src_runner = EngineRunner(src_cfg)
    dst_runner = EngineRunner(dst_cfg)
    fake_tls = _FakeTlsConfigAddon(dst_certs)
    original_store = fake_tls.certstore
    dst_runner._master = _FakeMaster(fake_tls)  # type: ignore[assignment]

    async def _start_control(runner: EngineRunner, cfg: EngineConfig) -> tuple[ControlServer, int]:
        blob_store = BlobStore(cfg.blobs_dir)
        writer = StorageWriter(cfg.db_path, blob_store)
        await writer.create_session(runner.session_id, "Default")
        reader = StorageReader(cfg.db_path, blob_store)
        ws_hub = WsHub(
            session_token=token,
            get_state=lambda: {"session_id": runner.session_id, "recording": runner.recording},
        )
        server = ControlServer(
            config=cfg,
            controller=runner,
            writer=writer,
            reader=reader,
            ws_hub=ws_hub,
        )
        port = await server.start()
        return server, port

    src_server, src_port = await _start_control(src_runner, src_cfg)
    dst_server, dst_port = await _start_control(dst_runner, dst_cfg)
    headers = {"Authorization": f"Bearer {token}"}
    host_headers = {
        "Authorization": f"Bearer {token}",
        "X-Glass-Host-Token": host_token,
    }

    try:
        async with aiohttp.ClientSession() as client:
            # Unauthorized export/import rejected with 401
            async with client.post(
                f"http://127.0.0.1:{src_port}/api/v1/cert/export",
                json={"password": "secret"},
            ) as resp:
                assert resp.status == 401

            async with client.post(f"http://127.0.0.1:{dst_port}/api/v1/cert/import") as resp:
                assert resp.status == 401

            # Regular WebView Bearer token WITHOUT host token -> 403 Forbidden for BOTH export & import
            async with client.post(
                f"http://127.0.0.1:{src_port}/api/v1/cert/export",
                headers=headers,
                json={"password": "share-pass-99"},
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "forbidden"

            form_unpriv = aiohttp.FormData()
            form_unpriv.add_field("file", b"dummy", filename="ca.p12")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=headers,
                data=form_unpriv,
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "forbidden"

            # Browser/WebView Origin header rejected even with host token -> 403 Forbidden
            for endpoint in (
                f"http://127.0.0.1:{src_port}/api/v1/cert/export",
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
            ):
                async with client.post(
                    endpoint,
                    headers={**host_headers, "Origin": "http://localhost:1420"},
                    json={"password": "share-pass-99"},
                ) as resp:
                    assert resp.status == 403
                    assert "Access-Control-Allow-Origin" not in resp.headers

                async with client.options(
                    endpoint,
                    headers={"Origin": "http://localhost:1420"},
                ) as resp:
                    assert resp.status == 403
                    assert "Access-Control-Allow-Origin" not in resp.headers

            # Export with mismatched expected_fingerprint -> 409 fingerprint_mismatch
            async with client.post(
                f"http://127.0.0.1:{src_port}/api/v1/cert/export",
                headers=host_headers,
                json={"password": "share-pass-99", "expected_fingerprint": "0" * 64},
            ) as resp:
                assert resp.status == 409
                assert (await resp.json())["code"] == "fingerprint_mismatch"

            # Native host export (Bearer + X-Glass-Host-Token + matching expected_fingerprint, no Origin) -> 200
            async with client.post(
                f"http://127.0.0.1:{src_port}/api/v1/cert/export",
                headers=host_headers,
                json={"password": "share-pass-99", "expected_fingerprint": src_fp},
            ) as resp:
                assert resp.status == 200
                assert resp.headers["Content-Type"].startswith("application/x-pkcs12")
                assert resp.headers["Cache-Control"] == "no-store"
                assert f"glassproxy-ca-{src_fp[:8].lower()}.p12" in resp.headers["Content-Disposition"]
                exported_p12 = await resp.read()

            # Dry-run missing password -> 400 password_required
            form_no_pw = aiohttp.FormData()
            form_no_pw.add_field("file", exported_p12, filename="backup.p12")
            form_no_pw.add_field("dry_run", "1")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_no_pw,
            ) as resp:
                assert resp.status == 400
                payload = await resp.json()
                assert payload["code"] == "password_required"

            # Dry-run wrong password -> 400 invalid_password
            form_bad_pw = aiohttp.FormData()
            form_bad_pw.add_field("file", exported_p12, filename="backup.p12")
            form_bad_pw.add_field("password", "wrong-pw")
            form_bad_pw.add_field("dry_run", "true")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_bad_pw,
            ) as resp:
                assert resp.status == 400
                payload = await resp.json()
                assert payload["code"] == "invalid_password"

            # Dry-run public-only cert -> 422 missing_private_key
            form_pub = aiohttp.FormData()
            form_pub.add_field(
                "file",
                (src_certs / "mitmproxy-ca-cert.pem").read_bytes(),
                filename="mitmproxy-ca-cert.pem",
            )
            form_pub.add_field("dry_run", "1")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_pub,
            ) as resp:
                assert resp.status == 422
                payload = await resp.json()
                assert payload["code"] == "missing_private_key"

            # Unrecognized dry_run typo (e.g. "tru") -> 400 invalid_format (NEVER falls through to commit)
            form_bad_dry = aiohttp.FormData()
            form_bad_dry.add_field("file", exported_p12, filename="backup.p12")
            form_bad_dry.add_field("password", "share-pass-99")
            form_bad_dry.add_field("dry_run", "tru")
            form_bad_dry.add_field("expected_fingerprint", src_fp)
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_bad_dry,
            ) as resp:
                assert resp.status == 400
                assert (await resp.json())["code"] == "invalid_format"
            assert fake_tls.certstore is original_store

            # Commit without expected_fingerprint -> 400 invalid_format (no mutation)
            form_no_exp = aiohttp.FormData()
            form_no_exp.add_field("file", exported_p12, filename="backup.p12")
            form_no_exp.add_field("password", "share-pass-99")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_no_exp,
            ) as resp:
                assert resp.status == 400
                assert (await resp.json())["code"] == "invalid_format"
            assert fake_tls.certstore is original_store

            # Oversized upload -> 413 file_too_large
            form_big = aiohttp.FormData()
            form_big.add_field("file", b"A" * (MAX_CA_IMPORT_BYTES + 16), filename="huge.p12")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_big,
            ) as resp:
                assert resp.status == 413
                payload = await resp.json()
                assert payload["code"] == "file_too_large"

            # Dry-run validation succeeds WITHOUT mutating disk or swapping CertStore
            form_dry = aiohttp.FormData()
            form_dry.add_field("file", exported_p12, filename="backup.p12")
            form_dry.add_field("password", "share-pass-99")
            form_dry.add_field("dry_run", "1")
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_dry,
            ) as resp:
                assert resp.status == 200
                preview = await resp.json()
                assert preview["valid"] is True
                assert preview["imported"] is False
                assert preview["fingerprint_sha256"] == src_fp
            assert fake_tls.certstore is original_store

            # Mismatched expected_fingerprint -> 409 fingerprint_mismatch (no mutation)
            form_mismatch = aiohttp.FormData()
            form_mismatch.add_field("file", exported_p12, filename="backup.p12")
            form_mismatch.add_field("password", "share-pass-99")
            form_mismatch.add_field("expected_fingerprint", "0" * 64)
            form_mismatch.add_field("expected_current_fingerprint", dst_fp)
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_mismatch,
            ) as resp:
                assert resp.status == 409
                assert (await resp.json())["code"] == "fingerprint_mismatch"
            assert fake_tls.certstore is original_store

            # Mismatched expected_current_fingerprint (stale active CA replaced concurrently) -> 409
            form_cur_mismatch = aiohttp.FormData()
            form_cur_mismatch.add_field("file", exported_p12, filename="backup.p12")
            form_cur_mismatch.add_field("password", "share-pass-99")
            form_cur_mismatch.add_field("expected_fingerprint", src_fp)
            form_cur_mismatch.add_field("expected_current_fingerprint", "F" * 64)
            async with client.post(
                f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                headers=host_headers,
                data=form_cur_mismatch,
            ) as resp:
                assert resp.status == 409
                assert (await resp.json())["code"] == "fingerprint_mismatch"
            assert fake_tls.certstore is original_store

            # Connect WS on target to verify committed import + off-loop CertStore swap + WS broadcast
            async with client.ws_connect(f"ws://127.0.0.1:{dst_port}/api/v1/ws") as ws:
                await ws.send_json({"type": "auth", "token": token})
                auth_msg = await ws.receive_json()
                assert auth_msg["type"] == "auth_ok"

                form_ok = aiohttp.FormData()
                form_ok.add_field("file", exported_p12, filename="backup.p12")
                form_ok.add_field("password", "share-pass-99")
                form_ok.add_field("expected_fingerprint", src_fp)
                form_ok.add_field("expected_current_fingerprint", dst_fp)
                async with client.post(
                    f"http://127.0.0.1:{dst_port}/api/v1/cert/import",
                    headers=host_headers,
                    data=form_ok,
                ) as resp:
                    assert resp.status == 200
                    data = await resp.json()
                    assert data["imported"] is True
                    assert data["fingerprint_sha256"] == src_fp

                assert fake_tls.certstore is not original_store
                assert fake_tls.configure_calls == []
                assert (
                    fake_tls.certstore.default_ca._cert.fingerprint(hashes.SHA256()).hex().upper()
                    == src_fp
                )

                ws_event = await asyncio.wait_for(ws.receive_json(), timeout=2.0)
                assert ws_event == {
                    "type": "ca_cert.changed",
                    "fingerprint_sha256": src_fp,
                }
    finally:
        await src_server.stop()
        await dst_server.stop()
