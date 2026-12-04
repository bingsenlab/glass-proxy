"""Desktop Root CA certificate export (encrypted PKCS#12) and validated import (.p12 / .pfx / .pem)."""

from __future__ import annotations

import datetime
import json
import logging
import os
import re
import ssl
import stat
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from OpenSSL import SSL, crypto as openssl_crypto
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.hazmat.primitives.serialization import pkcs12
from mitmproxy import certs as mitm_certs
from mitmproxy.addons.tlsconfig import _default_ciphers
from mitmproxy.net import tls as net_tls

logger = logging.getLogger("glass_engine.ca_bundle")

MAX_CA_IMPORT_BYTES = 1 * 1024 * 1024  # 1 MiB safety cap for uploaded CA bundles
MIN_EXPORT_PASSWORD_LEN = 4
MAX_EXPORT_PASSWORD_LEN = 256

_CA_SECRET_FILENAMES = frozenset({"mitmproxy-ca.pem", "mitmproxy-ca.p12"})
_CA_MANAGED_FILENAMES = (
    "mitmproxy-ca.pem",
    "mitmproxy-ca.p12",
    "mitmproxy-ca-cert.pem",
    "mitmproxy-ca-cert.cer",
    "mitmproxy-ca-cert.p12",
)
_DHPARAM_FILENAME = "mitmproxy-dhparam.pem"
_TX_STATE_FILENAME = ".glass-ca-tx.json"

# Strict filename pattern for transient files provably created by GlassProxy's CA import transaction.
# Never matches user-created backup files or `.glass-ca-preserved-*` rollback-failed backups.
_CA_TX_FILE_RE = re.compile(
    r"^\.glass-ca-tx-([0-9a-f]{16})-"
    r"(?:mitmproxy-ca\.pem|mitmproxy-ca\.p12|mitmproxy-ca-cert\.pem|mitmproxy-ca-cert\.cer|mitmproxy-ca-cert\.p12|mitmproxy-dhparam\.pem)"
    r"\.(tmp|bak)$"
)

# DER OID 1.2.840.113549.1.7 (PKCS#7) embedded in every PKCS#12 PFX container
_PKCS7_OID_MARKER = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07"
_X509_PURPOSE_SSL_SERVER = int(getattr(openssl_crypto._lib, "X509_PURPOSE_SSL_SERVER", 2))


class CaBundleError(ValueError):
    """Structured error raised during CA certificate export/import validation."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(slots=True)
class ValidatedCaBundle:
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey
    ca_cert: x509.Certificate
    fingerprint_sha256: str
    subject: str
    issuer: str
    not_before: str
    not_after: str

    def to_metadata_dict(self, *, imported: bool) -> dict[str, Any]:
        return {
            "valid": True,
            "imported": imported,
            "fingerprint_sha256": self.fingerprint_sha256,
            "subject": self.subject,
            "issuer": self.issuer,
            "not_before": self.not_before,
            "not_after": self.not_after,
        }


def _cert_sha256_hex(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex().upper()


def _public_key_der(pub: Any) -> bytes:
    return pub.public_bytes(
        encoding=serialization.Encoding.DER,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )


def _cert_subject_summary(cert: x509.Certificate) -> str:
    try:
        cns = cert.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if cns and cns[0].value:
            return str(cns[0].value)
    except Exception:  # noqa: BLE001
        pass
    return cert.subject.rfc4514_string() or "Root CA"


def _cert_issuer_summary(cert: x509.Certificate) -> str:
    try:
        cns = cert.issuer.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        if cns and cns[0].value:
            return str(cns[0].value)
    except Exception:  # noqa: BLE001
        pass
    return cert.issuer.rfc4514_string() or "Root CA"


def _serialize_private_key_pem(key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _serialize_cert_pem(cert: x509.Certificate) -> bytes:
    return cert.public_bytes(serialization.Encoding.PEM)


def _reject_nul_in_password(password: str | None) -> None:
    # cryptography's Rust PKCS#12 loader panics (printing password bytes to stderr) on embedded NUL.
    if password is not None and "\x00" in password:
        raise CaBundleError(
            "invalid_password",
            "Password cannot contain NUL characters.",
        )


def _write_exclusive_file(path: Path, content: bytes, *, mode: int) -> None:
    """Create `path` exclusively (`O_CREAT | O_EXCL`) with permissions applied BEFORE writing bytes."""
    path.parent.mkdir(parents=True, exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if hasattr(os, "O_BINARY"):
        flags |= os.O_BINARY
    fd = os.open(str(path), flags, mode)
    try:
        try:
            if os.name == "posix":
                os.fchmod(fd, mode)
            view = memoryview(content)
            written = 0
            while written < len(view):
                n = os.write(fd, view[written:])
                if n <= 0:
                    raise OSError(f"Short write saving {path.name}")
                written += n
            os.fsync(fd)
        finally:
            os.close(fd)
    except Exception:
        try:
            path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _write_file_atomic(dest: Path, content: bytes, *, mode: int) -> None:
    tmp_path = dest.parent / f".glass-ca-tx-{uuid.uuid4().hex[:16]}-{dest.name}.tmp"
    _write_exclusive_file(tmp_path, content, mode=mode)
    try:
        os.replace(tmp_path, dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _looks_like_pkcs12(raw: bytes) -> bool:
    return len(raw) > 32 and raw[0] == 0x30 and _PKCS7_OID_MARKER in raw[:256]


def _parse_pem_bundle(
    raw: bytes,
    password: str | None,
) -> tuple[Any, list[x509.Certificate]]:
    if b"CERTIFICATE-----" not in raw:
        raise CaBundleError(
            "missing_certificate",
            "No X.509 certificate block found in the PEM file.",
        )

    try:
        certs = x509.load_pem_x509_certificates(raw)
    except ValueError as exc:
        raise CaBundleError("invalid_format", f"Invalid PEM certificate data: {exc}") from exc

    if not certs:
        raise CaBundleError(
            "missing_certificate",
            "No X.509 certificate block found in the PEM file.",
        )

    if b"PRIVATE KEY-----" not in raw:
        raise CaBundleError(
            "missing_private_key",
            "This PEM file only contains a public certificate without its private key. "
            "Export a CA backup (.p12) from the source Mac or import mitmproxy-ca.pem instead.",
        )

    pw_bytes = password.encode("utf-8") if password else None
    try:
        key = serialization.load_pem_private_key(raw, password=pw_bytes)
    except TypeError as exc:
        if pw_bytes is None:
            raise CaBundleError(
                "password_required",
                "This PEM private key is encrypted. Please enter its password.",
            ) from exc
        # User supplied a password for an unencrypted PEM key: retry without password
        try:
            key = serialization.load_pem_private_key(raw, password=None)
        except Exception as retry_exc:
            raise CaBundleError(
                "invalid_format",
                f"Failed to parse PEM private key: {retry_exc}",
            ) from retry_exc
    except ValueError as exc:
        if pw_bytes is not None:
            raise CaBundleError(
                "invalid_password",
                "Incorrect password or corrupted encrypted PEM private key.",
            ) from exc
        raise CaBundleError(
            "invalid_format",
            f"Failed to parse PEM private key: {exc}",
        ) from exc

    return key, certs


def _parse_pkcs12_bundle(
    raw: bytes,
    password: str | None,
) -> tuple[Any, list[x509.Certificate]]:
    attempts: list[bytes | None] = (
        [password.encode("utf-8")] if password else [None, b""]
    )
    last_exc: Exception | None = None
    parsed: tuple[Any, x509.Certificate | None, list[x509.Certificate]] | None = None

    for pw in attempts:
        try:
            parsed = pkcs12.load_key_and_certificates(raw, pw)
            break
        except ValueError as exc:
            last_exc = exc

    if parsed is None:
        err_text = str(last_exc or "").lower()
        if _looks_like_pkcs12(raw) and "could not deserialize" not in err_text:
            if not password:
                raise CaBundleError(
                    "password_required",
                    "This PKCS#12 (.p12) archive is password-protected. Please enter its password.",
                ) from last_exc
            raise CaBundleError(
                "invalid_password",
                "Incorrect PKCS#12 password or corrupted certificate archive.",
            ) from last_exc
        try:
            x509.load_der_x509_certificate(raw)
        except Exception:  # noqa: BLE001
            pass
        else:
            raise CaBundleError(
                "missing_private_key",
                "This file contains only a public certificate without its private key. "
                "Export a CA backup (.p12) from GlassProxy on the source computer instead.",
            ) from last_exc
        raise CaBundleError(
            "invalid_format",
            "Unsupported or corrupted certificate file. Please choose a .p12, .pfx, or combined .pem CA file.",
        ) from last_exc

    key, main_cert, extra_certs = parsed
    if key is None:
        raise CaBundleError(
            "missing_private_key",
            "This PKCS#12 file contains only a public certificate without its private key. "
            "Export a CA backup (.p12) from GlassProxy on the source computer instead.",
        )

    certs: list[x509.Certificate] = []
    if main_cert is not None:
        certs.append(main_cert)
    if extra_certs:
        certs.extend(extra_certs)
    if not certs:
        raise CaBundleError(
            "missing_certificate",
            "No X.509 certificate found in the PKCS#12 archive.",
        )
    return key, certs


def _dns_matches_subtree(hostname: str, subtree: str) -> bool:
    host = hostname.strip().lower().rstrip(".")
    sub = subtree.strip().lower().rstrip(".")
    if not sub:
        return False
    if sub.startswith("."):
        return host.endswith(sub) and len(host) > len(sub)
    return host == sub or host.endswith(f".{sub}")


def _select_tls_test_hostname(ca_cert: x509.Certificate) -> str:
    """Pick a probe DNS hostname permitted by the CA's NameConstraints (if any)."""
    permitted_dns: list[str] = []
    excluded_dns: list[str] = []
    try:
        nc = ca_cert.extensions.get_extension_for_class(x509.NameConstraints).value
        if nc.permitted_subtrees is not None:
            permitted_dns = [
                g.value for g in nc.permitted_subtrees if isinstance(g, x509.DNSName) and g.value
            ]
        if nc.excluded_subtrees is not None:
            excluded_dns = [
                g.value for g in nc.excluded_subtrees if isinstance(g, x509.DNSName) and g.value
            ]
    except x509.ExtensionNotFound:
        pass

    def _is_excluded(host: str) -> bool:
        return any(_dns_matches_subtree(host, ex) for ex in excluded_dns)

    if permitted_dns:
        candidates: list[str] = []
        for sub in permitted_dns:
            cleaned = sub.strip().lower().rstrip(".")
            if not cleaned:
                continue
            if cleaned.startswith("."):
                base = cleaned.lstrip(".")
                if base:
                    candidates.append(f"probe.{base}")
            else:
                candidates.append(f"probe.{cleaned}")
                candidates.append(cleaned)
        for cand in candidates:
            if not _is_excluded(cand):
                return cand
        if candidates:
            return candidates[0]

    for fallback in ("example.com", "glassproxy-probe.invalid", "localhost.localdomain"):
        if not _is_excluded(fallback):
            return fallback
    return "example.com"


def _load_default_dhparam_in_memory() -> Any:
    raw = mitm_certs.DEFAULT_DHPARAM
    bio = SSL._lib.BIO_new_mem_buf(raw, len(raw))  # type: ignore[attr-defined]
    if bio == SSL._ffi.NULL:  # type: ignore[attr-defined]
        raise RuntimeError("Failed to allocate OpenSSL memory BIO for DH parameters.")
    bio = SSL._ffi.gc(bio, SSL._lib.BIO_free)  # type: ignore[attr-defined]
    dh = SSL._lib.PEM_read_bio_DHparams(  # type: ignore[attr-defined]
        bio,
        SSL._ffi.NULL,  # type: ignore[attr-defined]
        SSL._ffi.NULL,  # type: ignore[attr-defined]
        SSL._ffi.NULL,  # type: ignore[attr-defined]
    )
    if dh == SSL._ffi.NULL:  # type: ignore[attr-defined]
        raise RuntimeError("Failed to parse default DH parameters in memory.")
    return SSL._ffi.gc(dh, SSL._lib.DH_free)  # type: ignore[attr-defined]


def _verify_leaf_tls_compatible(
    ca_cert: x509.Certificate,
    entry: mitm_certs.CertStoreEntry,
    dhparams: Any,
    test_host: str,
) -> None:
    """Verify server-side OpenSSL TLS loading, real in-memory TLS handshake, AND `sslserver` chain verification."""
    create_ctx = getattr(
        net_tls.create_client_proxy_context,
        "__wrapped__",
        net_tls.create_client_proxy_context,
    )
    extra_chain = (
        tuple(entry.chain_certs)
        if entry.chain_file is None and len(entry.chain_certs) > 1
        else ()
    )
    ssl_ctx = create_ctx(
        method=net_tls.Method.TLS_SERVER_METHOD,
        min_version=net_tls.DEFAULT_MIN_VERSION,
        max_version=net_tls.DEFAULT_MAX_VERSION,
        cipher_list=tuple(_default_ciphers(net_tls.DEFAULT_MIN_VERSION)),
        ecdh_curve=None,
        chain_file=entry.chain_file,
        request_client_cert=False,
        alpn_select_callback=None,
        extra_chain_certs=extra_chain,
        dhparams=dhparams,
    )
    leaf_cert = entry.cert.to_cryptography()
    ssl_conn = SSL.Connection(ssl_ctx)
    ssl_conn.use_certificate(leaf_cert)
    ssl_conn.use_privatekey(entry.privatekey)
    ssl_conn.set_accept_state()

    # Complete a real in-memory TLS handshake against a standard TLS client trusting `ca_cert`.
    # This rejects CAs whose curves/signature algorithms load in OpenSSL yet fail TLS negotiation
    # with NO_SHARED_CIPHER / no suitable signature algorithm (e.g. secp256k1, secp224r1, brainpool).
    client_ctx = ssl.create_default_context(
        cadata=_serialize_cert_pem(ca_cert).decode("ascii")
    )
    # Match standard browser/OS TLS clients (don't reject minimal self-signed CAs lacking KeyUsage)
    strict_flag = getattr(ssl, "VERIFY_X509_STRICT", 0)
    if strict_flag:
        client_ctx.verify_flags &= ~strict_flag
    cli_in = ssl.MemoryBIO()
    cli_out = ssl.MemoryBIO()
    cli_ssl = client_ctx.wrap_bio(cli_in, cli_out, server_hostname=test_host)

    cli_done = False
    srv_done = False
    for _ in range(16):
        if not cli_done:
            try:
                cli_ssl.do_handshake()
                cli_done = True
            except ssl.SSLWantReadError:
                pass
        out_bytes = cli_out.read()
        if out_bytes:
            ssl_conn.bio_write(out_bytes)
        if not srv_done:
            try:
                ssl_conn.do_handshake()
                srv_done = True
            except SSL.WantReadError:
                pass
        try:
            srv_bytes = ssl_conn.bio_read(65536)
            if srv_bytes:
                cli_in.write(srv_bytes)
        except SSL.WantReadError:
            pass
        if cli_done and srv_done:
            break
    if not (cli_done and srv_done):
        raise RuntimeError("In-memory TLS handshake with minted leaf certificate did not complete")

    # Also verify the minted leaf cert passes OpenSSL `sslserver` purpose chain verification
    # against `ca_cert` (catches CAs restricted to codeSigning/emailProtection EKU, etc.).
    x509_store = openssl_crypto.X509Store()
    x509_store.add_cert(openssl_crypto.X509.from_cryptography(ca_cert))
    rc = openssl_crypto._lib.X509_STORE_set_purpose(
        x509_store._store,
        _X509_PURPOSE_SSL_SERVER,
    )
    if rc != 1:
        raise RuntimeError("Failed to configure OpenSSL sslserver verification purpose")
    store_ctx = openssl_crypto.X509StoreContext(
        x509_store,
        openssl_crypto.X509.from_cryptography(leaf_cert),
    )
    store_ctx.verify_certificate()


def _build_derived_artifacts(
    private_key: rsa.RSAPrivateKey | ec.EllipticCurvePrivateKey,
    ca_cert: x509.Certificate,
    *,
    include_primary: bool = True,
) -> dict[str, tuple[bytes, int]]:
    ca_pem_cert = _serialize_cert_pem(ca_cert)
    combined_pem = _serialize_private_key_pem(private_key) + ca_pem_cert

    ca_p12 = pkcs12.serialize_key_and_certificates(
        name=b"mitmproxy",
        key=private_key,
        cert=ca_cert,
        cas=None,
        encryption_algorithm=serialization.NoEncryption(),
    )
    cert_p12 = pkcs12.serialize_key_and_certificates(
        name=b"mitmproxy",
        key=None,
        cert=ca_cert,
        cas=None,
        encryption_algorithm=serialization.NoEncryption(),
    )

    artifacts: dict[str, tuple[bytes, int]] = {}
    if include_primary:
        artifacts["mitmproxy-ca.pem"] = (combined_pem, 0o600)
    artifacts["mitmproxy-ca.p12"] = (ca_p12, 0o600)
    artifacts["mitmproxy-ca-cert.pem"] = (ca_pem_cert, 0o644)
    artifacts["mitmproxy-ca-cert.cer"] = (ca_pem_cert, 0o644)
    artifacts["mitmproxy-ca-cert.p12"] = (cert_p12, 0o644)
    return artifacts


def get_active_ca_fingerprint(certs_dir: Path) -> str | None:
    """Return the uppercase SHA-256 fingerprint of the active CA from authoritative `mitmproxy-ca.pem`.

    Returns None ONLY when `mitmproxy-ca.pem` does not exist; raises CaBundleError if the file
    exists on disk but cannot be read or parsed so callers never mistake an unreadable CA for absent.
    """
    ca_pem_path = certs_dir / "mitmproxy-ca.pem"
    try:
        raw = ca_pem_path.read_bytes()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise CaBundleError(
            "invalid_format",
            f"Active CA file mitmproxy-ca.pem exists but could not be read: {exc}",
        ) from exc

    try:
        certs = x509.load_pem_x509_certificates(raw)
    except Exception as exc:  # noqa: BLE001
        raise CaBundleError(
            "invalid_format",
            f"Active CA file mitmproxy-ca.pem exists but could not be parsed: {exc}",
        ) from exc

    if not certs:
        raise CaBundleError(
            "invalid_format",
            "Active CA file mitmproxy-ca.pem exists but contains no certificate.",
        )

    if len(certs) == 1:
        return _cert_sha256_hex(certs[0])

    try:
        key = mitm_certs.load_pem_private_key(raw, None)
        key_pub = _public_key_der(key.public_key())
        matched = next((c for c in certs if _public_key_der(c.public_key()) == key_pub), certs[0])
        return _cert_sha256_hex(matched)
    except Exception:  # noqa: BLE001
        return _cert_sha256_hex(certs[0])


def export_ca_bundle(
    certs_dir: Path,
    password: str,
    *,
    expected_fingerprint: str | None = None,
) -> tuple[bytes, str]:
    """Export the active desktop Root CA (private key + certificate) as an encrypted PKCS#12 archive."""
    if not isinstance(password, str):
        raise CaBundleError(
            "invalid_password",
            f"Export password must be {MIN_EXPORT_PASSWORD_LEN} to {MAX_EXPORT_PASSWORD_LEN} characters and not blank.",
        )
    _reject_nul_in_password(password)
    if (
        len(password) < MIN_EXPORT_PASSWORD_LEN
        or len(password) > MAX_EXPORT_PASSWORD_LEN
        or not password.strip()
    ):
        raise CaBundleError(
            "invalid_password",
            f"Export password must be {MIN_EXPORT_PASSWORD_LEN} to {MAX_EXPORT_PASSWORD_LEN} characters and not blank.",
        )

    ca_pem_path = certs_dir / "mitmproxy-ca.pem"
    if not ca_pem_path.exists():
        raise CaBundleError(
            "missing_ca",
            "Root CA certificate has not been generated yet. Wait for the capture engine to finish initializing.",
        )

    raw = ca_pem_path.read_bytes()
    try:
        key = mitm_certs.load_pem_private_key(raw, None)
        certs = x509.load_pem_x509_certificates(raw)
    except Exception as exc:  # noqa: BLE001
        raise CaBundleError("invalid_format", f"Active CA file is unreadable: {exc}") from exc

    if not certs:
        raise CaBundleError("missing_certificate", "Active CA file contains no certificate.")
    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise CaBundleError("unsupported_key", "Active CA private key type is unsupported.")

    key_pub = _public_key_der(key.public_key())
    ca_cert = next((c for c in certs if _public_key_der(c.public_key()) == key_pub), None)
    if ca_cert is None:
        raise CaBundleError(
            "key_cert_mismatch",
            "Active CA private key does not match the CA certificate on disk.",
        )
    actual_fp = _cert_sha256_hex(ca_cert)
    if expected_fingerprint and actual_fp != expected_fingerprint.strip().upper():
        raise CaBundleError(
            "fingerprint_mismatch",
            "Active CA certificate changed before export completed. Please confirm and retry.",
        )
    extra_certs = [c for c in certs if c is not ca_cert]

    p12_bytes = pkcs12.serialize_key_and_certificates(
        name=b"GlassProxy Root CA",
        key=key,
        cert=ca_cert,
        cas=extra_certs or None,
        encryption_algorithm=serialization.BestAvailableEncryption(password.encode("utf-8")),
    )
    fp8 = actual_fp[:8].lower()
    return p12_bytes, f"glassproxy-ca-{fp8}.p12"


def parse_and_validate_ca_bundle(
    raw: bytes,
    *,
    filename: str = "",
    password: str | None = None,
) -> ValidatedCaBundle:
    """Parse and strictly validate an imported self-signed Root CA (.p12 / .pfx / combined .pem) purely in memory."""
    _reject_nul_in_password(password)
    if not raw:
        raise CaBundleError("invalid_format", "Uploaded certificate file is empty.")
    if len(raw) > MAX_CA_IMPORT_BYTES:
        raise CaBundleError(
            "file_too_large",
            f"Certificate file exceeds the {MAX_CA_IMPORT_BYTES // (1024 * 1024)} MiB size limit.",
        )

    if b"-----BEGIN " in raw:
        key, certs = _parse_pem_bundle(raw, password)
    else:
        key, certs = _parse_pkcs12_bundle(raw, password)

    if not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
        raise CaBundleError(
            "unsupported_key",
            "Only RSA and ECDSA CA private keys are supported by mitmproxy.",
        )

    key_pub = _public_key_der(key.public_key())
    ca_cert = next((cert for cert in certs if _public_key_der(cert.public_key()) == key_pub), None)
    if ca_cert is None:
        raise CaBundleError(
            "key_cert_mismatch",
            "The private key does not match any certificate in the imported file.",
        )

    # Enforce CA BasicConstraints so users cannot accidentally import a website/leaf cert.
    try:
        bc = ca_cert.extensions.get_extension_for_class(x509.BasicConstraints).value
    except x509.ExtensionNotFound as exc:
        raise CaBundleError(
            "not_ca_cert",
            "Imported certificate lacks BasicConstraints(CA=TRUE) and cannot act as a Root CA.",
        ) from exc
    if not bc.ca:
        raise CaBundleError(
            "not_ca_cert",
            "Imported certificate is not a Certificate Authority (BasicConstraints CA=FALSE).",
        )

    # If KeyUsage is present, it must allow signing leaf certificates.
    try:
        ku = ca_cert.extensions.get_extension_for_class(x509.KeyUsage).value
        if not ku.key_cert_sign:
            raise CaBundleError(
                "not_ca_cert",
                "Imported certificate's KeyUsage does not permit signing certificates (keyCertSign).",
            )
    except x509.ExtensionNotFound:
        pass

    # Desktop trust installation (macOS `security add-trusted-cert -r trustRoot`, Windows CurrentUser\Root)
    # and mobile onboarding (.mobileconfig `com.apple.security.root`, Android .0) require a self-signed Root CA.
    if ca_cert.issuer != ca_cert.subject:
        raise CaBundleError(
            "not_root_ca",
            "Imported certificate is an intermediate CA rather than a self-signed Root CA. "
            "Desktop Keychain/Root Store and mobile trust installation require a self-signed Root CA.",
        )
    try:
        ca_cert.verify_directly_issued_by(ca_cert)
    except Exception as exc:  # noqa: BLE001
        raise CaBundleError(
            "not_root_ca",
            f"Imported CA certificate failed self-signature verification and cannot be installed as a Root CA: {exc}",
        ) from exc

    now = datetime.datetime.now(datetime.timezone.utc)
    if ca_cert.not_valid_after_utc <= now:
        raise CaBundleError(
            "cert_expired",
            f"Imported CA certificate expired on {ca_cert.not_valid_after_utc.strftime('%Y-%m-%d')}.",
        )
    if ca_cert.not_valid_before_utc > now:
        raise CaBundleError(
            "cert_not_yet_valid",
            f"Imported CA certificate is not valid until {ca_cert.not_valid_before_utc.strftime('%Y-%m-%d')}.",
        )

    # Verify mitmproxy CertStore leaf-minting, OpenSSL TLS server loading (SECLEVEL / key size),
    # AND OpenSSL `sslserver` chain purpose verification purely IN MEMORY so decrypted private
    # keys are NEVER written to /tmp during preview/dry-run validation.
    try:
        ca_obj = mitm_certs.Cert(ca_cert)
        crl = mitm_certs.dummy_crl(key, ca_cert)
        dhparams = _load_default_dhparam_in_memory()
        store = mitm_certs.CertStore(key, ca_obj, None, crl, dhparams)
        test_host = _select_tls_test_hostname(ca_cert)
        entry = store.get_cert(test_host, [x509.DNSName(test_host)])
        _verify_leaf_tls_compatible(ca_cert, entry, dhparams, test_host)
    except Exception as exc:  # noqa: BLE001
        raise CaBundleError(
            "mitmproxy_incompatible",
            f"Imported CA could not be loaded by mitmproxy's TLS stack to sign usable server certificates: {exc}",
        ) from exc

    return ValidatedCaBundle(
        private_key=key,
        ca_cert=ca_cert,
        fingerprint_sha256=_cert_sha256_hex(ca_cert),
        subject=_cert_subject_summary(ca_cert),
        issuer=_cert_issuer_summary(ca_cert),
        not_before=ca_cert.not_valid_before_utc.isoformat(),
        not_after=ca_cert.not_valid_after_utc.isoformat(),
    )


def build_mitmproxy_certstore(
    certs_dir: Path,
    *,
    key_size: int = 2048,
    passphrase: bytes | None = None,
    custom_certspecs: list[str] | None = None,
) -> mitm_certs.CertStore:
    """Build a fresh mitmproxy CertStore from `certs_dir` (safe to invoke in a worker thread)."""
    store = mitm_certs.CertStore.from_store(
        path=certs_dir,
        basename="mitmproxy",
        key_size=key_size,
        passphrase=passphrase,
    )
    for certspec in custom_certspecs or ():
        parts = certspec.split("=", 1)
        if len(parts) == 1:
            parts = ["*", parts[0]]
        cert_path = Path(parts[1]).expanduser()
        store.add_cert_file(parts[0], cert_path, passphrase=passphrase)
    return store


def _read_tx_state(certs_dir: Path) -> dict[str, Any] | None:
    tx_path = certs_dir / _TX_STATE_FILENAME
    if not tx_path.exists():
        return None
    try:
        data = json.loads(tx_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else None
    except Exception:  # noqa: BLE001
        return None


def _write_tx_state(certs_dir: Path, payload: dict[str, Any]) -> None:
    tx_path = certs_dir / _TX_STATE_FILENAME
    raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    _write_file_atomic(tx_path, raw, mode=0o600)


def _extract_protected_tx_ids(tx_state: dict[str, Any] | None) -> set[str]:
    if tx_state is None:
        return set()
    ids: set[str] = set()
    raw_preserved = tx_state.get("preserved_tx_ids")
    if isinstance(raw_preserved, list):
        for item in raw_preserved:
            if isinstance(item, str) and item:
                ids.add(item)
    if tx_state.get("status") in ("replacing", "rollback_failed"):
        raw_id = tx_state.get("tx_id")
        if isinstance(raw_id, str) and raw_id:
            ids.add(raw_id)
    return ids


def _cleanup_orphaned_ca_tx_files(certs_dir: Path, *, protected_tx_ids: set[str]) -> bool:
    """Remove ONLY transient files provably created by GlassProxy's CA import transaction.

    Never removes user backup files (e.g. `.mitmproxy-ca-manual.bak`), `.glass-ca-preserved-*`
    rollback-failed backups, or `.bak` files belonging to `protected_tx_ids`.
    """
    removed_any = False
    try:
        entries = list(certs_dir.iterdir())
    except OSError:
        return False
    for entry in entries:
        m = _CA_TX_FILE_RE.match(entry.name)
        if not m:
            continue
        file_tx_id, suffix = m.group(1), m.group(2)
        if suffix == "bak" and file_tx_id in protected_tx_ids:
            continue
        try:
            if entry.is_file() or entry.is_symlink():
                entry.unlink(missing_ok=True)
                removed_any = True
        except OSError:
            pass
    return removed_any


def sync_derived_ca_files(certs_dir: Path) -> bool:
    """Ensure all derived CA artifacts match authoritative `mitmproxy-ca.pem` (crash-recovery on boot).

    Only rewrites specific derived files that are missing or stale, and scrubs orphaned GlassProxy
    transaction `.tmp`/`.bak` files once consistency is confirmed while strictly preserving any
    rollback-failed CA backups. Returns True if any file was repaired or cleaned.
    """
    ca_pem_path = certs_dir / "mitmproxy-ca.pem"
    if not ca_pem_path.exists():
        return False

    try:
        raw = ca_pem_path.read_bytes()
        key = mitm_certs.load_pem_private_key(raw, None)
        certs = x509.load_pem_x509_certificates(raw)
        if not certs or not isinstance(key, (rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey)):
            return False
        key_pub = _public_key_der(key.public_key())
        ca_cert = next((c for c in certs if _public_key_der(c.public_key()) == key_pub), None)
        if ca_cert is None:
            return False
    except Exception as exc:  # noqa: BLE001
        logger.warning("Skipping derived CA sync because mitmproxy-ca.pem could not be parsed: %s", exc)
        return False

    expected_pem = _serialize_cert_pem(ca_cert)
    expected_fp = _cert_sha256_hex(ca_cert)

    def _secret_mode_ok(path: Path) -> bool:
        if os.name != "posix":
            return True
        try:
            return (stat.S_IMODE(path.stat().st_mode) & 0o077) == 0
        except OSError:
            return False

    def _p12_matches(path: Path, *, expect_key: bool) -> bool:
        if not path.exists():
            return False
        try:
            p12_raw = path.read_bytes()
            parsed = None
            for pw in (None, b""):
                try:
                    parsed = pkcs12.load_key_and_certificates(p12_raw, pw)
                    break
                except ValueError:
                    continue
            if parsed is None:
                return False
            p_key, p_cert, p_extra = parsed
            if expect_key:
                return (
                    p_key is not None
                    and p_cert is not None
                    and _public_key_der(p_key.public_key()) == key_pub
                    and _cert_sha256_hex(p_cert) == expected_fp
                )
            certs_in_p12 = ([p_cert] if p_cert is not None else []) + list(p_extra or [])
            return (
                p_key is None
                and len(certs_in_p12) == 1
                and _cert_sha256_hex(certs_in_p12[0]) == expected_fp
            )
        except Exception:  # noqa: BLE001
            return False

    stale_names: list[str] = []
    if not (certs_dir / "mitmproxy-ca-cert.pem").exists() or (certs_dir / "mitmproxy-ca-cert.pem").read_bytes() != expected_pem:
        stale_names.append("mitmproxy-ca-cert.pem")
    if not (certs_dir / "mitmproxy-ca-cert.cer").exists() or (certs_dir / "mitmproxy-ca-cert.cer").read_bytes() != expected_pem:
        stale_names.append("mitmproxy-ca-cert.cer")
    if not _p12_matches(certs_dir / "mitmproxy-ca.p12", expect_key=True) or not _secret_mode_ok(certs_dir / "mitmproxy-ca.p12"):
        stale_names.append("mitmproxy-ca.p12")
    if not _p12_matches(certs_dir / "mitmproxy-ca-cert.p12", expect_key=False):
        stale_names.append("mitmproxy-ca-cert.p12")
    if not (certs_dir / _DHPARAM_FILENAME).exists():
        stale_names.append(_DHPARAM_FILENAME)

    repaired = False
    if stale_names:
        derived = _build_derived_artifacts(key, ca_cert, include_primary=False)
        derived[_DHPARAM_FILENAME] = (mitm_certs.DEFAULT_DHPARAM, 0o644)

        for name in stale_names:
            content, mode = derived[name]
            _write_file_atomic(certs_dir / name, content, mode=mode)
        repaired = True

    tx_state = _read_tx_state(certs_dir)
    protected_tx_ids = _extract_protected_tx_ids(tx_state)
    if protected_tx_ids:
        logger.error(
            "Preserving rollback-failed or interrupted CA backup(s) for tx %s in %s; manual inspection recommended.",
            ",".join(sorted(protected_tx_ids)),
            certs_dir,
        )

    cleaned = _cleanup_orphaned_ca_tx_files(certs_dir, protected_tx_ids=protected_tx_ids)
    if tx_state is not None and not protected_tx_ids:
        try:
            (certs_dir / _TX_STATE_FILENAME).unlink(missing_ok=True)
            cleaned = True
        except OSError:
            pass
    return repaired or cleaned


def install_ca_bundle(
    certs_dir: Path,
    bundle: ValidatedCaBundle,
    *,
    on_after_replace: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Atomically install all mitmproxy CA artifacts into `certs_dir` with non-destructive backup & rollback.

    1. Pre-stages and fsyncs ALL new temp files BEFORE mutating any live file (so ENOSPC fails cleanly).
    2. Preserves pre-existing live files WITHOUT moving or removing them: uses zero-block hardlinks
       when supported, or creates a durable backup copy before touching any live file (aborting if
       backup preparation fails).
    3. Replaces each live file in one atomic `os.replace(staged, dest)` so `mitmproxy-ca.pem` is never absent.
    4. Never silently swallows incomplete rollback failures, and moves/marks un-restored `.bak` files as
       rollback-failed preserved backups so subsequent startups NEVER delete them automatically.
    5. Preserves unrelated files in `certs_dir` such as `wireguard.conf` and existing `mitmproxy-dhparam.pem`.
    """
    certs_dir.mkdir(parents=True, exist_ok=True)

    desired = _build_derived_artifacts(bundle.private_key, bundle.ca_cert, include_primary=True)
    dhparam_path = certs_dir / _DHPARAM_FILENAME
    if not dhparam_path.exists():
        desired[_DHPARAM_FILENAME] = (mitm_certs.DEFAULT_DHPARAM, 0o644)

    tx_id = uuid.uuid4().hex[:16]
    staged: dict[str, Path] = {}
    backups: dict[str, Path | None] = {}
    created_backups: list[Path] = []
    replaced: list[str] = []

    def _cleanup_paths(paths: list[Path]) -> None:
        for p in paths:
            try:
                p.unlink(missing_ok=True)
            except OSError:
                pass

    existing_tx = _read_tx_state(certs_dir)
    existing_preserved = sorted(_extract_protected_tx_ids(existing_tx))

    def _restore_or_clear_tx_state() -> None:
        if existing_preserved:
            try:
                _write_tx_state(
                    certs_dir,
                    {
                        "tx_id": existing_preserved[-1],
                        "status": "rollback_failed",
                        "preserved_tx_ids": existing_preserved,
                    },
                )
            except OSError:
                pass
            return
        cur = _read_tx_state(certs_dir)
        if cur is not None and cur.get("tx_id") == tx_id:
            try:
                (certs_dir / _TX_STATE_FILENAME).unlink(missing_ok=True)
            except OSError:
                pass

    _write_tx_state(
        certs_dir,
        {
            "tx_id": tx_id,
            "status": "preparing",
            "preserved_tx_ids": existing_preserved,
        },
    )

    # Phase 1: Stage and fsync ALL replacement files BEFORE touching any live file.
    try:
        for name, (content, mode) in desired.items():
            tmp_path = certs_dir / f".glass-ca-tx-{tx_id}-{name}.tmp"
            _write_exclusive_file(tmp_path, content, mode=mode)
            staged[name] = tmp_path
    except Exception:
        _cleanup_paths(list(staged.values()))
        _restore_or_clear_tx_state()
        raise

    # Phase 2: Prepare backups for all existing files WITHOUT removing or moving any live file.
    try:
        for name in desired:
            dest = certs_dir / name
            if not dest.exists():
                backups[name] = None
                continue
            bak_path = certs_dir / f".glass-ca-tx-{tx_id}-{name}.bak"
            try:
                os.link(dest, bak_path)
            except OSError:
                # Hardlinks unavailable on this filesystem: write a durable backup copy while
                # keeping the live file completely untouched in place.
                bak_mode = 0o600 if name in _CA_SECRET_FILENAMES else 0o644
                _write_exclusive_file(bak_path, dest.read_bytes(), mode=bak_mode)
            backups[name] = bak_path
            created_backups.append(bak_path)
        # Persist `replacing` marker BEFORE mutating any live file so even if both rollback
        # AND post-failure marker updates fail (e.g. disk full / read-only), next boot still
        # protects this tx's `.bak` files from cleanup.
        _write_tx_state(
            certs_dir,
            {
                "tx_id": tx_id,
                "status": "replacing",
                "preserved_tx_ids": existing_preserved,
            },
        )
    except Exception:
        _cleanup_paths(list(staged.values()) + created_backups)
        _restore_or_clear_tx_state()
        raise

    # Phase 3: Swap staged files into place via single atomic os.replace (live files are never absent).
    try:
        for name in desired:
            dest = certs_dir / name
            staged_path = staged.pop(name)
            try:
                os.replace(staged_path, dest)
            except Exception:
                staged[name] = staged_path
                raise
            replaced.append(name)

        if on_after_replace is not None:
            on_after_replace()
    except Exception as primary_exc:
        rollback_errors: list[str] = []
        failed_rollback_names: set[str] = set()
        for name in reversed(replaced):
            dest = certs_dir / name
            bak_path = backups.get(name)
            try:
                if bak_path is None:
                    dest.unlink(missing_ok=True)
                else:
                    os.replace(bak_path, dest)
            except Exception as rb_exc:  # noqa: BLE001
                failed_rollback_names.add(name)
                rollback_errors.append(f"{name}: {rb_exc}")

        _cleanup_paths(list(staged.values()))
        # Only remove backup files for entries that were never replaced.
        unneeded_baks = [
            p
            for name, p in backups.items()
            if p is not None and name not in replaced and name not in failed_rollback_names
        ]
        _cleanup_paths(unneeded_baks)

        if rollback_errors:
            preserved_names: list[str] = []
            for name in failed_rollback_names:
                bak_path = backups.get(name)
                if bak_path is None or not bak_path.exists():
                    continue
                preserved_path = certs_dir / f".glass-ca-preserved-{tx_id}-{name}.bak"
                try:
                    os.replace(bak_path, preserved_path)
                    preserved_names.append(preserved_path.name)
                except OSError:
                    preserved_names.append(bak_path.name)
            try:
                _write_tx_state(
                    certs_dir,
                    {
                        "tx_id": tx_id,
                        "status": "rollback_failed",
                        "preserved_tx_ids": sorted({*existing_preserved, tx_id}),
                        "failed_files": sorted(failed_rollback_names),
                        "preserved_backups": preserved_names,
                    },
                )
            except OSError:
                pass
            raise RuntimeError(
                f"{primary_exc} (incomplete CA rollback: {'; '.join(rollback_errors)})"
            ) from primary_exc

        _restore_or_clear_tx_state()
        if on_after_replace is not None:
            try:
                on_after_replace()
            except Exception as reload_exc:  # noqa: BLE001
                raise RuntimeError(
                    f"{primary_exc} (CA files rolled back, but reloading previous CA failed: {reload_exc})"
                ) from primary_exc
        raise

    # Phase 4: Commit succeeded — remove temporary backup files and transaction marker.
    _cleanup_paths([p for p in backups.values() if p is not None])
    _restore_or_clear_tx_state()
    return bundle.to_metadata_dict(imported=True)
