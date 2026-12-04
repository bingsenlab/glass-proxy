"""Mobile CA certificate onboarding page, iOS .mobileconfig builder, Android .0 hash, and isolated read-only LAN server."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import struct
import uuid
from pathlib import Path

from aiohttp import web
from cryptography import x509
from cryptography.hazmat.primitives import serialization

ONBOARDING_HOSTS = frozenset({"glass.local", "glassproxy.local", "mitm.it"})

# Small content-hash cache mapping SHA-256(mitmproxy-ca.pem) -> public certificate PEM bytes.
# Avoids synchronously re-parsing RSA private keys (20–140 ms) on the asyncio event loop during
# mobile onboarding page loads and certificate downloads, while invalidating immediately on any
# byte-level change to mitmproxy-ca.pem.
_PUBLIC_CERT_PEM_CACHE: dict[bytes, bytes] = {}
_PUBLIC_CERT_PEM_CACHE_MAX = 16


def load_authoritative_public_cert_pem(certs_dir: Path) -> bytes | None:
    """Extract strictly the PUBLIC X.509 certificate PEM matching the active CA in `certs_dir`.

    Prefers authoritative `mitmproxy-ca.pem` (extracting ONLY the public certificate, never the
    private key) so mobile onboarding never distributes a stale `mitmproxy-ca-cert.pem` if
    `certs_dir` was read-only after an interrupted CA replacement.
    """
    ca_pem = certs_dir / "mitmproxy-ca.pem"
    if ca_pem.exists():
        try:
            raw = ca_pem.read_bytes()
            digest = hashlib.sha256(raw).digest()
            cached = _PUBLIC_CERT_PEM_CACHE.get(digest)
            if cached is not None:
                return cached
            certs = x509.load_pem_x509_certificates(raw)
            if certs:
                selected = certs[0]
                if len(certs) > 1:
                    try:
                        key = serialization.load_pem_private_key(raw, password=None)
                        key_pub = key.public_key().public_bytes(
                            serialization.Encoding.DER,
                            serialization.PublicFormat.SubjectPublicKeyInfo,
                        )
                        for c in certs:
                            c_pub = c.public_key().public_bytes(
                                serialization.Encoding.DER,
                                serialization.PublicFormat.SubjectPublicKeyInfo,
                            )
                            if c_pub == key_pub:
                                selected = c
                                break
                    except Exception:  # noqa: BLE001
                        pass
                pub_bytes = selected.public_bytes(serialization.Encoding.PEM)
                if len(_PUBLIC_CERT_PEM_CACHE) >= _PUBLIC_CERT_PEM_CACHE_MAX:
                    _PUBLIC_CERT_PEM_CACHE.clear()
                _PUBLIC_CERT_PEM_CACHE[digest] = pub_bytes
                return pub_bytes
        except Exception:  # noqa: BLE001
            pass

    pub_pem = certs_dir / "mitmproxy-ca-cert.pem"
    if pub_pem.exists():
        try:
            cert = x509.load_pem_x509_certificate(pub_pem.read_bytes())
            return cert.public_bytes(serialization.Encoding.PEM)
        except Exception:  # noqa: BLE001
            return None
    return None


def compute_android_subject_hash_old(cert_source: Path | bytes) -> str:
    """Compute OpenSSL legacy `-subject_hash_old` (8 lowercase hex chars) cross-platform via cryptography."""
    pem_bytes = cert_source if isinstance(cert_source, bytes) else cert_source.read_bytes()
    cert = x509.load_pem_x509_certificate(pem_bytes)
    digest = hashlib.md5(cert.subject.public_bytes()).digest()
    return f"{struct.unpack('<I', digest[:4])[0]:08x}"


def build_ios_mobileconfig(cert_source: Path | bytes) -> bytes:
    """Wrap GlassProxy Root CA PEM into a signed-format Apple .mobileconfig profile for 1-tap iOS install."""
    pem_bytes = cert_source if isinstance(cert_source, bytes) else cert_source.read_bytes()
    cert = x509.load_pem_x509_certificate(pem_bytes)

    der_bytes = cert.public_bytes(serialization.Encoding.DER)
    der_b64 = base64.b64encode(der_bytes).decode("ascii")
    # Deterministic UUIDs per certificate fingerprint so re-installing updates cleanly
    fp = hashlib.sha256(der_bytes).hexdigest()
    outer_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"com.bingsenlab.glassproxy.profile.{fp}"))
    inner_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"com.bingsenlab.glassproxy.rootca.{fp}"))

    plist = f"""<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key>
      <string>glassproxy-ca-cert.cer</string>
      <key>PayloadContent</key>
      <data>{der_b64}</data>
      <key>PayloadDescription</key>
      <string>GlassProxy Root CA certificate for HTTPS traffic inspection.</string>
      <key>PayloadDisplayName</key>
      <string>GlassProxy Root CA</string>
      <key>PayloadIdentifier</key>
      <string>com.bingsenlab.glassproxy.rootca.{inner_uuid}</string>
      <key>PayloadType</key>
      <string>com.apple.security.root</string>
      <key>PayloadUUID</key>
      <string>{inner_uuid}</string>
      <key>PayloadVersion</key>
      <integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key>
  <string>Installs the GlassProxy Root CA certificate. After installing, enable full trust under Settings &gt; General &gt; About &gt; Certificate Trust Settings.</string>
  <key>PayloadDisplayName</key>
  <string>GlassProxy Root CA</string>
  <key>PayloadIdentifier</key>
  <string>com.bingsenlab.glassproxy.profile.{outer_uuid}</string>
  <key>PayloadOrganization</key>
  <string>BingsenLab</string>
  <key>PayloadRemovalDisallowed</key>
  <false/>
  <key>PayloadType</key>
  <string>Configuration</string>
  <key>PayloadUUID</key>
  <string>{outer_uuid}</string>
  <key>PayloadVersion</key>
  <integer>1</integer>
</dict>
</plist>
"""
    return plist.encode("utf-8")


def render_onboarding_html(proxy_port: int, android_hash: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>GlassProxy Certificate Setup</title>
  <style>
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0; padding: 20px; font-family: -apple-system, BlinkMacSystemFont, "SF Pro Text", Roboto, sans-serif;
      background: #09090b; color: #f4f4f5; line-height: 1.5;
    }}
    .wrap {{ max-width: 520px; margin: 0 auto; }}
    h1 {{ font-size: 22px; margin: 0 0 6px; letter-spacing: -0.02em; }}
    p.sub {{ color: #a1a1aa; font-size: 14px; margin: 0 0 20px; }}
    .card {{
      background: #18181b; border: 1px solid #27272a; border-radius: 14px;
      padding: 16px; margin-bottom: 14px;
    }}
    .card h2 {{ font-size: 16px; margin: 0 0 8px; }}
    .btn {{
      display: block; width: 100%; text-align: center; text-decoration: none;
      background: #0ea5e9; color: #09090b; font-weight: 600; font-size: 15px;
      padding: 12px 16px; border-radius: 10px; margin: 10px 0;
    }}
    .btn.secondary {{ background: #27272a; color: #f4f4f5; font-size: 13px; padding: 9px 14px; }}
    ol {{ padding-left: 20px; margin: 8px 0 0; color: #d4d4d8; font-size: 13px; }}
    li {{ margin-bottom: 6px; }}
    code {{ background: #27272a; padding: 2px 6px; border-radius: 4px; font-size: 12px; color: #7dd3fc; }}
  </style>
</head>
<body>
  <div class="wrap">
    <h1>GlassProxy CA Setup</h1>
    <p class="sub">Install and trust the GlassProxy Root CA to inspect HTTPS traffic (Proxy Port <code>{proxy_port}</code>).</p>

    <div class="card">
      <h2>iOS / iPadOS (Safari)</h2>
      <a class="btn" href="/glassproxy.mobileconfig">Download iOS Profile (.mobileconfig)</a>
      <a class="btn secondary" href="/cert.pem">Fallback: Download Raw .pem</a>
      <ol>
        <li>Tap <strong>Allow</strong> when Safari prompts to download the configuration profile.</li>
        <li>Open <strong>Settings → Profile Downloaded → Install</strong> (enter passcode).</li>
        <li><strong>Critical Step 2:</strong> Open <strong>Settings → General → About → Certificate Trust Settings</strong> and turn <strong>ON</strong> full trust for <code>mitmproxy</code>.</li>
      </ol>
    </div>

    <div class="card">
      <h2>Android</h2>
      <a class="btn" href="/cert.cer">Download Android CA (.cer)</a>
      <a class="btn secondary" href="/android-system-cert">Download System CA ({android_hash}.0)</a>
      <ol>
        <li>Open <strong>Settings → Security → Encryption &amp; credentials → Install a certificate → CA certificate</strong>.</li>
        <li>Select the downloaded <code>glassproxy-ca-cert.cer</code> file.</li>
        <li>For Android 7+ Debug builds, add <code>network_security_config.xml</code> trusting user CAs (copy from GlassProxy desktop wizard).</li>
      </ol>
    </div>
  </div>
</body>
</html>"""


class CertPortalServer:
    """Strictly isolated, read-only LAN HTTP server for mobile QR certificate download.

    NEVER exposes control APIs, flows, or session tokens. Bound only when explicitly enabled.
    """

    def __init__(self, *, certs_dir: Path, get_proxy_port) -> None:
        self._certs_dir = certs_dir
        self._get_proxy_port = get_proxy_port
        self._runner: web.AppRunner | None = None
        self._site: web.TCPSite | None = None
        self._lock = asyncio.Lock()
        self.bound_port: int = 0
        self.running: bool = False

    def _load_public_cert_pem(self) -> bytes | None:
        return load_authoritative_public_cert_pem(self._certs_dir)

    def _build_app(self) -> web.Application:
        app = web.Application()

        async def index(_request: web.Request) -> web.Response:
            pem_bytes = self._load_public_cert_pem()
            if pem_bytes is None:
                return web.Response(text="CA certificate not generated yet", status=503)
            android_hash = compute_android_subject_hash_old(pem_bytes)
            html = render_onboarding_html(self._get_proxy_port(), android_hash)
            return web.Response(text=html, content_type="text/html", charset="utf-8")

        async def mobileconfig(_request: web.Request) -> web.Response:
            pem_bytes = self._load_public_cert_pem()
            if pem_bytes is None:
                return web.Response(text="CA certificate not found", status=404)
            data = build_ios_mobileconfig(pem_bytes)
            return web.Response(
                body=data,
                headers={
                    "Content-Type": "application/x-apple-aspen-config",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca.mobileconfig"',
                },
            )

        async def cert_pem(_request: web.Request) -> web.Response:
            pem_bytes = self._load_public_cert_pem()
            if pem_bytes is None:
                return web.Response(text="CA certificate not found", status=404)
            return web.Response(
                body=pem_bytes,
                headers={
                    "Content-Type": "application/x-pem-file",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca-cert.pem"',
                },
            )

        async def cert_cer(_request: web.Request) -> web.Response:
            pem_bytes = self._load_public_cert_pem()
            if pem_bytes is None:
                return web.Response(text="CA certificate not found", status=404)
            return web.Response(
                body=pem_bytes,
                headers={
                    "Content-Type": "application/x-x509-ca-cert",
                    "Content-Disposition": 'attachment; filename="glassproxy-ca-cert.cer"',
                },
            )

        async def android_sys(_request: web.Request) -> web.Response:
            pem_bytes = self._load_public_cert_pem()
            if pem_bytes is None:
                return web.Response(text="CA certificate not found", status=404)
            h = compute_android_subject_hash_old(pem_bytes)
            return web.Response(
                body=pem_bytes,
                headers={
                    "Content-Type": "application/x-pem-file",
                    "Content-Disposition": f'attachment; filename="{h}.0"',
                },
            )

        app.router.add_get("/", index)
        app.router.add_get("/glassproxy.mobileconfig", mobileconfig)
        app.router.add_get("/cert.pem", cert_pem)
        app.router.add_get("/cert.cer", cert_cer)
        app.router.add_get("/android-system-cert", android_sys)
        return app

    async def start(self, host: str = "0.0.0.0", port: int = 0) -> int:
        async with self._lock:
            if self.running:
                return self.bound_port
            self._runner = web.AppRunner(self._build_app(), access_log=None)
            await self._runner.setup()
            self._site = web.TCPSite(self._runner, host=host, port=port)
            await self._site.start()
            sockets = self._site._server.sockets  # type: ignore[union-attr]
            self.bound_port = int(sockets[0].getsockname()[1])
            self.running = True
            return self.bound_port

    async def stop(self) -> None:
        async with self._lock:
            self.running = False
            self.bound_port = 0
            if self._runner is not None:
                await self._runner.cleanup()
                self._runner = None
                self._site = None
