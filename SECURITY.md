# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on the `main` branch.

| Version | Supported |
| :--- | :---: |
| Latest (`0.2.x` / `0.3.x`) | :white_check_mark: |
| Older snapshots | :x: |

## Security Model & Boundaries

GlassProxy is a local network debugging and TLS inspection workbench. It is built around strict local-first security invariants:

- **Isolated Local Control Plane & 3-Tier Token Model**: The Python engine control API (REST & WebSocket) binds strictly to `127.0.0.1:0` (ephemeral loopback port), enforces Tauri `Origin` allowlists, and separates callers into three privilege tiers:
  - `host_token` (Rust host memory only, passed over `stdin`): required for sensitive key-transfer endpoints and hot-updating CLI/Agent access policies.
  - `session_token` (Rust host + WebView renderer memory only, passed over `stdin`): full desktop workbench API & WebSocket access.
  - `cli_token` (published atomically to `<root_dir>/runtime.json` with `0600` Unix permissions / current-user Windows DACL; rotated on restart, when switching access to `off`, or on manual rotation, and removed when access is `off` or on exit): rejects any browser `Origin` header, enforces a **default-deny route policy** governed by `off` / `read` / `debug` access modes, permanently blocks private key endpoints, custom Python Decrypt Hook writes/execution, global SSL `mode: all` (and blanket `*`) switches, and bulk persistent rule overwrites.
- **Redaction-by-Default & Mutating Request Guardrails for CLI / Agents**: External CLI queries automatically redact sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, etc.), query secrets, and JSON credential keys while preserving length hints; unredacted overrides (`--no-redact` / `--reveal-header`) can be locked out globally via `allow_cli_unredacted = false`. Mutating `replay` / `compose` methods (`POST`/`PUT`/`PATCH`/`DELETE`) require explicit `--allow-mutating` confirmation and block requests targeting GlassProxy's own control port.
- **No Control Plane Exposure on LAN**: Enabling LAN proxy listening (`0.0.0.0:8888`) or WireGuard (`0.0.0.0:51820`) never exposes control APIs, captured flows, or session tokens. The optional LAN certificate onboarding server exposes only read-only certificate downloads and the setup HTML page.
- **Local-Only Root CA & WireGuard Key Material**: Your GlassProxy Root CA keypair and WireGuard tunnel keypair are generated locally in your OS user application data directory and are never uploaded or exposed on LAN. The only exceptions are explicit user-initiated Root CA or WireGuard keypair backup export and replacement import for reusing the same trust/tunnel identity across trusted personal computers: all sensitive key-transfer endpoints are locked behind a native desktop-host-only `stdin`-negotiated token (never accessible to the WebView renderer or ordinary REST clients), read/collect key files and passwords exclusively via native OS dialogs (never passing the Root CA private key, CA passwords, or WireGuard server private key / full backup through WebView JavaScript), verify the active sidecar instance and exact certificate fingerprint or server+client public key pair across confirmation, and require explicit approval in a native OS alert before exporting (`0600` on Unix) or replacing active key material on disk. Separately, the Mobile Connect WireGuard QR/config view (`/api/v1/wireguard/config`) intentionally renders the mobile peer's client `.conf` (including the peer client `PrivateKey`) so you can scan the QR code or copy it into the official WireGuard mobile app. GlassProxy defaults to targeted **SSL Allowlist** mode rather than blanket TLS interception.
- **Rule Bundle & Decrypt Hook Sandboxing**: Importing shareable Rule Bundles isolates executable Python `decrypt_hooks` by default unless explicitly opted in. Custom decrypt hooks execute in an isolated subprocess with strict timeouts, output size caps, and a restricted import allowlist (blocking `os`, `subprocess`, `socket`, and file I/O).
- **Crash-Safe OS Proxy Recovery**: Multi-layer failsafe recovery restores your OS proxy settings automatically on clean exit, signals, Rust panic, sidecar crash, or unexpected process kill.

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub Issues or Pull Requests.

Instead, report vulnerabilities confidentially using **GitHub Private Vulnerability Reporting**:

- Open a private security advisory at: <https://github.com/bingsenlab/glass-proxy/security/advisories/new>

Please include:
1. Affected version, OS, and architecture (macOS arm64/x64 or Windows x64).
2. Clear reproduction steps or a minimal proof of concept.
3. Expected security impact and any suggested remediation.

We aim to acknowledge new reports within **72 hours** and coordinate disclosure once a fix is verified and released.
