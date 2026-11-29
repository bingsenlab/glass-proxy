# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on the `main` branch.

| Version | Supported |
| :--- | :---: |
| Latest (`0.1.x`) | :white_check_mark: |
| Older snapshots | :x: |

## Security Model & Boundaries

GlassProxy is a local network debugging and TLS inspection workbench. It is built around strict local-first security invariants:

- **Isolated Local Control Plane**: The Python engine control API (REST & WebSocket) binds strictly to `127.0.0.1:0` (ephemeral loopback port), enforces Tauri `Origin` allowlists, and authenticates every request with a per-launch 64-hex random Bearer token passed exclusively over `stdin` (never exposed in CLI `argv` or environment variables). WebSocket sessions use first-frame authentication.
- **No Control Plane Exposure on LAN**: Enabling LAN proxy listening (`0.0.0.0:8888`) or WireGuard (`0.0.0.0:51820`) never exposes control APIs, captured flows, or session tokens. The optional LAN certificate onboarding server exposes only read-only certificate downloads and the setup HTML page.
- **Local-Only Root CA Key Material**: Your GlassProxy Root CA keypair is generated locally in your OS user application data directory and never leaves your machine. GlassProxy defaults to targeted **SSL Allowlist** mode rather than blanket TLS interception.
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
