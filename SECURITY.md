# Security Policy

## Supported Versions

Security fixes are applied to the latest minor release on the `main` branch.

| Version | Supported |
| :--- | :---: |
| Latest (`0.3.x` / `0.4.x`) | :white_check_mark: |
| Older snapshots | :x: |

## Security Model & Boundaries

GlassProxy is a local network debugging and TLS inspection workbench. It is built around strict local-first security invariants:

- **Isolated Local Control Plane & 3-Tier Token Model**: The Python engine control API (REST & WebSocket) binds strictly to `127.0.0.1:0` (ephemeral loopback port), enforces Tauri `Origin` allowlists, and separates callers into three privilege tiers:
  - `host_token` (Rust host memory only, passed over `stdin`): required for sensitive key-transfer endpoints and hot-updating CLI/Agent access policies.
  - `session_token` (Rust host + WebView renderer memory only, passed over `stdin`): full desktop workbench API & WebSocket access.
  - `cli_token` (published atomically to `<root_dir>/runtime.json` with `0600` Unix permissions / current-user Windows DACL; rotated on restart, when switching access to `off`, or on manual rotation, and removed when access is `off` or on exit): rejects any browser `Origin` header, enforces a **default-deny route policy** governed by `off` / `read` / `debug` access modes, permanently blocks private key endpoints, custom Python Decrypt Hook writes/execution, global SSL `mode: all` (and blanket `*`) switches, and bulk persistent rule overwrites.
- **Redaction-by-Default & Mutating Request Guardrails for CLI / Agents**: External CLI and MCP queries automatically redact sensitive headers (`Authorization`, `Cookie`, `Set-Cookie`, `X-Api-Key`, etc.), query secrets, and JSON credential keys while preserving length hints; unredacted overrides (`--no-redact` / `--reveal-header`) can be locked out globally via `allow_cli_unredacted = false`. Mutating `replay` / `compose` methods (`POST`/`PUT`/`PATCH`/`DELETE`) require explicit confirmation (`--allow-mutating` / `allow_mutating: true`) and block requests targeting GlassProxy's own control plane or active MCP port.
- **No Control Plane Exposure on LAN & Isolated Opt-In LAN MCP Server**: Enabling LAN proxy listening (`0.0.0.0:8888`) or WireGuard (`0.0.0.0:51820`) never exposes control APIs (`/api/v1/*`), captured flows, or session tokens. The optional LAN certificate onboarding server exposes only read-only certificate downloads and the setup HTML page. When you explicitly enable **LAN Cross-Device MCP** (off by default on fresh installs, persisted once toggled, default port `8889`), a dedicated Rust **Streamable HTTP** `/mcp` server exposes only the 11 curated intent-level MCP tools while keeping Python's control plane strictly on `127.0.0.1:0`. The LAN MCP endpoint enforces six defense layers:
  1. **Private-LAN Peer IP Allowlist**: accepts only loopback, RFC1918 private ranges, link-local, RFC6598 (`100.64.0.0/10`, Tailscale/WireGuard), and IPv6 ULA/link-local peers.
  2. **Dedicated 256-Bit Bearer Token & Rate Limiting**: persisted in owner-only `<root_dir>/mcp_lan_secret.json` (`0600` on Unix / current-user + SYSTEM DACL on Windows, also added to rewrite-rule protected paths), verified via constant-time comparison with per-IP auth-failure throttling (`429`).
  3. **Browser CSRF & DNS-Rebinding Defense**: rejects any request carrying a browser `Origin` header (`403`) and validates `Host` against `localhost`, private IP literals, and `<hostname>.local` (`403`).
  4. **Strict Payload & Transport Bounds**: caps request bodies at `1 MiB` (`413`), rejects legacy SSE `GET /mcp` (`405`), and tracks stateful `Mcp-Session-Id` clients with one-click GUI disconnect and immediate invalidation on token rotation.
  5. **Clamped Permissions & Redaction Lock**: effective LAN MCP permissions are always clamped by global `agent_access_mode` (`min(global, lan)` — switching global to `Off` immediately stops/rejects LAN MCP), `set_temp_mock` accepts inline or map-remote rules only (zero host file reads), and `mcp_lan_allow_unredacted` defaults to `false` so credentials never traverse plaintext LAN HTTP unless explicitly unlocked.
  6. **Loopback & Own-LAN SSRF Guard**: For embedded GUI and Headless Daemon MCP listeners, proxy requests (including Host Mapping / DNS-resolved targets and connected peers) and `replay`/`compose` block GlassProxy's active MCP listener port alongside the control plane port. Standalone `glassproxy mcp --lan` keeps `host_token` host-only and relies on mandatory Bearer auth, private-LAN IP filtering, and Origin/Host defenses.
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
