# Changelog

All notable changes to **GlassProxy** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.4.3] - 2026-12-22

### Added
- **5-Stage Request Timings & Summary / Waterfall Panel**: Captures per-request `DNS + TCP`, `TLS`, `Send`, `TTFB`, and `Download` timings plus connection reuse detection (`Reused`) and response throughput in `Overview`, with backward-compatible SQLite storage and HAR 1.2 timings round-trip. Added an aggregated **Summary & Chart** panel showing status distribution, transfer totals, latency percentiles (Span / Avg / P50 / P95 / Slowest), content-type breakdown, and a virtualized interactive waterfall chart for either the current filtered list or any selected Structure tree node.
- **Structure Tree View, Focus & Exclude Scopes, and Negated Search**: Switch the flow workspace between **Sequence** and **Structure** (`scheme://host[:port]` → path hierarchy, separating `ws`/`wss` from `http`/`https`) with virtualized rendering, keyboard navigation, and node context menus (Focus, Exclude, SSL decrypt/bypass, Rewrite / Map Local / Map Remote / Breakpoint prefill, and node HAR export). Added persistent view-level **Focus** (pinning focused hosts and collapsing others into `Other Hosts`) and **Exclude** (soft-hiding noise without deleting SQLite records or affecting CLI/MCP), plus symmetric `path:`, `-host:`, and `-path:` search filters.
- **WebSocket & SSE Inspector Upgrades**: Automatically detects and decompresses GZIP and Zlib binary WebSocket frames with bounded safety caps for readable list previews and keyword search while preserving lossless raw bytes in storage. Upgraded WebSocket frame details to `CodeEditorView` with `Auto / JSON / Text / Hex / Protobuf` views and `Auto / Raw / GZIP / Zlib / Raw Deflate / Brotli` decode selectors, and virtualized both WebSocket and SSE message lists with auto-follow controls.
- **Fine-Grained Rewrite Rules & One-Click No Caching**: Added a **Rewrite** tab in Rules for in-place `request`/`response` header set/remove, query param set/remove, status code override, and bounded text/regex body replacement (included in Rule Bundle import/export and context-menu prefill). Added a one-click **No Caching** toggle (global or pattern-scoped) in Debug Tools to strip cache validators and prevent `304` responses.

## [0.4.2] - 2026-12-18

### Added
- **Jump to latest** returns you to incoming requests and resumes automatic scrolling. When you scroll up, the table keeps your reading position as new requests arrive, even as older rows leave the 50,000-row window.
- **Flow Diff** lets you search loaded requests by request number (for example, `#42`), method, host or path. Browse 50 results per page, move with the arrow keys and press Enter to select.

### Changed
- **Live capture** processes incoming requests in batches with fewer table scans and unnecessary redraws. Sidebar counts refresh without overlapping queries.
- **The status bar** shows the LAN IPv4 address when available, the proxy port and a separate **Local only** or **LAN allowed** indicator. Displaying a LAN address does not enable LAN access.

### Fixed
- Limited memory growth while a flow query stalls during heavy traffic. Improved how filtered results and WebSocket and SSE events catch up after a reconnect.
- Aligned macOS window controls with the toolbar and extended the drag area to the gaps between controls. The capture setup buttons now stack vertically in both English and Simplified Chinese.
- The Agent hub recognizes an installed CLI even when the desktop app cannot find it on its own PATH. It shows the installation path and explains how to check the command in a new terminal.

## [0.4.1] - 2026-12-15

### Changed
- **Refreshed App & Brand Icon Suite ("The Observer")**:
  - Replaced the application icon set with the new snowy-owl monocle identity (`GET 200` on large sizes, simplified green checkmark on small sizes) across macOS (`src-tauri/icons/icon.icns` with Apple HIG safe margin and drop shadow), Windows multi-DPI (`src-tauri/icons/icon.ico` covering 16px–256px layers), desktop PNGs, web favicon (`public/favicon.png`), and README logo (`docs/assets/logo.png`).
  - Updated the macOS monochrome menu bar template icon (`src-tauri/icons/tray-template.png`) to a matching snowy-owl silhouette and included vector master sources (`docs/assets/glass-proxy-observer*.svg`, `src-tauri/icons/tray-template.svg`).
- **Rust Toolchain & Runtime Refinements**:
  - Pinned Rust `1.100.0` via `rust-toolchain.toml` across local development and GitHub Actions CI/Release workflows, tightened Clippy `enum-variant-size-threshold` to 128 bytes with Windows cross-target verification, wrapped `AppPaths` behind `Arc<AppPathsInner>`, and boxed `RuntimeInfo` in `ReadyHandshakeFile`.

## [0.4.0] - 2026-12-14

### Added
- **Built-In Dual-Transport MCP Server (`glassproxy mcp`)**:
  - Added a native Rust MCP Server in `crates/glass-core/src/mcp` exposing 11 curated intent-level tools (`get_status`, `search_flows`, `inspect_flow`, `tail_flows`, `diff_flows`, `export_code`, `replay_flow`, `compose_request`, `set_temp_mock`, `clear_temp_mocks`, `toggle_ssl_domain`) with MCP tool annotations, protocol negotiation (`2025-11-25` / `2025-06-18` / `2025-03-26` / `2024-11-05`), and shared `EngineClient` / `doctor` / `diff` / `redaction` primitives.
  - **Local `stdio` Mode (`glassproxy mcp`)**: Zero-port local MCP server that auto-attaches to the running GlassProxy desktop app or headless daemon (logging strictly to `stderr`).
  - **Same-LAN Cross-Device Streamable HTTP (`/mcp`)**: Opt-in isolated HTTP MCP listener (default off on fresh install, persisted once enabled; default port `8889`, default `Debug` permission level clamped by Global Agent Access) hosted directly inside the desktop app, `glassproxy daemon start --mcp-lan`, or standalone `glassproxy mcp --lan` (plus loopback `glassproxy mcp --transport http`), keeping Python's control plane strictly loopback-only (`127.0.0.1:0`).
  - **6-Layer LAN MCP Security Guard**: Private-LAN peer IP allowlist (loopback, RFC1918, link-local, `100.64.0.0/10` Tailscale/WireGuard, IPv6 ULA/link-local), dedicated owner-only 256-bit Bearer token (`mcp_lan_secret.json`, `0600` / protected Windows DACL, added to rewrite-rule protected paths) with constant-time validation and per-IP failure throttling (`429`), browser `Origin` rejection (`403`), `Host` anti-DNS-rebinding check (`403`), `1 MiB` request body cap (`413`), stateful `Mcp-Session-Id` lifecycle (`DELETE /mcp`, `GET /mcp -> 405`), default strict LAN redaction (`mcp_lan_allow_unredacted = false`), inline/map-remote-only `set_temp_mock`, and loopback SSRF blocking for the active MCP port.
  - **Offline `stdio → HTTP` Bridge**: Added `glassproxy mcp --connect <url>` (`--token` / `GLASSPROXY_MCP_TOKEN`) for clients that only speak local `stdio` MCP to connect seamlessly across LAN.
- **GUI Agent & MCP Collaboration Hub**:
  - Added a top-toolbar **Agent / LAN MCP** status pill (showing access mode, active LAN MCP port, connected remote client count, or ephemeral rule count) and a 3-tab **Agent & MCP Hub** modal (`Overview & Audit`, `MCP Connect`, `CLI & SKILL`) linked from both the toolbar and Settings.
  - Added real-time **Agent Audit Stream** (`GET/DELETE /api/v1/agent/activity` + session-only `agent.activity` WebSocket push) showing CLI, local `stdio`, and LAN HTTP tool invocations with peer IP, transport, client name, status, and latency.
  - Added one-click **MCP Client Config Generators** (Claude Code CLI/JSON, Cursor, Antigravity, Codex, stdio Bridge, `curl`) with LAN IP / `<hostname>.local` mDNS switcher, Bearer token reveal/copy/rotate, live remote session kick, and one-click CLI PATH & official SKILL install/update/reset.
- **Flow Workbench Agent Enhancements & Updated SKILL**:
  - Added `AGENT` inline badges on flows created or matched by agent replays, probes, and ephemeral mocks.
  - Added redacted, token-budgeted **Copy Agent Debug Context** (`GET /api/v1/flows/{id}/debug-context`) in both the flow right-click context menu and Flow Inspector header.
  - Updated bundled `skills/glass-proxy/SKILL.md` with an MCP tool workflow mapping alongside CLI guidance.

## [0.3.2] - 2026-12-10

### Added
- **Multi-Theme System & `Prism Glass` Visual Theme**:
  - Added theme preset registry (`src/styles/themes.ts`) supporting **Frosted Grid** (default warm-graphite studio aesthetic, preserved pixel-identically) and **Prism Glass** (full-window ambient backdrop, floating thick frosted-glass islands, pill controls, atmosphere-linked dialogs/popovers, neutral raised white-glass active states, and breathing spectrum recording indicator), each supporting independent `System` / `Light` / `Dark` modes with zero-FOUC bootstrap (`public/theme-init.js`).
  - Added four curated **Prism Glass** Backdrop × Spectrum atmospheres (`Sage × Coral`, `Neutral × Aurora`, `Frost × Olive`, `Rose × Mint`), interactive visual theme/atmosphere previews in **Settings → Appearance**, semantic CSS-variable CodeMirror 6 syntax highlighting (`@lezer/highlight`), and `prefers-reduced-transparency` / `prefers-reduced-motion` / `forced-colors` accessibility fallbacks — strictly offline with zero external font or CDN requests.
- **Unified UI Primitives Across Modals, Popovers & Inspector**:
  - Migrated legacy hand-written buttons, inputs, selects, textareas, and badges across feature modals (`MobileConnectModal`, `RulesModal`, `BreakpointsModal`, `BreakpointEditorModal`, `ComposeModal`, `DiffModal`, `ProtoSchemasModal`, `DecryptHooksModal`, `SslRulesModal`, `LocalCaptureModal`, `UpstreamProxyModal`), toolbar popovers (`TopToolbar`, `SearchBar`), `FilterSidebar`, and Inspector tabs (`BodyViewer`, `HeadersTab`, `SseStreamTab`, `WsMessagesTab`) onto `@/components/ui` primitives so every theme preset stays visually consistent across the entire workbench.

### Fixed
- **In-App Updater & Proxy/Lock Hardening**:
  - Guarded macOS in-app installation against unpackaged binaries (`UPDATER_UNPACKAGED_BINARY`), enforced verified OS proxy restoration before stopping the sidecar (`UPDATER_PROXY_RESTORE_FAILED`), preserved `AppInstanceLock` across recoverable macOS install failures, released the Windows instance lock cleanly in `on_before_exit` without hiding the desktop window on install error, and serialized update checks/installations against `expectedVersion` and concurrent proxy/engine commands.
  - Hardened update downloads with live proxy re-resolution (`Proxy::custom_http_auth`), OS root CAs (`rustls-tls-native-roots`), connect/read timeouts, a 512 MiB payload cap, accurate `verifying` progress reporting, and `windows-x86_64-msi` target support alongside pure-Node Ed25519 + BLAKE2b-512 Minisign signature and `version:` verification in `scripts/render-updater-manifest.mjs`.
- **Floating Context Menu & UI Primitive Cascade**:
  - Portaled `FlowContextMenu` to `document.body` so ancestor `backdrop-filter` containing blocks never offset or clip right-click menus, aligned absent-`matchMedia` dark-mode fallback with `public/theme-init.js`, and guarded default width/height/padding utility classes in `Input`, `Select`, and `Button` against Tailwind v4 cascade overrides.

## [0.3.1] - 2026-12-10

### Added
- **In-App Auto-Updater (Tauri v2 + Minisign)**:
  - Added in-app update checks with Minisign-verified installers, release notes preview, live download progress, and automatic installation/restart for macOS (`aarch64` / `x64`) and Windows (`x64` NSIS passive mode), while keeping WebView CSP strictly local.
  - Added **Deadlock-Free Proxy Routing** for updater requests: automatically uses the configured `upstream_proxy` when present, or explicitly bypasses GlassProxy's own local System Proxy (`no_proxy`) to avoid self-interception loops during capture or network chaos.
  - Added **Crash-Safe Update Teardown**: downloads and verifies the Minisign signature before touching active capture, then restores OS System Proxy and managed Android ADB proxies, stops the Python sidecar, and explicitly releases `AppInstanceLock` prior to binary replacement and relaunch.
  - Added non-intrusive desktop update UX: delayed background check after startup (toggleable in **Settings → General → Software Updates**), manual check button, version/update pill in StatusBar, toolbar settings indicator dot, and `UpdateModal` with skip-this-version and official GitHub Releases fallback download.
- **Release CI Updater Manifest Pipeline**:
  - Normalized macOS dual-arch updater archives (`GlassProxy_<ver>_aarch64.app.tar.gz` / `GlassProxy_<ver>_x64.app.tar.gz` + `.sig`), isolated `createUpdaterArtifacts` behind `src-tauri/tauri.bundle.updater.json` so local builds without a private key stay unaffected, and added `scripts/render-updater-manifest.mjs` to publish a verified multi-platform `latest.json` on GitHub Releases.

## [0.3.0] - 2026-12-10

### Added
- **Cargo Workspace & Shared `glass-core` Runtime**: Split zero-Tauri Rust core (`crates/glass-core`), native CLI binary (`crates/glass-cli` / `glassproxy`), and desktop host (`src-tauri`) sharing a single `AppPaths`, `AppInstanceLock`, `ProxyGuard`, and `EngineManager`.
- **Attach-First `glassproxy` CLI & Headless Daemon**:
  - Automatic attach to a running GlassProxy GUI via permission-restricted `runtime.json` (`0600` / Windows current-user ACL) with PID and health verification.
  - Headless daemon (`glassproxy daemon start` / `stop` / `--foreground`) with optional explicit `--system-proxy` backed by the full 5-layer crash-safe `ProxyGuard`, plus strict single-instance conflict diagnostics.
  - Complete agent-friendly CLI commands (`status`, `doctor`, `flows list|get|tail|diff|export`, `ssl list|enable|disable|clear-ephemeral`, `mock list|add|remove|clear`, `replay`, `compose`, `sessions list|new`, `skill install|status|update|show`) with unified `--json` envelopes, stable exit codes, and `--offline` read-only SQLite + FTS5 + Blob history queries.
- **3-Tier Security Model, Default Redaction & Ephemeral Rules**:
  - Added scoped `cli_token` with default-deny route policy (`off` / `read` / `debug`, defaulting to `debug`) and zero-restart hot policy updates / token rotation via `host_token`.
  - Added unified redaction (`redaction.py` + Rust offline parity) for sensitive headers, query secrets, and JSON credential keys with length hints, `--reveal-header` / `--no-redact` overrides governed by `allow_cli_unredacted`, and `--allow-mutating` guardrails on mutating `replay`/`compose` requests.
  - Added in-memory `ephemeral` Map Local / Map Remote rules (with optional `--ttl` and priority over persisted rules) and in-memory `ephemeral` per-domain SSL overrides.
- **Minimal GUI Escape Hatches**: Added live **CLI / Agent Local Access** controls (`Off` / `Read-Only` / `Debug`, unredacted toggle, token rotation, and CLI PATH installation) in Settings, plus temporary rule badges and one-click clear banners in Rewrite Rules and SSL Rules modals.
- **Bundled Official Agent SKILL & Installer Distribution**: Added `skills/glass-proxy/SKILL.md` embedded into `glassproxy` for offline `glassproxy skill install|status|update` (with SHA-256 managed metadata tracking for seamless version upgrades, local-modification protection, and `glassproxy doctor` drift warnings), compatible with `npx skills add bingsenlab/glass-proxy`, and bundled `glassproxy` inside macOS `.app` (auto-linked via Homebrew Cask `binary`) and Windows installers.

### Fixed
- **WireGuard Hot-Reload UDP Teardown**: Explicitly await `WireGuardServer.wait_closed()` when stopping a WireGuard server during key import hot-reload, rollback, or rapid toggle so same-port UDP rebinds never race with Tokio socket release.
- **Windows Detached Daemon Pipe Inheritance**: Clear `HANDLE_FLAG_INHERIT` on parent stdio handles before spawning the detached background daemon so Windows callers capturing stdout/stderr never hang waiting for EOF.

## [0.2.0] - 2026-12-04

### Added
- **Upload Attachment Inspection & Export**: Multipart/form-data attachment extraction (including Dio and RFC 5987 UTF-8 filenames, magic-byte sniffing, and image dimensions), inline image preview with lightbox zoom, and native OS save dialog export.
- **Android ADB Quick Capture & Proxy Guard**: First-class USB Android capture entry in the top toolbar and Mobile Connect modal with automatic device discovery, one-click `adb reverse` + global proxy configuration, and crash-safe `AdbProxyGuard` teardown on exit.
- **WireGuard Persistence & Cross-Machine Key Sharing**: Automatic WireGuard tunnel restoration across restarts plus host-only keypair export/import so multiple workstations can share one tunnel without re-scanning on mobile devices.
- **Desktop Root CA Export / Import**: Password-encrypted PKCS#12 (`.p12`) Root CA export and validated `.p12`/`.pfx`/`.pem` import behind a stdin-negotiated host-only token, with in-memory TLS handshake verification, atomic rollback, off-loop `CertStore` hot-swap, and an empty-state CA management shortcut.
- **Continuous UI Transitions & Popover Polish**: Added `MotionPrimitives` for smooth sidebar collapse, collapsible sections, and sliding tab indicators; refined `PopoverPanel` with ease-out fade/slide transitions, rotating trigger chevrons, non-Popover WebView fallback handling, and cleaner Sessions menu rows.
- **Automatic Empty Session & HAR Cleanup**: Unpinned 0-request sessions are skipped on session rotation, removed on graceful shutdown and storage pruning, and empty 0-entry HAR imports are rejected with HTTP 400.
- **Single-Instance Kernel Lock**: Added `AppInstanceLock` to prevent conflicting concurrent GlassProxy instances from fighting over proxy and guard state.

### Fixed
- **Non-Decrypted QUIC / UDP / TCP Passthrough & macOS Proxy Teardown**: Hardened non-decrypted passthrough stability, tightened Local Capture default process exclusions, and improved macOS system proxy and `Mitmproxy Redirector` cleanup paths.
- **Mobile WireGuard QR Scanning**: Replaced pixelated PNG QR codes with integer-viewBox SVG rendering, ISO 4-module quiet zones, `ECL=L` error correction for WireGuard payloads, click-to-zoom preview, and IPv6 host bracketing.
- **Popover Positioning & CSS Cascade Glitches**: Synced pre-paint positioning and top/bottom placement detection in `PopoverPanel` and fixed `:where(:popover-open)` selector cascade ordering so popovers settle smoothly without snapping back.

## [0.1.0] - 2026-11-29

### Added
- **Full-Protocol Network Capture**: HTTP/1.1, HTTP/2, targeted HTTPS decryption (allowlist-first SSL rules + passthrough tunnels), WebSocket frames (with active bidirectional frame injection), and zero-delay SSE (`text/event-stream`) inspection.
- **Crash-Safe 5-Layer OS Proxy Guard**: Cooperative shutdown, signal handling, Rust panic hook, Python `stdin` EOF watchdog (restores OS proxy even on `kill -9`), and boot-time dirty-state self-healing.
- **VPN / TUN Coexistence**: Hot-toggle Layer 4 **Local Capture** (`Mitmproxy Redirector` with VPN/SSH process exclusions) and **Upstream Proxy** chaining.
- **Mobile & Simulator Capture Suite**: Built-in **WireGuard** UDP tunnel with scannable QR code, LAN HTTP proxy + isolated CA cert onboarding portal (`http://glass.local`), iOS Simulator (`xcrun simctl`) one-click CA injection, and Android ADB `reverse` / proxy / `.0` system-cert export.
- **Active Debugging Workbench**:
  - Map Local & Map Remote rewrite rules
  - Async Request / Response Breakpoints with live payload editing
  - Host / DNS Mapping (with `/etc/hosts` import) & Network Throttling / Chaos injection
  - Request Compose & Replay, side-by-side Flow Diff, GraphQL Viewer
  - Zero-dependency Protobuf / gRPC Decoder (blind wire decode + `.proto` schema loader)
  - Sandboxed Python Decrypt Hooks
  - HAR 1.2 Import & Sanitized Export, multi-session SQLite WAL + FTS5 archive with disk quotas
  - 7-language Code Export (`cURL`, `fetch`, `axios`, `Python requests`, `Dart Dio`, `Go net/http`, `HTTPie`) & shareable Rule Bundles
- **Native Desktop UX**: Frosted Grid warm-graphite design system, tri-state theme (`System` / `Light` / `Dark`), English / 简体中文 bilingual UI & system tray, macOS overlay titlebar + monochrome menu bar template icon.
- **Packaging & Distribution**: Standalone PyInstaller `--onedir` sidecar, macOS Apple Silicon (`aarch64`) + Intel (`x64`) Developer ID signed & Apple notarized DMGs, Windows `x64` installers, and Homebrew Cask (`bingsenlab/tap/glass-proxy`).
