<div align="center">
  <img src="docs/assets/logo.png" alt="GlassProxy Logo" width="128" height="128" />
  <h1>GlassProxy</h1>
  <p><strong>Open-source desktop HTTPS, WebSocket &amp; SSE debugging proxy for macOS and Windows — powered by mitmproxy, with WireGuard mobile capture, VPN/TUN coexistence &amp; a built-in MCP Server for AI coding agents.</strong></p>

  <p>
    <a href="https://github.com/bingsenlab/glass-proxy/actions/workflows/ci.yml">
      <img src="https://github.com/bingsenlab/glass-proxy/actions/workflows/ci.yml/badge.svg" alt="CI" />
    </a>
    <a href="https://github.com/bingsenlab/glass-proxy/releases/latest">
      <img src="https://img.shields.io/github/v/release/bingsenlab/glass-proxy?display_name=tag" alt="Latest Release" />
    </a>
    <a href="LICENSE">
      <img src="https://img.shields.io/github/license/bingsenlab/glass-proxy" alt="MIT License" />
    </a>
    <img src="https://img.shields.io/badge/platform-macOS%20(arm64%20%7C%20x64)%20%7C%20Windows%20(x64)-1d1e1b" alt="Platforms" />
  </p>

  <p>
    <a href="https://bingsenlab.com/products/glass-proxy/">Website</a> ·
    <a href="https://bingsenlab.com/products/glass-proxy/compare/">Compare</a> ·
    <a href="https://bingsenlab.com/products/glass-proxy/mcp/">MCP Guide</a> ·
    <strong>English</strong> ·
    <a href="README.zh-CN.md">简体中文</a>
  </p>

  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="docs/assets/screenshot-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="docs/assets/screenshot-light.png" />
    <img src="docs/assets/screenshot-dark.png" alt="GlassProxy desktop workbench showing HTTPS, GraphQL, SSE, and WebSocket capture" width="100%" />
  </picture>
</div>

<details>
  <summary>More screenshots (Dark Theme · Light Theme GraphQL · Bilingual SSE Stream)</summary>
  <br />
  <p><strong>Dark Theme — HTTP/2 JSON Inspector</strong></p>
  <img src="docs/assets/screenshot-dark.png" alt="GlassProxy Dark Theme" width="100%" />
  <p><strong>Light Theme — Built-in GraphQL Viewer</strong></p>
  <img src="docs/assets/screenshot-light.png" alt="GlassProxy Light Theme with GraphQL Viewer" width="100%" />
  <p><strong>Bilingual UI (简体中文) — Zero-Delay SSE Stream Inspector</strong></p>
  <img src="docs/assets/screenshot-zh-dark.png" alt="GlassProxy Simplified Chinese SSE Stream Inspector" width="100%" />
</details>

---

**GlassProxy** (`glass-proxy`) is a free, MIT-licensed desktop network debugging workbench built with Tauri v2 (Rust), an isolated Python 3.12 `mitmproxy` sidecar, and React. Designed as a modern open-source alternative to Charles Proxy and Proxyman, it combines crash-safe OS proxy recovery, Surge/Clash TUN coexistence, turnkey Flutter & mobile capture, and native MCP/CLI tooling for Claude Code, Cursor, Antigravity, and Codex.

| Guide | What It Covers |
| :--- | :--- |
| [GlassProxy vs Charles, Proxyman & mitmproxy](https://bingsenlab.com/products/glass-proxy/compare/) | Fact-based comparison across licensing, platforms, TUN coexistence, mobile capture & MCP |
| [AI Coding Agents & Built-in MCP Server](https://bingsenlab.com/products/glass-proxy/mcp/) | Connecting Claude Code, Cursor, Antigravity & Codex via local `stdio` or opt-in LAN HTTP `/mcp` |
| [Surge / Clash TUN Coexistence & 5-Layer Guard](https://bingsenlab.com/products/glass-proxy/vpn-tun/) | Local Capture transparent redirection, Upstream Proxy chaining & `kill -9` proxy restoration |
| [Mobile & Flutter Capture Guide](https://bingsenlab.com/products/glass-proxy/mobile-capture/) | Built-in WireGuard QR tunnel for Flutter, `http://glass.local` CA portal, iOS Simulator & Android ADB |

---

## Installation

### macOS (Homebrew — Recommended)

```bash
brew install --cask bingsenlab/tap/glass-proxy
```

> Supports both **Apple Silicon (`arm64`)** and **Intel (`x64`)** Macs running macOS 12 Monterey or later. Official release builds are signed with a BingsenLab Apple Developer ID and notarized by Apple.

### Direct Download (macOS & Windows)

Download the latest installer from [GitHub Releases](https://github.com/bingsenlab/glass-proxy/releases/latest):

- **macOS (Apple Silicon)**: `GlassProxy_<version>_aarch64.dmg`
- **macOS (Intel)**: `GlassProxy_<version>_x64.dmg`
- **Windows (x64)**: `.msi` or `.exe` installer *(Windows builds are currently unsigned; click **More info → Run anyway** if Windows SmartScreen prompts).*

Verify download integrity against `SHA256SUMS.txt` attached to each release. Once installed, you can also update directly inside the app via **Settings → General → Software Updates** (Minisign-verified).

---

## Key Features

- **Full-Protocol Capture**: HTTP/1.1, HTTP/2, targeted HTTPS decryption (allowlist-first SSL rules or decrypt-all), WebSocket frames, and zero-delay streaming SSE (`text/event-stream`).
- **Crash-Safe OS Proxy Guard**: Five-layer failsafe recovery (cooperative shutdown, OS signals, Rust panic hook, Python `stdin` EOF watchdog that restores OS proxy even on `kill -9`, and boot-time self-healing) so your workstation never loses internet connectivity.
- **Coexists with VPN / TUN Tools**: Automatically detects TUN conflict (Surge Enhanced Mode / Clash TUN) and lets you hot-toggle OS-level **Local Capture** (mitmproxy transparent redirector with VPN/SSH exclusions) or chain an **Upstream Proxy**.
- **Mobile & Simulator Capture Suite**:
  - Built-in **WireGuard UDP tunnel** with scannable QR code (captures Flutter and proxy-unaware mobile apps)
  - LAN HTTP proxy + isolated read-only CA cert onboarding portal (`http://glass.local`)
  - **iOS Simulator** (`xcrun simctl`) one-click Root CA injection
  - **Android ADB** toolbox (`adb reverse`, device proxy toggle, `.0` system CA export)
- **Active Debugging Workbench**:
  - **Map Local & Map Remote** rewrite rules
  - **Async Request / Response Breakpoints** with live payload editing
  - **Host / DNS Mapping** (with `/etc/hosts` import) & **Network Throttling / Chaos** presets
  - **Compose & Replay**, side-by-side **Flow Diff**, **GraphQL Viewer**, **WebSocket Active Frame Injection**
  - **Protobuf / gRPC Decoder** (zero-dependency blind wire decode + `.proto` schema loader) & sandboxed **Python Decrypt Hooks**
  - **HAR 1.2 Import & Sanitized Export**, multi-session SQLite WAL + FTS5 archive with disk quotas & auto-pruning
  - **7-Language Code Export** (`cURL`, `fetch`, `axios`, `Python requests`, `Dart Dio`, `Go net/http`, `HTTPie`) & shareable **Rule Bundles**
- **Agent-Native CLI, Dual-Transport MCP Server & Agent Collaboration Hub (`glassproxy`)**:
  - **Attach-First CLI & Headless Daemon**: `glassproxy` automatically attaches to your running desktop GUI over a `0600` / user-ACL `runtime.json` with a default-deny 3-tier token model (`off` / `read` / `debug`), redaction-by-default, in-memory ephemeral mocks & SSL overrides, and `--allow-mutating` guardrails. Run `glassproxy daemon start` (with optional `--system-proxy` and `--mcp-lan`) or inspect saved SQLite + FTS5 sessions via `--offline`.
  - **Built-in Dual-Transport MCP Server (Local `stdio` + Same-LAN Cross-Device HTTP)**: Exposes 11 curated intent-level tools (`get_status`, `search_flows`, `inspect_flow`, `tail_flows`, `diff_flows`, `export_code`, `replay_flow`, `compose_request`, `set_temp_mock`, `clear_temp_mocks`, `toggle_ssl_domain`) over zero-port local `stdio` (`glassproxy mcp`) or an opt-in **Streamable HTTP** `/mcp` listener (`0.0.0.0:8889`, default off & persisted once enabled, guarded by a private-LAN peer IP allowlist, dedicated 256-bit Bearer token in `mcp_lan_secret.json`, `Origin`/`Host` anti-CSRF & DNS-rebinding checks, auth rate limiting, clamped permissions, and strict default redaction). Also includes an offline `stdio → HTTP` bridge (`glassproxy mcp --connect <url>`).
  - **GUI Agent Collaboration Hub & Debug Context**: Dedicated toolbar pill and 3-tab **Agent & MCP Hub** with live audit stream, ephemeral rule cleanup, one-click CLI/SKILL install & update, ready-to-copy MCP configs (Claude Code, Cursor, Antigravity, Codex, stdio bridge, `curl`), remote session management, `AGENT` flow tags, and one-click **Copy Agent Debug Context** (redacted, token-budgeted Markdown) in the flow context menu and inspector.
  - **Bundled Agent SKILL**: Run `glassproxy skill install` (offline, version-locked to your installed CLI) or `npx skills add bingsenlab/glass-proxy` to install the official `glass-proxy` skill (covering both MCP and CLI workflows) for `~/.agents/skills`, Claude Code, Cursor, and Codex; use `glassproxy skill status` / `glassproxy skill update` (and `glassproxy doctor`) to stay synced across upgrades without overwriting local edits.
- **In-App Auto-Updater**: Non-intrusive background and manual update checks with Minisign-verified installers (`macOS` `arm64`/`x64` & `Windows` `x64`), deadlock-free proxy routing (using `Upstream Proxy` when set or explicitly bypassing GlassProxy's local proxy), and crash-safe OS proxy, ADB, and sidecar teardown prior to restart.
- **Native Desktop UX & Multi-Theme Engine**: Switch between **Frosted Grid** (warm-graphite default) and **Prism Glass** (floating frosted-glass workbench with four paired atmospheres), each supporting `System` / `Light` / `Dark` modes with zero FOUC and semantic CodeMirror syntax highlighting; macOS overlay titlebar, bilingual UI (English / 简体中文), virtualized flow table, and native macOS monochrome menu bar tray.

---

## Architecture & Security

GlassProxy decouples the Tauri v2 Rust desktop host from a standalone Python 3.12 `mitmproxy` sidecar communicating over a loopback-only control plane (`127.0.0.1:0`) authenticated by a per-launch 64-hex token passed exclusively via `stdin`.

- Deep dive into the sidecar architecture, 5-layer proxy recovery, and storage engine: [docs/architecture.md](docs/architecture.md)
- Security model & private vulnerability reporting: [SECURITY.md](SECURITY.md)

---

## Development

### Prerequisites

- **Node.js** >= 22 & **pnpm** >= 10
- **Rust** >= 1.90 (`cargo`, `clippy`)
- **uv** (manages isolated Python 3.12 in `engine/.venv`)

### Setup & Run

```bash
# Install frontend & Python engine dependencies
pnpm install
pnpm engine:sync

# Launch Tauri desktop app in development mode
pnpm tauri dev
```

### Testing & Verification

```bash
# Cross-manifest version check
pnpm version:check

# Frontend typecheck, Vitest unit tests, and production bundle
pnpm typecheck
pnpm test
pnpm build

# Python sidecar pytest suite
pnpm engine:test

# Rust workspace unit tests, sidecar/CLI E2E tests, and strict clippy
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings
```

### Packaging Standalone Installers

```bash
# 1. Build PyInstaller --onedir Python sidecar and run isolated smoke test
pnpm engine:build

# 2. Build desktop installer (.dmg on macOS, .msi / .exe on Windows)
pnpm tauri:build
```

---

## Troubleshooting

- **HTTPS requests appear as encrypted tunnels**: Open **CA Cert** to install & trust the GlassProxy Root CA, then enable decryption for specific hosts via right-click or **SSL Rules** (allowlist mode is enabled by default to preserve SSL-pinned apps).
- **System Proxy shadowed by Surge / Clash Enhanced Mode (TUN)**: Switch to **Local Capture** (recommended) or configure your VPN's HTTP port in **Upstream Proxy**.
- **macOS Local Capture permission**: Approve the Mitmproxy Redirector Network Extension in **System Settings → Privacy & Security → Network Extensions**.

---

## Contributing & License

Contributions are welcome! Please read [CONTRIBUTING.md](CONTRIBUTING.md) before opening a Pull Request.

Released under the [MIT License](LICENSE) © 2026 [BingsenLab](https://github.com/bingsenlab). Built on top of the outstanding [mitmproxy](https://mitmproxy.org/) and [Tauri](https://tauri.app/) open-source ecosystems.
