# Changelog

All notable changes to **GlassProxy** will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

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
