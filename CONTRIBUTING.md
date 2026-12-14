# Contributing to GlassProxy

Thank you for your interest in contributing to **GlassProxy**!

## Development Prerequisites

- **Node.js** >= 22 and **pnpm** >= 10
- **Rust** pinned via `rust-toolchain.toml` (`cargo`, `clippy`, `rustfmt`; managed automatically by `rustup`)
- **uv** (manages the isolated Python 3.12 environment in `engine/.venv`)

## Getting Started

```bash
git clone https://github.com/bingsenlab/glass-proxy.git
cd glass-proxy

# Install frontend and Python sidecar dependencies
pnpm install
pnpm engine:sync

# Launch Tauri desktop app in development mode
pnpm tauri dev
```

## Project Layout

- `src/` — React 19 + TypeScript + Tailwind CSS v4 + Zustand + CodeMirror 6 frontend
- `src-tauri/` — Tauri v2 Rust host (sidecar lifecycle, OS proxy guard, CA cert management, tray, mobile helpers)
- `engine/` — Python 3.12 `mitmproxy` sidecar (aiohttp control API, SQLite WAL + FTS5, BlobStore, rules & hooks)
- `scripts/` — Build, version synchronization, signing/notarization, and Homebrew Cask scripts
- `docs/` — Architecture documentation and assets

## Verification Checklist

Before opening a Pull Request, please ensure all checks pass locally:

```bash
# Version consistency across manifests
pnpm version:check

# Frontend typecheck, unit tests, and production bundle
pnpm typecheck
pnpm test
pnpm build

# Python sidecar test suite
pnpm engine:test

# Rust workspace tests and strict clippy check
cargo test --workspace
pnpm rust:check

# Optional on macOS (after `brew install mingw-w64 && rustup target add x86_64-pc-windows-gnu`):
# verify Windows #[cfg(windows)] branches and type layouts locally before pushing
pnpm rust:check:win
```

If your changes touch PyInstaller packaging (`engine/packaging/` or `scripts/build-engine.mjs`), also run:

```bash
pnpm engine:build
```

## Coding & PR Guidelines

- Keep Pull Requests focused on a single bug fix or feature.
- Add or update unit/integration tests covering behavioral changes.
- Preserve GlassProxy's security invariants (loopback-only control plane, no secrets in CLI `argv`, strict proxy restoration on error/exit) documented in [SECURITY.md](SECURITY.md) and [docs/architecture.md](docs/architecture.md).
- Update both `src/i18n/en.ts` and `src/i18n/zh-CN.ts` when introducing user-facing UI strings.
- For security-sensitive issues, please follow [SECURITY.md](SECURITY.md) instead of opening a public Issue.
