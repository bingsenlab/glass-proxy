# GlassProxy Architecture

GlassProxy separates desktop integration, network capture, and UI rendering into three loosely coupled layers so heavy packet processing never stalls the desktop UI and engine crashes can never leave your OS proxy broken.

## System Overview

```mermaid
flowchart LR
    subgraph Sources["Traffic Sources & Agents"]
        LocalApp["Local Apps / Browsers"]
        Mobile["iOS / Android Devices & Simulators"]
        RemoteAgent["LAN Coding Agents (Claude Code / Cursor / Antigravity / Codex)"]
    end

    subgraph Desktop["Desktop / Headless Host (Rust Cargo Workspace)"]
        Core["glass-core (AppPaths / InstanceLock / RuntimeFile / ProxyGuard / EngineManager / EngineClient / MCP Server)"]
        Tauri["src-tauri (Desktop Host / Tray / IPC / Opt-In LAN MCP :8889)"]
        CLI["glass-cli (glassproxy CLI / stdio & HTTP MCP / Bridge / Headless Daemon / --offline SQLite)"]
    end

    subgraph UI["Frontend Workbench (React 19 + TS / src)"]
        Toolbar["Overlay Titlebar, Capture Controls & Agent Hub"]
        Sidebar["Protocol / Status / Client / Host Filter Tree"]
        VList["Virtualized Flow Table (Lightweight FlowSummary + AGENT Badge)"]
        Inspector["On-Demand Inspector (CodeMirror 6 / SSE / WS / GraphQL / Protobuf / Debug Context)"]
    end

    subgraph Engine["Capture Sidecar (Python 3.12 / engine)"]
        Mitm["mitmproxy DumpMaster (regular / upstream / local / wireguard)"]
        Addon["GlassAddon (Targeted SSL / Rules / Breakpoints / Chaos / Hooks)"]
        Control["aiohttp Control Plane (127.0.0.1:0 + Agent Audit Stream)"]
        Recovery["proxy_recovery (Emergency OS Proxy Restore on Parent EOF)"]
        Writer["Single-Writer Async Persistence Queue"]
        DB[("SQLite WAL + FTS5")]
        Blobs[("Blob Store (>256 KiB)")]
    end

    LocalApp -- "HTTP Proxy :8888 or Layer 4 Local Capture" --> Mitm
    Mobile -. "LAN HTTP :8888 / WireGuard :51820 / ADB Reverse" .-> Mitm
    RemoteAgent -. "Opt-In LAN Streamable HTTP /mcp :8889 (Bearer + Private IP Guard)" .-> Tauri
    Mitm --> Addon
    Addon --> Writer
    Writer --> DB
    Writer --> Blobs
    Addon -- "30ms Micro-Batched FlowSummary" --> Control

    Core -- "stdin 3-Tier Tokens + Watchdog / stdout Ready & EOF" --> Engine
    Core -- "Atomic runtime.json (0600 / User ACL)" --> CLI
    Tauri --> Core
    CLI --> Core
    UI -- "Tauri invoke, engine-crashed & mcp-lan-event" --> Tauri
    Control -- "WebSocket Live Summaries & Agent Audit (First-Frame Auth)" --> UI
    Control -- "Scoped CLI / MCP REST & WS (Default Redacted)" --> CLI
    Control -- "Scoped LAN MCP Proxy (127.0.0.1:0 Only)" --> Tauri
    UI -- "REST API (Pagination / FTS5 / Body Detail / Hot Rules)" --> Control
    Control -- "Read-Only Connection Pool" --> DB
    CLI -. "--offline Read-Only SQLite + FTS5" .-> DB
    Control -- "Streaming Blob Read" --> Blobs
```

## Five-Layer Crash-Safe OS Proxy Guard

Modifying system proxy settings carries the risk of leaving a workstation without internet connectivity if the proxy exits abruptly. GlassProxy defends against every exit path:

1. **Graceful Exit & OS Signals (`SIGINT` / `SIGTERM` / `SIGHUP`)**: The Rust host restores the snapshotted OS proxy settings first, then sends a cooperative `{"command":"shutdown"}` over `stdin` so Python cleanly tears down `LocalRedirector` (`set_intercept("")` → `close()` → `wait_closed()`), resumes paused breakpoints, and checkpoints SQLite WAL.
2. **Hard Kill / OOM of the Rust Host (`kill -9`)**: The OS immediately closes the sidecar's `stdin` pipe. Python's watchdog detects the unexpected EOF, reads `proxy_guard_state.json`, and directly restores macOS (`networksetup`) or Windows (`WinINet` registry + `InternetSetOptionW`) proxy settings before terminating.
3. **Rust Thread Panic**: A custom panic hook synchronously restores original OS proxy settings before process abort.
4. **Unexpected Sidecar Crash**: A zero-polling `stdout` EOF watcher thread in Rust immediately restores OS proxy settings, cleans up orphaned `Mitmproxy Redirector` helpers / stale `/tmp/mitmproxy-*` sockets, and emits `engine-crashed` so the UI offers one-click recovery.
5. **Power Loss / Forced Reboot**: On next launch, `recover_if_dirty_on_boot()` reconciles any persisted dirty proxy snapshot and stale redirector artifacts.

## Local Control Plane & Sandboxing

- **Loopback-Only Binding**: The `aiohttp` control API and WebSocket hub always bind to `127.0.0.1:0` (ephemeral OS-assigned port) and verify Tauri `Origin` allowlists.
- **3-Tier Token Separation & Attach Discovery**: `host_token`, `session_token`, and `cli_token` are injected over `stdin`. Active GUI or headless hosts publish `<root_dir>/runtime.json` (`0600` on Unix / current-user DACL on Windows) so `glassproxy` attaches seamlessly to a running GUI without spawning conflicting instances, while enforcing a default-deny route allowlist (`off` / `read` / `debug`), default credential redaction, in-memory ephemeral mock/SSL overrides, and `--allow-mutating` guards for mutating replays.
- **Dual-Transport MCP Server & Agent Audit Stream**: `crates/glass-core/src/mcp` hosts 11 curated intent-level MCP tools shared by both local `stdio` (`glassproxy mcp`, zero open ports) and an opt-in Rust **Streamable HTTP** `/mcp` listener (`0.0.0.0:8889`, hosted directly inside `src-tauri`, `glassproxy daemon start --mcp-lan`, or standalone `glassproxy mcp --lan`; local loopback HTTP via `glassproxy mcp --transport http` is also supported). The HTTP listener enforces a private-LAN peer IP allowlist, owner-only 256-bit Bearer token (`mcp_lan_secret.json`) with per-IP rate limiting, `Origin` rejection, `Host` anti-rebinding validation, `1 MiB` body cap, clamped permissions (`min(global, lan)`), and default strict redaction—while Python's control plane stays physically isolated on `127.0.0.1:0` and streams sanitized `agent.activity` audit events exclusively to `session`-authenticated desktop UI clients.
- **Loopback & Own-LAN Proxy Protection**: Requests routed through the proxy port targeting GlassProxy's own control plane or embedded GUI/Daemon MCP listener port are rejected, even when Host / DNS Mapping rules rewrite hostnames.
- **Isolated Mobile Certificate Onboarding**: When LAN access is enabled, the optional certificate portal serves only the onboarding HTML and public CA certificate downloads (`.pem`, `.cer`, `.mobileconfig`, `<hash>.0`), physically isolated from `/api/v1/*`.
- **Sandboxed Python Decrypt Hooks**: Custom `decrypt(ctx)` scripts execute in a dedicated worker subprocess with strict timeouts, output size caps, and a restricted import allowlist (pure computation and crypto modules only; OS, subprocess, socket, and filesystem modules are blocked).

## Targeted TLS & VPN / TUN Coexistence

- **Allowlist-First HTTPS Decryption**: By default, GlassProxy passes unknown HTTPS domains through untouched at `tls_clienthello` (`ignore_connection = True`) so apps using SSL pinning or custom CAs continue working seamlessly. Users opt into decryption per-host (with wildcard support) or switch to decrypt-all mode when needed.
- **VPN / TUN Conflict Detection**: On macOS and Windows, GlassProxy inspects the active global network state (`scutil --proxy` / `State:/Network/Global/IPv4` on macOS) and alerts when a TUN-based VPN (e.g., Surge Enhanced Mode, Clash TUN) shadows system proxy settings. Users can hot-toggle **Local Capture** (Layer 4 transparent redirection with automatic VPN/SSH exclusions) or chain an **Upstream Proxy**.

## Storage & Memory Bounds

- **Streaming Large Payloads**: Bodies larger than `stream_large_bodies` (default `5m`) stream directly without full buffering.
- **Disk Blob Spillover**: Payloads larger than `256 KiB` spill to content-addressed files under `blobs/`, while the virtualized UI table retains only compact `FlowSummary` rows and fetches full bodies on demand.
- **SQLite WAL + FTS5**: Configured with `journal_mode = WAL`, `synchronous = NORMAL`, single-writer async batching, full-text search indexing capped at `64 KiB` per body side, and configurable session / disk quota FIFO pruning (protecting active and pinned sessions).
