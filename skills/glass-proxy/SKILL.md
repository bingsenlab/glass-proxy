---
name: glass-proxy
description: Debug captured HTTP/HTTPS/WebSocket/SSE/Protobuf traffic with GlassProxy via built-in MCP tools (local stdio or LAN Streamable HTTP) or the `glassproxy` CLI. Use when diagnosing API failures, inspecting client or mobile requests, injecting temporary mocks, diffing two captures, or replaying requests after a fix.
---

# GlassProxy Debugging Workflow

Drive a tight **check → narrow → inspect → verify → clean** loop using either the **GlassProxy MCP Server** (preferred when already connected via local `glassproxy mcp` stdio or same-LAN Streamable HTTP `/mcp`) or the **`glassproxy` CLI** (`--json`). Run `glassproxy <subcommand> --help` for full CLI flags.

## MCP Tool Mapping (11 Curated Tools)

When GlassProxy MCP tools are available, map each workflow step directly:

| Step | MCP Tools | Key Notes |
| :--- | :--- | :--- |
| **1. Check** | `get_status`, `toggle_ssl_domain` | Pass `include_diagnostics: true` on `get_status` for CA trust / TUN conflict / ADB / iOS Simulator checks. Use `toggle_ssl_domain` (`action: "enable"`, `domain: "api.example.com"`) for targeted in-memory HTTPS decryption. |
| **2. Narrow** | `search_flows`, `tail_flows` | Filter by `host` (exact), `status`, `method`, `query` (supports `host:partial`), `since` (`"5m"`), `limit`. Use `tail_flows` with bounded `count` and `timeout_secs` (default `15`, max `60`) while reproducing. |
| **3. Inspect** | `inspect_flow`, `diff_flows`, `export_code` | Keep `max_bytes` bounded (default `16384`); read `json_outline` before paging `offset`. Use `diff_flows` for before/after comparisons and `export_code` for sanitized snippets. |
| **4. Verify** | `set_temp_mock`, `replay_flow`, `compose_request` | Requires `debug` access mode. `set_temp_mock` creates in-memory inline or map-remote mocks with a `ttl` (default `30m`). Mutating `replay_flow`/`compose_request` (`POST`/`PUT`/`PATCH`/`DELETE`) require `allow_mutating: true` **only after user confirmation**. |
| **5. Clean** | `clear_temp_mocks`, `toggle_ssl_domain` | Clear all temporary mocks (`clear_temp_mocks` with no `rule_id`) and clear temporary SSL overrides (`toggle_ssl_domain` with `action: "clear_ephemeral"`) before concluding. |

> Over LAN Streamable HTTP (`/mcp`), responses stay strictly redacted unless the host explicitly unlocks LAN unredacted reads, and remote permissions are always clamped by the host's Global Agent Access mode.

## CLI Workflow

### 1. Check capture readiness

```bash
glassproxy status --json
```

- **Running (`running: true`)**: confirm `access_mode` (`read` or `debug`) and current `session_id`. Proceed to step 2.
- **Stopped (`running: false` or exit code `3` / `NOT_RUNNING`)**:
  - For live debugging, ask the user to open `GlassProxy.app` (or explicitly confirm before starting `glassproxy daemon start`).
  - For historical captures already on disk, pass `--offline` to `sessions list`, `flows list`, `flows get`, or `flows diff`.
- **Encrypted tunnel (`state: "passthrough"`) or TLS/proxy anomaly**:
  - Run `glassproxy doctor --json` to check CA trust, VPN/TUN proxy conflicts, ADB devices, and iOS Simulators.
  - Enable temporary in-memory decryption for the single target host, then ask the user (or rerun the client action) to capture one decrypted request:
    ```bash
    glassproxy ssl enable api.example.com --json
    ```

### 2. Narrow down candidate flows

Always query compact summaries first and select exact `flow_id`s before fetching bodies:

```bash
glassproxy flows list --host api.example.com --status error --since 5m --limit 20 --json
glassproxy flows list "order_failed" --since 10m --limit 20 --json
```

For a bounded live capture window while triggering a client action:

```bash
glassproxy flows tail --host api.example.com --count 5 --timeout 15s --jsonl
```

### 3. Inspect within context budget

```bash
glassproxy flows get <flow_id> --body both --max-bytes 16384 --decode auto --json
```

- When `has_more` or `is_truncated` is `true`, read `json_outline` first; fetch only the needed slice with `--offset` and `--max-bytes`.
- Compare working vs. failing or before vs. after captures:
  ```bash
  glassproxy flows diff <flow_id_a> <flow_id_b> --json
  ```
- Export a sanitized snippet when sharing reproduction code:
  ```bash
  glassproxy flows export <flow_id> --format curl --json
  ```

### 4. Verify with ephemeral mocks or replay (`debug` mode)

- Inject a temporary in-memory mock with a bounded `--ttl`:
  ```bash
  glassproxy mock add --match "https://api.example.com/v1/checkout" --method POST \
    --status 422 --body '{"code":"INSUFFICIENT_BALANCE"}' --ttl 30m --json
  ```
- Replay a captured request or send a probe:
  ```bash
  glassproxy replay <flow_id> --json
  glassproxy compose GET "https://api.example.com/v1/health" --json
  ```
- **Mutating requests (`POST`/`PUT`/`PATCH`/`DELETE`)** are blocked until `--allow-mutating` is passed (exit code `4`, `MUTATING_REQUIRES_CONFIRMATION`). Confirm external side effects with the user before passing `--allow-mutating`.

### 5. Clean up temporary state (required completion step)

Before concluding, clear every temporary mock or SSL override you added and verify zero ephemeral rules remain:

```bash
glassproxy mock clear --json
glassproxy ssl clear-ephemeral --json
```

## Guardrails

- **Keep responses redacted**: Both MCP and `glassproxy` CLI redact sensitive headers, query secrets, and JSON credential keys by default. Reveal individual headers (`reveal_headers` / `--reveal-header`) or disable redaction only when diagnosing authentication or signature logic itself, and keep unredacted credentials out of code, tests, docs, and commits.
- **Leave OS proxy settings under user control**: only pass `--system-proxy` to `glassproxy daemon start` when explicitly requested by the user.
- **Handle CLI exit codes explicitly**: `3` (`NOT_RUNNING`) → ask user to start GlassProxy or switch to `--offline`; `4` (permission/guardrail block) → surface the policy/confirmation requirement to the user; `5` (`NOT_FOUND`) → re-query IDs; `6` (`INSTANCE_LOCKED`) → attach directly instead of starting another instance.
