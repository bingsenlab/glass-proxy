---
name: glass-proxy
description: Inspect, search, diff, mock, and replay local HTTP/HTTPS/WebSocket/SSE/Protobuf network traffic via the `glassproxy` CLI attached to GlassProxy Desktop GUI or Headless Daemon. Use when debugging API errors, verifying client/mobile requests, mocking endpoints temporarily, or replaying requests after a code fix.
---

# GlassProxy Network Debugging Skill

Use the `glassproxy` CLI to collaborate with the user's running GlassProxy desktop workbench (Attach-first) or headless daemon without asking the user to copy/paste cURL snippets or JSON payloads.

## Core Principles

- **Always pass `--json`** when invoking `glassproxy` as an agent so outputs are deterministic, structured, and easy to parse.
- **Inspect narrowly before fetching bodies**: start with `flows list` summaries to pick exact `flow_id`s; never dump large unredacted payloads into context.
- **Respect redaction by default**: `glassproxy` redacts sensitive headers (`Authorization`, `Cookie`, `X-Api-Key`), query secrets, and JSON credential keys automatically. Only pass `--reveal-header <name>` or `--no-redact` when actively diagnosing auth/signature issues, and **never** copy unredacted secrets into source files, tests, docs, or commits.
- **Keep debugging changes ephemeral and clean up**: `glassproxy mock add` and `glassproxy ssl enable` are ephemeral (in-memory only) by default. Always clean up temporary rules when finishing a task.
- **Never take over the user's OS system proxy unprompted**: never run `glassproxy daemon start --system-proxy` unless the user explicitly asks for it.

## Golden 5-Step Debugging Workflow

### Step 1: Check status & capture readiness

```bash
glassproxy status --json
```

- If `running` is `false` (or a command returns `NOT_RUNNING` / exit code `3`):
  - Ask the user to launch `GlassProxy.app` (preferred for human-in-the-loop debugging), OR
  - For inspecting historical captures already saved on disk, pass `--offline` to `sessions list`, `flows list`, `flows get`, or `flows diff`.
- If a capture or TLS issue is suspected (e.g. target HTTPS requests show `state: "passthrough"` or `tls_error_category` is non-null):
  - Run `glassproxy doctor --json` to inspect CA trust, VPN/TUN proxy conflicts, ADB devices, iOS Simulators, and WireGuard status.
  - Enable temporary HTTPS decryption for the specific target domain (does not touch persisted rules):
    ```bash
    glassproxy ssl enable api.example.com --json
    ```
    Then ask the user (or trigger the test) to reproduce the request once.

### Step 2: Narrow down target flows

```bash
glassproxy flows list --host api.example.com --status error --since 5m --limit 20 --json
# Or full-text search across URL, headers, and bodies:
glassproxy flows list "order_failed" --since 10m --limit 20 --json
# Or capture live traffic for a bounded window while triggering an action:
glassproxy flows tail --host api.example.com --count 5 --timeout 15s --jsonl
```

### Step 3: Inspect the specific flow within token budget

```bash
glassproxy flows get <flow_id> --body both --max-bytes 16384 --decode auto --json
```

- If `truncated` / `has_more` is `true`, inspect `json_outline` first or fetch the needed slice via `--offset` and `--max-bytes`.
- Compare two attempts (e.g. working vs failing, or before vs after a fix):
  ```bash
  glassproxy flows diff <flow_id_a> <flow_id_b> --json
  ```
- Export a sanitized snippet when sharing reproduction code:
  ```bash
  glassproxy flows export <flow_id> --format curl --json
  ```

### Step 4: Controlled verification (temporary Mock / Replay)

- Inject a temporary Map Local mock (always set a sensible `--ttl`):
  ```bash
  glassproxy mock add \
    --match "https://api.example.com/v1/checkout" \
    --method POST \
    --status 422 \
    --body '{"code":"INSUFFICIENT_BALANCE","message":"Simulated error"}' \
    --ttl 30m \
    --json
  ```
- Replay a captured request or compose a verification request:
  ```bash
  glassproxy replay <flow_id> --json
  glassproxy compose GET "https://api.example.com/v1/health" --json
  ```
- **Mutating request guardrail**: `POST`, `PUT`, `PATCH`, and `DELETE` requests via `replay` or `compose` require `--allow-mutating` (otherwise blocked with `MUTATING_REQUIRES_CONFIRMATION` / exit code `4`). **Confirm potential side effects with the user before passing `--allow-mutating`** against staging/production endpoints.

### Step 5: Clean up temporary debugging state

Before concluding the task, remove any temporary mocks or temporary SSL overrides you created:

```bash
glassproxy mock clear --json
glassproxy ssl clear-ephemeral --json
```

## Common Exit Codes

| Exit Code | Meaning | Recommended Action |
| :---: | :--- | :--- |
| `0` | Success | Read `data` field |
| `3` | `NOT_RUNNING` | Prompt user to start GlassProxy, start headless daemon if requested, or use `--offline` |
| `4` | Permission / Safety Guardrail (`AGENT_ACCESS_DISABLED`, `CLI_FORBIDDEN`, `MUTATING_REQUIRES_CONFIRMATION`, `REDACTION_ENFORCED`) | Respect the policy; ask user to confirm or adjust GlassProxy Settings |
| `5` | `NOT_FOUND` | Re-list sessions/flows/rules to verify IDs |
| `6` | `INSTANCE_LOCKED` | Another GUI or Headless instance holds this `--data-dir`; attach directly or stop daemon first |
