use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use clap::{Args, Subcommand, ValueEnum};
use futures_util::StreamExt;
use glass_core::client::{EngineClient, FlowListQuery, RedactionQuery};
use glass_core::config::{AgentAccessMode, AppPaths, LanMcpAccessMode, DEFAULT_MCP_LAN_PORT};
use glass_core::daemon::{
    run_headless_daemon, spawn_background_daemon, stop_background_daemon, DaemonStartOptions,
    DAEMON_UPSTREAM_AUTH_ENV,
};
use glass_core::diff::{compute_flow_diff, map_diff_body_res};
use glass_core::doctor::{collect_environment_diagnostics, probe_adb_readonly};
use glass_core::duration::parse_duration;
use glass_core::error::AppError;
use glass_core::mcp::bridge::run_stdio_http_bridge;
use glass_core::mcp::stdio::run_stdio_server;
use glass_core::mcp::{load_or_create_mcp_lan_secret, McpEngineSource, McpHttpManager};
use glass_core::offline::{enforce_offline_redaction_policy, OfflineStore};
use glass_core::runtime::now_epoch_ms;
use glass_core::skill::{install_skill, skill_status, update_skill, EMBEDDED_SKILL_MD};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message;

use crate::output::{emit_json_ok, print_flows_table};

#[derive(Debug, Clone)]
pub struct GlobalContext {
    pub json: bool,
    pub paths: AppPaths,
    pub timeout: Duration,
}

#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Inspect running GlassProxy instance status, active proxy, and agent access policy
    Status,
    /// Run read-only environment diagnostics (CA trust, VPN/TUN proxy conflicts, ADB, iOS Simulator, WireGuard)
    Doctor,
    /// Manage the headless GlassProxy daemon (no GUI)
    Daemon {
        #[command(subcommand)]
        action: DaemonAction,
    },
    /// Inspect, search, tail, diff, and export captured network flows
    Flows {
        #[command(subcommand)]
        action: FlowsAction,
    },
    /// Manage domain-targeted HTTPS decryption rules (ephemeral by default)
    Ssl {
        #[command(subcommand)]
        action: SslAction,
    },
    /// Manage temporary in-memory Map Local / Map Remote mock rules
    Mock {
        #[command(subcommand)]
        action: MockAction,
    },
    /// Replay a previously captured HTTP/HTTPS flow
    Replay(ReplayArgs),
    /// Send a custom HTTP/HTTPS request through GlassProxy
    Compose(ComposeArgs),
    /// List or create capture sessions
    Sessions {
        #[command(subcommand)]
        action: SessionsAction,
    },
    /// Install, inspect, update, or print the official GlassProxy Agent SKILL.md
    Skill {
        #[command(subcommand)]
        action: SkillAction,
    },
    /// Run built-in MCP Server (local stdio by default, LAN Streamable HTTP, or remote stdio bridge)
    Mcp(McpArgs),
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq)]
pub enum McpTransportArg {
    Stdio,
    Http,
}

#[derive(Debug, Args)]
pub struct McpArgs {
    /// MCP transport mode: `stdio` (default, zero ports) or `http` (Streamable HTTP /mcp)
    #[arg(long, value_enum, default_value_t = McpTransportArg::Stdio)]
    pub transport: McpTransportArg,
    /// Shorthand for `--transport http --host 0.0.0.0` (cross-device LAN Streamable HTTP MCP)
    #[arg(long)]
    pub lan: bool,
    /// Bind host when using HTTP transport (default 127.0.0.1, or 0.0.0.0 with --lan)
    #[arg(long)]
    pub host: Option<String>,
    /// Bind port when using HTTP transport (default 8889)
    #[arg(long, default_value_t = DEFAULT_MCP_LAN_PORT)]
    pub port: u16,
    /// Maximum access mode enforced by the HTTP MCP transport (clamped by global agent access mode)
    #[arg(long, value_enum, default_value_t = CliAccessMode::Debug)]
    pub access_mode: CliAccessMode,
    /// Allow unredacted flow reads over HTTP MCP transport (off by default for LAN safety)
    #[arg(long)]
    pub allow_unredacted: bool,
    /// Bearer token for HTTP MCP server or `--connect` remote bridge (also reads GLASSPROXY_MCP_TOKEN)
    #[arg(long, env = "GLASSPROXY_MCP_TOKEN")]
    pub token: Option<String>,
    /// Connect as an offline `stdio` -> Streamable HTTP bridge to a remote LAN GlassProxy host (e.g. http://192.168.1.42:8889/mcp)
    #[arg(long)]
    pub connect: Option<String>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliAccessMode {
    Read,
    Debug,
}

impl From<CliAccessMode> for AgentAccessMode {
    fn from(value: CliAccessMode) -> Self {
        match value {
            CliAccessMode::Read => Self::Read,
            CliAccessMode::Debug => Self::Debug,
        }
    }
}

impl From<CliAccessMode> for LanMcpAccessMode {
    fn from(value: CliAccessMode) -> Self {
        match value {
            CliAccessMode::Read => Self::Read,
            CliAccessMode::Debug => Self::Debug,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum DaemonAction {
    /// Start headless proxy daemon (detached background by default; pass --foreground for Ctrl+C mode)
    Start(DaemonStartArgs),
    /// Gracefully stop a running headless daemon (never terminates Desktop GUI)
    Stop {
        /// Maximum time to wait for graceful teardown (e.g. 10s)
        #[arg(long, default_value = "10s")]
        timeout: String,
    },
    /// Internal detached daemon entrypoint
    #[command(name = "_run", hide = true)]
    InternalRun {
        #[command(flatten)]
        args: DaemonStartArgs,
        #[arg(long)]
        ready_file: Option<PathBuf>,
    },
}

#[derive(Debug, Args)]
pub struct DaemonStartArgs {
    /// HTTP/HTTPS proxy listen port (0 for ephemeral)
    #[arg(long)]
    pub port: Option<u16>,
    /// Bind proxy on 0.0.0.0 for LAN devices
    #[arg(long)]
    pub lan: bool,
    /// Optional upstream HTTP(S) proxy URL (e.g. http://127.0.0.1:6152)
    #[arg(long)]
    pub upstream: Option<String>,
    /// Optional upstream proxy Basic auth (user:pass)
    #[arg(long)]
    pub upstream_auth: Option<String>,
    /// Explicitly manage OS System Proxy via 5-layer crash-safe ProxyGuard (off by default)
    #[arg(long)]
    pub system_proxy: bool,
    /// CLI/Agent access level for this daemon
    #[arg(long, value_enum)]
    pub access_mode: Option<CliAccessMode>,
    /// Forbid `--no-redact` and `--reveal-header` on CLI requests
    #[arg(long)]
    pub forbid_unredacted: bool,
    /// Also expose the isolated LAN Streamable HTTP MCP server (/mcp) on 0.0.0.0
    #[arg(long)]
    pub mcp_lan: bool,
    /// LAN MCP Streamable HTTP port (default 8889)
    #[arg(long)]
    pub mcp_port: Option<u16>,
    /// Maximum access mode for LAN MCP clients (default debug)
    #[arg(long, value_enum)]
    pub mcp_access_mode: Option<CliAccessMode>,
    /// Allow unredacted responses over LAN MCP HTTP (off by default)
    #[arg(long)]
    pub mcp_allow_unredacted: bool,
    /// Run in foreground until Ctrl+C / SIGTERM instead of detaching
    #[arg(long)]
    pub foreground: bool,
}

#[derive(Debug, Subcommand)]
pub enum FlowsAction {
    /// List and search flows (lightweight summaries, redacted by default)
    List(FlowsListArgs),
    /// Inspect flow details, budgeted bodies, attachments, events, and optional Protobuf decoding
    Get(FlowsGetArgs),
    /// Stream live flow updates over WebSocket
    Tail(FlowsTailArgs),
    /// Compare status, timing, headers, and bodies between two flows
    Diff(FlowsDiffArgs),
    /// Export a captured flow as code snippet or HAR
    Export(FlowsExportArgs),
}

#[derive(Debug, Args)]
pub struct FlowsListArgs {
    /// Free-text FTS5 query or token filters (e.g. "host:api.example.com status:error timeout")
    pub query: Option<String>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub method: Option<String>,
    #[arg(long)]
    pub status: Option<String>,
    #[arg(long)]
    pub protocol: Option<String>,
    #[arg(long)]
    pub client: Option<String>,
    /// Filter flows started within recent window (e.g. 5m, 1h, 30s)
    #[arg(long)]
    pub since: Option<String>,
    #[arg(long)]
    pub session: Option<String>,
    #[arg(long, default_value_t = 30)]
    pub limit: usize,
    #[arg(long)]
    pub cursor: Option<i64>,
    /// Return unredacted URLs (requires allow_cli_unredacted=true when attached)
    #[arg(long)]
    pub no_redact: bool,
    /// Read historical captures directly from local SQLite when GlassProxy is not running
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BodySideArg {
    None,
    Req,
    Res,
    Both,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum DecodeArg {
    Auto,
    Protobuf,
    Raw,
}

#[derive(Debug, Args)]
pub struct FlowsGetArgs {
    pub flow_id: String,
    #[arg(long, value_enum, default_value_t = BodySideArg::Both)]
    pub body: BodySideArg,
    #[arg(long, default_value_t = 16384)]
    pub max_bytes: usize,
    #[arg(long, default_value_t = 0)]
    pub offset: usize,
    #[arg(long, value_enum, default_value_t = DecodeArg::Auto)]
    pub decode: DecodeArg,
    #[arg(long, default_value_t = 50)]
    pub events_limit: usize,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long = "reveal-header")]
    pub reveal_headers: Vec<String>,
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Args)]
pub struct FlowsTailArgs {
    /// Substring filter against flow URL/host/path
    pub query: Option<String>,
    #[arg(long)]
    pub host: Option<String>,
    #[arg(long)]
    pub method: Option<String>,
    #[arg(long)]
    pub status: Option<String>,
    /// Stop automatically after emitting N matching flow updates
    #[arg(long)]
    pub count: Option<usize>,
    /// Stop automatically after duration (e.g. 15s, 1m)
    #[arg(long)]
    pub timeout: Option<String>,
    /// Emit one compact JSON object per line
    #[arg(long)]
    pub jsonl: bool,
}

#[derive(Debug, Args)]
pub struct FlowsDiffArgs {
    pub flow_id_a: String,
    pub flow_id_b: String,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long)]
    pub offline: bool,
}

#[derive(Debug, Args)]
pub struct FlowsExportArgs {
    pub flow_id: String,
    /// Output format: curl, fetch, axios, python, dio, go, httpie, har
    #[arg(long, default_value = "curl")]
    pub format: String,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long = "reveal-header")]
    pub reveal_headers: Vec<String>,
    #[arg(long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Subcommand)]
pub enum SslAction {
    /// List current SSL decryption mode, persisted rules, and ephemeral overrides
    List,
    /// Enable HTTPS decryption for a domain (ephemeral in-memory by default)
    Enable {
        domain: String,
        /// Persist into ssl_rules.json instead of temporary memory overlay
        #[arg(long)]
        persist: bool,
        /// Generate wildcard pattern (e.g. *.example.com)
        #[arg(long)]
        wildcard: bool,
    },
    /// Disable HTTPS decryption for a domain (ephemeral in-memory by default)
    Disable {
        domain: String,
        #[arg(long)]
        persist: bool,
        #[arg(long)]
        wildcard: bool,
    },
    /// Clear all temporary in-memory SSL domain overrides
    ClearEphemeral,
}

#[derive(Debug, Subcommand)]
pub enum MockAction {
    /// List active temporary mocks (pass --all to include persisted rules read-only)
    List {
        #[arg(long)]
        all: bool,
    },
    /// Add a temporary in-memory Map Local or Map Remote rule
    Add(Box<MockAddArgs>),
    /// Remove a temporary mock rule by ID
    Remove { rule_id: String },
    /// Clear all temporary mock rules
    Clear,
}

#[derive(Debug, Args)]
pub struct MockAddArgs {
    /// URL/host/path glob or regex pattern (e.g. https://api.example.com/v1/orders*)
    #[arg(long = "match")]
    pub url_pattern: String,
    #[arg(long)]
    pub regex: bool,
    #[arg(long = "method")]
    pub methods: Vec<String>,
    #[arg(long, conflicts_with = "map_remote")]
    pub status: Option<u16>,
    #[arg(long, conflicts_with = "map_remote")]
    pub content_type: Option<String>,
    /// Extra response header in "Name: Value" format (repeatable)
    #[arg(long = "header", conflicts_with = "map_remote")]
    pub headers: Vec<String>,
    /// Inline Map Local response body text
    #[arg(long, conflicts_with_all = ["body_file", "map_remote"])]
    pub body: Option<String>,
    /// Local file path for Map Local response body
    #[arg(long, conflicts_with_all = ["body", "map_remote"])]
    pub body_file: Option<PathBuf>,
    /// Target URL for Map Remote instead of Map Local
    #[arg(long)]
    pub map_remote: Option<String>,
    /// Optional auto-expiry duration (e.g. 15m, 1h)
    #[arg(long)]
    pub ttl: Option<String>,
    #[arg(long)]
    pub name: Option<String>,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    pub flow_id: String,
    /// Explicitly confirm replaying mutating HTTP methods (POST/PUT/PATCH/DELETE)
    #[arg(long)]
    pub allow_mutating: bool,
    #[arg(long, default_value_t = 16384)]
    pub max_bytes: usize,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long = "reveal-header")]
    pub reveal_headers: Vec<String>,
}

#[derive(Debug, Args)]
pub struct ComposeArgs {
    pub method: String,
    pub url: String,
    #[arg(long = "header")]
    pub headers: Vec<String>,
    #[arg(long)]
    pub body: Option<String>,
    #[arg(long)]
    pub body_file: Option<PathBuf>,
    #[arg(long)]
    pub follow_redirects: bool,
    #[arg(long)]
    pub insecure: bool,
    /// Explicitly confirm sending mutating HTTP methods (POST/PUT/PATCH/DELETE)
    #[arg(long)]
    pub allow_mutating: bool,
    #[arg(long, default_value_t = 16384)]
    pub max_bytes: usize,
    #[arg(long)]
    pub no_redact: bool,
    #[arg(long = "reveal-header")]
    pub reveal_headers: Vec<String>,
}

#[derive(Debug, Subcommand)]
pub enum SessionsAction {
    List {
        #[arg(long)]
        offline: bool,
    },
    New {
        name: Option<String>,
    },
}

#[derive(Debug, Subcommand)]
pub enum SkillAction {
    /// Install bundled GlassProxy SKILL.md offline to local Coding Agent skill directories
    Install {
        /// Target agent directory: agents, claude, cursor, codex, or all
        #[arg(long, default_value = "agents")]
        target: String,
        /// Install into a custom directory instead of default agent locations
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite existing SKILL.md if locally modified or unmanaged
        #[arg(long)]
        force: bool,
    },
    /// Inspect installed GlassProxy SKILL.md status and version drift across agent directories
    Status {
        /// Optional target agent directory: agents, claude, cursor, codex, or all (default: all)
        #[arg(long)]
        target: Option<String>,
        /// Inspect a specific custom skill directory
        #[arg(long)]
        dir: Option<PathBuf>,
    },
    /// Update already-installed GlassProxy SKILL.md files to match the current CLI version
    Update {
        /// Optional target agent directory: agents, claude, cursor, codex, or all (default: all installed)
        #[arg(long)]
        target: Option<String>,
        /// Update a specific custom skill directory
        #[arg(long)]
        dir: Option<PathBuf>,
        /// Overwrite locally modified or unmanaged SKILL.md files
        #[arg(long)]
        force: bool,
    },
    /// Print the bundled SKILL.md to stdout
    Show,
}

fn parse_header_args(raw: &[String]) -> Result<Vec<[String; 2]>, AppError> {
    let mut out = Vec::with_capacity(raw.len());
    for item in raw {
        let Some((k, v)) = item.split_once(':') else {
            return Err(AppError::coded(
                "INVALID_ARGUMENTS",
                format!("Invalid header '{item}'. Expected 'Name: Value' format."),
                None,
            ));
        };
        let key = k.trim();
        if key.is_empty() {
            return Err(AppError::coded(
                "INVALID_ARGUMENTS",
                format!("Header name cannot be empty in '{item}'."),
                None,
            ));
        }
        out.push([key.to_string(), v.trim().to_string()]);
    }
    Ok(out)
}

fn normalize_export_format(raw: &str) -> Result<&'static str, AppError> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "curl" => Ok("curl"),
        "fetch" => Ok("fetch"),
        "axios" => Ok("axios"),
        "python" | "python_requests" | "requests" => Ok("python_requests"),
        "dio" | "dart" | "dart_dio" => Ok("dart_dio"),
        "go" | "go_http" => Ok("go_http"),
        "httpie" => Ok("httpie"),
        "har" => Ok("har"),
        other => Err(AppError::coded(
            "INVALID_ARGUMENTS",
            format!(
                "Unsupported export format '{other}'. Supported: curl, fetch, axios, python, dio, go, httpie, har."
            ),
            None,
        )),
    }
}

fn build_redaction_query(no_redact: bool, reveal_headers: &[String]) -> RedactionQuery {
    RedactionQuery {
        redact: if no_redact { Some(false) } else { Some(true) },
        reveal_headers: reveal_headers.to_vec(),
    }
}

pub async fn dispatch(ctx: GlobalContext, cmd: Commands) -> Result<(), AppError> {
    match cmd {
        Commands::Status => cmd_status(&ctx).await,
        Commands::Doctor => cmd_doctor(&ctx).await,
        Commands::Daemon { action } => cmd_daemon(&ctx, action).await,
        Commands::Flows { action } => cmd_flows(&ctx, action).await,
        Commands::Ssl { action } => cmd_ssl(&ctx, action).await,
        Commands::Mock { action } => cmd_mock(&ctx, action).await,
        Commands::Replay(args) => cmd_replay(&ctx, args).await,
        Commands::Compose(args) => cmd_compose(&ctx, args).await,
        Commands::Sessions { action } => cmd_sessions(&ctx, action).await,
        Commands::Skill { action } => cmd_skill(&ctx, action),
        Commands::Mcp(args) => cmd_mcp(&ctx, args).await,
    }
}

async fn cmd_status(ctx: &GlobalContext) -> Result<(), AppError> {
    let rt_inspect = EngineClient::inspect_runtime_file(&ctx.paths)?;
    let adb = tokio::task::spawn_blocking(|| probe_adb_readonly(true))
        .await
        .ok();
    let adb_connected = adb
        .as_ref()
        .map(|list| list.devices.iter().filter(|d| d.state == "device").count())
        .unwrap_or(0);

    match rt_inspect {
        None => {
            let data = json!({
                "running": false,
                "mode": "stopped",
                "data_dir": ctx.paths.root_dir.to_string_lossy(),
                "mobile": { "adb_connected_devices": adb_connected },
            });
            if ctx.json {
                emit_json_ok("stopped", None, data);
            } else {
                println!("GlassProxy: stopped");
                println!("Data dir:   {}", ctx.paths.root_dir.display());
                println!("Hint:       Launch GlassProxy.app, run `glassproxy daemon start`, or pass `--offline`.");
            }
            Ok(())
        }
        Some((info, false)) => {
            let data = json!({
                "running": false,
                "mode": "stale",
                "stale_host_pid": info.host_pid,
                "stale_engine_pid": info.engine_pid,
                "data_dir": ctx.paths.root_dir.to_string_lossy(),
            });
            if ctx.json {
                emit_json_ok("stopped", None, data);
            } else {
                println!(
                    "GlassProxy: stopped (stale runtime.json from PID {})",
                    info.host_pid
                );
            }
            Ok(())
        }
        Some((info, true)) => {
            let health = match EngineClient::attach(&ctx.paths, ctx.timeout).await {
                Ok(client) => client.health().await.ok(),
                Err(_) => None,
            };
            let data = json!({
                "running": true,
                "mode": info.mode.as_str(),
                "host_pid": info.host_pid,
                "engine_pid": info.engine_pid,
                "proxy": format!("{}:{}", info.proxy_host, info.proxy_port),
                "proxy_host": info.proxy_host,
                "proxy_port": info.proxy_port,
                "system_proxy_managed": info.system_proxy_managed,
                "access_mode": info.access_mode.as_str(),
                "allow_cli_unredacted": info.allow_cli_unredacted,
                "mcp_lan": info.mcp_lan,
                "data_dir": ctx.paths.root_dir.to_string_lossy(),
                "health": health,
                "mobile": {
                    "adb_connected_devices": adb_connected,
                    "wireguard_enabled": health.as_ref().map(|h| h.wireguard_enabled).unwrap_or(false),
                    "wireguard_port": health.as_ref().map(|h| h.wireguard_port).unwrap_or(51820),
                },
            });
            if ctx.json {
                emit_json_ok(info.mode.as_str(), None, data);
            } else {
                println!(
                    "GlassProxy: running ({}, host PID {}, engine PID {})",
                    info.mode.display_name(),
                    info.host_pid,
                    info.engine_pid
                );
                println!("Proxy:      {}:{}", info.proxy_host, info.proxy_port);
                println!(
                    "CLI Access: {} (allow unredacted: {})",
                    info.access_mode.as_str(),
                    info.allow_cli_unredacted
                );
                if let Some(ref mcp) = info.mcp_lan {
                    if mcp.enabled {
                        println!(
                            "LAN MCP:    http://{}:{}/mcp (mode: {}, unredacted: {})",
                            mcp.bind_host, mcp.port, mcp.access_mode, mcp.allow_unredacted
                        );
                    }
                }
                if let Some(ref h) = health {
                    println!(
                        "Session:    {} (recording: {}, flows: {})",
                        h.session_id, h.recording, h.flow_count
                    );
                    println!(
                        "Rules:      SSL mode={}, ephemeral SSL={}, ephemeral mocks={}",
                        h.ssl_mode, h.ephemeral_ssl_count, h.ephemeral_rewrite_count
                    );
                    println!(
                        "Mobile:     ADB devices={}, WireGuard={}",
                        adb_connected,
                        if h.wireguard_enabled {
                            format!("on (UDP :{})", h.wireguard_port)
                        } else {
                            "off".to_string()
                        }
                    );
                }
            }
            Ok(())
        }
    }
}

async fn cmd_doctor(ctx: &GlobalContext) -> Result<(), AppError> {
    let paths = ctx.paths.clone();
    let rt = EngineClient::inspect_runtime_file(&paths)?;
    let health = match EngineClient::attach(&paths, ctx.timeout).await {
        Ok(c) => c.health().await.ok(),
        Err(_) => None,
    };

    let data = collect_environment_diagnostics(&paths, rt.as_ref(), health.as_ref()).await?;
    let mode_label = data["runtime"]["mode"]
        .as_str()
        .unwrap_or("stopped")
        .to_string();

    if ctx.json {
        emit_json_ok(&mode_label, None, data);
    } else {
        let proxy_port = data["runtime"]["proxy_port"].as_u64().unwrap_or(8888);
        let ca_exists = data["ca_cert"]["exists"].as_bool().unwrap_or(false);
        let ca_trusted = data["ca_cert"]["trusted"].as_bool().unwrap_or(false);
        let cli_in_path = data["cli"]["in_path"].as_bool().unwrap_or(false);
        println!("GlassProxy Doctor");
        println!("  Runtime:      {mode_label} (proxy port {proxy_port})");
        println!("  Root CA:      exists={ca_exists}, trusted={ca_trusted}");
        if let Some(sp) = data.get("system_proxy").filter(|v| !v.is_null()) {
            let enabled = sp["enabled"].as_bool().unwrap_or(false);
            println!("  System Proxy: enabled={enabled}");
            if let Some(sum) = sp["diagnostic"]["summary"].as_str() {
                println!("  Proxy Diag:   {sum}");
            }
        }
        println!("  CLI in PATH:  {cli_in_path}");
        let skill_installed = data["agent_skill"]["installed_count"].as_u64().unwrap_or(0);
        let skill_outdated = data["agent_skill"]["outdated_count"].as_u64().unwrap_or(0);
        let skill_modified = data["agent_skill"]["modified_count"].as_u64().unwrap_or(0);
        if skill_installed == 0 {
            println!("  Agent Skill:  not installed (run 'glassproxy skill install')");
        } else if skill_outdated == 0 && skill_modified == 0 {
            println!(
                "  Agent Skill:  installed={skill_installed} (up to date, v{})",
                env!("CARGO_PKG_VERSION")
            );
        } else {
            println!(
                "  Agent Skill:  installed={skill_installed}, outdated={skill_outdated}, modified={skill_modified}"
            );
            if let Some(warnings) = data["agent_skill"]["warnings"].as_array() {
                for w in warnings {
                    if let Some(msg) = w.as_str() {
                        println!("  Skill Warn:   {msg}");
                    }
                }
            }
        }
        let adb_avail = data["mobile"]["adb"]["available"].as_bool().unwrap_or(false);
        let adb_len = data["mobile"]["adb"]["devices"]
            .as_array()
            .map(|a| a.len())
            .unwrap_or(0);
        let ios_sup = data["mobile"]["ios_simulators"]["supported"]
            .as_bool()
            .unwrap_or(false);
        let ios_devs = data["mobile"]["ios_simulators"]["devices"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        let ios_booted = ios_devs
            .iter()
            .filter(|d| d["isBooted"].as_bool().unwrap_or(false))
            .count();
        println!("  Android ADB:  available={adb_avail}, devices={adb_len}");
        println!(
            "  iOS Sims:     supported={ios_sup}, devices={} (booted={ios_booted})",
            ios_devs.len()
        );
    }
    Ok(())
}

async fn cmd_daemon(ctx: &GlobalContext, action: DaemonAction) -> Result<(), AppError> {
    match action {
        DaemonAction::Start(args) => {
            let daemon_opts = DaemonStartOptions {
                proxy_port: args.port,
                listen_lan: if args.lan { Some(true) } else { None },
                upstream_proxy: args.upstream,
                upstream_auth: args.upstream_auth,
                system_proxy: args.system_proxy,
                access_mode: args.access_mode.map(Into::into),
                allow_cli_unredacted: if args.forbid_unredacted {
                    Some(false)
                } else {
                    None
                },
                mcp_lan: if args.mcp_lan { Some(true) } else { None },
                mcp_port: args.mcp_port,
                mcp_access_mode: args.mcp_access_mode.map(Into::into),
                mcp_allow_unredacted: if args.mcp_allow_unredacted {
                    Some(true)
                } else {
                    None
                },
            };
            if args.foreground {
                run_headless_daemon(ctx.paths.clone(), daemon_opts, None).await?;
                return Ok(());
            }
            let exe = std::env::current_exe()?;
            let runtime = spawn_background_daemon(
                &exe,
                &ctx.paths,
                &daemon_opts,
                Duration::from_secs(20),
            )?;
            let data = json!({
                "started": true,
                "mode": runtime.mode.as_str(),
                "host_pid": runtime.host_pid,
                "engine_pid": runtime.engine_pid,
                "proxy": format!("{}:{}", runtime.proxy_host, runtime.proxy_port),
                "proxy_host": runtime.proxy_host,
                "proxy_port": runtime.proxy_port,
                "system_proxy_managed": runtime.system_proxy_managed,
                "access_mode": runtime.access_mode.as_str(),
                "mcp_lan": runtime.mcp_lan,
            });
            if ctx.json {
                emit_json_ok("headless", None, data);
            } else {
                println!(
                    "Started GlassProxy headless daemon (PID {}, proxy {}:{}, system_proxy={}).",
                    runtime.host_pid,
                    runtime.proxy_host,
                    runtime.proxy_port,
                    runtime.system_proxy_managed
                );
            }
            Ok(())
        }
        DaemonAction::Stop { timeout } => {
            let wait = parse_duration(&timeout)
                .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
            let stopped = stop_background_daemon(&ctx.paths, wait)?;
            let data = json!({
                "stopped": true,
                "host_pid": stopped.host_pid,
                "engine_pid": stopped.engine_pid,
                "proxy_port": stopped.proxy_port,
            });
            if ctx.json {
                emit_json_ok("stopped", None, data);
            } else {
                println!("Stopped GlassProxy headless daemon (PID {}).", stopped.host_pid);
            }
            Ok(())
        }
        DaemonAction::InternalRun { args, ready_file } => {
            let env_auth = std::env::var(DAEMON_UPSTREAM_AUTH_ENV).ok();
            if env_auth.is_some() {
                std::env::remove_var(DAEMON_UPSTREAM_AUTH_ENV);
            }
            let daemon_opts = DaemonStartOptions {
                proxy_port: args.port,
                listen_lan: if args.lan { Some(true) } else { None },
                upstream_proxy: args.upstream,
                upstream_auth: args.upstream_auth.or(env_auth),
                system_proxy: args.system_proxy,
                access_mode: args.access_mode.map(Into::into),
                allow_cli_unredacted: if args.forbid_unredacted {
                    Some(false)
                } else {
                    None
                },
                mcp_lan: if args.mcp_lan { Some(true) } else { None },
                mcp_port: args.mcp_port,
                mcp_access_mode: args.mcp_access_mode.map(Into::into),
                mcp_allow_unredacted: if args.mcp_allow_unredacted {
                    Some(true)
                } else {
                    None
                },
            };
            run_headless_daemon(ctx.paths.clone(), daemon_opts, ready_file.as_deref()).await?;
            Ok(())
        }
    }
}

async fn cmd_flows(ctx: &GlobalContext, action: FlowsAction) -> Result<(), AppError> {
    match action {
        FlowsAction::List(args) => {
            let since_ms = if let Some(ref raw) = args.since {
                let dur = parse_duration(raw)
                    .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
                let cutoff = now_epoch_ms().saturating_sub(dur.as_millis() as u64);
                Some(cutoff as i64)
            } else {
                None
            };
            let query = FlowListQuery {
                q: args.query,
                host: args.host,
                client_ip: args.client,
                protocol: args.protocol,
                status_group: args.status,
                method: args.method,
                since_ms,
                session_id: args.session,
                limit: Some(args.limit),
                cursor_seq: args.cursor,
                redact: Some(!args.no_redact),
            };
            let (mode, data) = if args.offline {
                enforce_offline_redaction_policy(&ctx.paths, args.no_redact, &[])?;
                let store = OfflineStore::open(&ctx.paths)?;
                ("offline".to_string(), store.list_flows(&query)?)
            } else {
                let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
                let mode = client.runtime().mode.as_str().to_string();
                (mode, client.list_flows(&query).await?)
            };
            if ctx.json {
                emit_json_ok(&mode, Some(!args.no_redact), data);
            } else {
                print_flows_table(&data);
            }
            Ok(())
        }
        FlowsAction::Get(args) => {
            let redaction = build_redaction_query(args.no_redact, &args.reveal_headers);
            let want_req = matches!(args.body, BodySideArg::Req | BodySideArg::Both);
            let want_res = matches!(args.body, BodySideArg::Res | BodySideArg::Both);

            let (mode, data) = if args.offline {
                enforce_offline_redaction_policy(&ctx.paths, args.no_redact, &args.reveal_headers)?;
                let store = OfflineStore::open(&ctx.paths)?;
                let detail = store.get_flow_detail(&args.flow_id, !args.no_redact, &args.reveal_headers)?;
                let req_body = if want_req {
                    store.get_flow_body(&args.flow_id, "request", args.offset, args.max_bytes, !args.no_redact)?
                } else {
                    None
                };
                let res_body = if want_res {
                    store.get_flow_body(&args.flow_id, "response", args.offset, args.max_bytes, !args.no_redact)?
                } else {
                    None
                };
                let events = if detail.get("event_count").and_then(|v| v.as_i64()).unwrap_or(0) > 0 {
                    Some(store.get_flow_events(&args.flow_id, args.events_limit, !args.no_redact)?)
                } else {
                    None
                };
                (
                    "offline".to_string(),
                    json!({
                        "flow": detail,
                        "request_body": req_body,
                        "response_body": res_body,
                        "events": events,
                    }),
                )
            } else {
                let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
                let mode = client.runtime().mode.as_str().to_string();
                let detail = client.get_flow_detail(&args.flow_id, &redaction).await?;

                let req_body = if want_req {
                    client
                        .get_flow_body(&args.flow_id, "request", "text", args.offset, args.max_bytes, &redaction)
                        .await
                        .ok()
                } else {
                    None
                };
                let res_body = if want_res {
                    client
                        .get_flow_body(&args.flow_id, "response", "text", args.offset, args.max_bytes, &redaction)
                        .await
                        .ok()
                } else {
                    None
                };
                let events = if detail.get("event_count").and_then(|v| v.as_i64()).unwrap_or(0) > 0 {
                    client
                        .get_flow_events(&args.flow_id, 0, args.events_limit, &redaction)
                        .await
                        .ok()
                } else {
                    None
                };

                let req_ct = detail
                    .get("req_content_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();
                let res_ct = detail
                    .get("res_content_type")
                    .and_then(|v| v.as_str())
                    .unwrap_or("")
                    .to_ascii_lowercase();

                let req_attachments = if req_ct.contains("multipart/form-data") {
                    client
                        .get_flow_attachments(&args.flow_id, "request", &redaction)
                        .await
                        .ok()
                } else {
                    None
                };
                let want_proto_req = want_req
                    && (matches!(args.decode, DecodeArg::Protobuf)
                        || (matches!(args.decode, DecodeArg::Auto)
                            && (req_ct.contains("protobuf") || req_ct.contains("grpc"))));
                let want_proto_res = want_res
                    && (matches!(args.decode, DecodeArg::Protobuf)
                        || (matches!(args.decode, DecodeArg::Auto)
                            && (res_ct.contains("protobuf") || res_ct.contains("grpc"))));

                let protobuf_req = if want_proto_req {
                    client
                        .decode_protobuf(&args.flow_id, "request", &redaction)
                        .await
                        .ok()
                } else {
                    None
                };
                let protobuf_res = if want_proto_res {
                    client
                        .decode_protobuf(&args.flow_id, "response", &redaction)
                        .await
                        .ok()
                } else {
                    None
                };

                (
                    mode,
                    json!({
                        "flow": detail,
                        "request_body": req_body,
                        "response_body": res_body,
                        "request_attachments": req_attachments,
                        "events": events,
                        "protobuf": {
                            "request": protobuf_req,
                            "response": protobuf_res,
                        }
                    }),
                )
            };

            if ctx.json {
                emit_json_ok(&mode, Some(!args.no_redact), data);
            } else {
                let flow = &data["flow"];
                println!(
                    "{} {} -> {} ({}ms)",
                    flow["method"].as_str().unwrap_or("-"),
                    flow["url"].as_str().unwrap_or("-"),
                    flow["status_code"]
                        .as_i64()
                        .map(|s| s.to_string())
                        .unwrap_or_else(|| "-".into()),
                    flow["duration_ms"]
                        .as_i64()
                        .map(|d| d.to_string())
                        .unwrap_or_else(|| "-".into()),
                );
                if let Some(text) = data["response_body"]["content"].as_str() {
                    println!("--- Response Body ---\n{text}");
                }
            }
            Ok(())
        }
        FlowsAction::Tail(args) => cmd_flows_tail(ctx, args).await,
        FlowsAction::Diff(args) => {
            let redaction = build_redaction_query(args.no_redact, &[]);
            let (mode, diff_val) = if args.offline {
                enforce_offline_redaction_policy(&ctx.paths, args.no_redact, &[])?;
                let store = OfflineStore::open(&ctx.paths)?;
                let da = store.get_flow_detail(&args.flow_id_a, !args.no_redact, &[])?;
                let db = store.get_flow_detail(&args.flow_id_b, !args.no_redact, &[])?;
                let rqa = store.get_flow_body(&args.flow_id_a, "request", 0, 65536, !args.no_redact)?;
                let rqb = store.get_flow_body(&args.flow_id_b, "request", 0, 65536, !args.no_redact)?;
                let rsa = store.get_flow_body(&args.flow_id_a, "response", 0, 65536, !args.no_redact)?;
                let rsb = store.get_flow_body(&args.flow_id_b, "response", 0, 65536, !args.no_redact)?;
                (
                    "offline".to_string(),
                    compute_flow_diff(&da, rqa.as_ref(), rsa.as_ref(), &db, rqb.as_ref(), rsb.as_ref()),
                )
            } else {
                let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
                let mode = client.runtime().mode.as_str().to_string();
                let da = client.get_flow_detail(&args.flow_id_a, &redaction).await?;
                let db = client.get_flow_detail(&args.flow_id_b, &redaction).await?;
                let rqa = map_diff_body_res(
                    client
                        .get_flow_body(&args.flow_id_a, "request", "text", 0, 65536, &redaction)
                        .await,
                );
                let rqb = map_diff_body_res(
                    client
                        .get_flow_body(&args.flow_id_b, "request", "text", 0, 65536, &redaction)
                        .await,
                );
                let rsa = map_diff_body_res(
                    client
                        .get_flow_body(&args.flow_id_a, "response", "text", 0, 65536, &redaction)
                        .await,
                );
                let rsb = map_diff_body_res(
                    client
                        .get_flow_body(&args.flow_id_b, "response", "text", 0, 65536, &redaction)
                        .await,
                );
                (
                    mode,
                    compute_flow_diff(&da, rqa.as_ref(), rsa.as_ref(), &db, rqb.as_ref(), rsb.as_ref()),
                )
            };
            if ctx.json {
                emit_json_ok(&mode, Some(!args.no_redact), diff_val);
            } else {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&diff_val).unwrap_or_default()
                );
            }
            Ok(())
        }
        FlowsAction::Export(args) => {
            let fmt = normalize_export_format(&args.format)?;
            let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
            let mode = client.runtime().mode.as_str().to_string();
            let redaction = build_redaction_query(args.no_redact, &args.reveal_headers);

            let (content, data) = if fmt == "har" {
                let detail = client.get_flow_detail(&args.flow_id, &redaction).await?;
                let sid = detail
                    .get("session_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default();
                let har_text = client
                    .export_har(sid, std::slice::from_ref(&args.flow_id), &redaction)
                    .await?;
                let payload = json!({
                    "flow_id": args.flow_id,
                    "format": "har",
                    "redacted": !args.no_redact,
                    "content": har_text,
                });
                (har_text, payload)
            } else {
                let res = client.export_code(&args.flow_id, fmt, &redaction).await?;
                let code = res
                    .get("code")
                    .and_then(|v| v.as_str())
                    .unwrap_or_default()
                    .to_string();
                (code, res)
            };

            if let Some(ref out_path) = args.out {
                fs::write(out_path, &content)?;
            }
            if ctx.json {
                emit_json_ok(&mode, Some(!args.no_redact), data);
            } else if let Some(ref out_path) = args.out {
                println!("Exported {} to {}", fmt, out_path.display());
            } else {
                println!("{content}");
            }
            Ok(())
        }
    }
}

fn matches_tail_filter(item: &Value, args: &FlowsTailArgs) -> bool {
    if let Some(ref host_f) = args.host {
        let host = item.get("host").and_then(|v| v.as_str()).unwrap_or("");
        if !host.to_ascii_lowercase().contains(&host_f.to_ascii_lowercase()) {
            return false;
        }
    }
    if let Some(ref method_f) = args.method {
        let method = item.get("method").and_then(|v| v.as_str()).unwrap_or("");
        if !method.eq_ignore_ascii_case(method_f) {
            return false;
        }
    }
    if let Some(ref status_f) = args.status {
        let low = status_f.to_ascii_lowercase();
        let code = item.get("status_code").and_then(|v| v.as_i64());
        let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("");
        let tls_err = item.get("tls_error_category").and_then(|v| v.as_str());
        let ok = match low.as_str() {
            "error" => state == "error" || tls_err.is_some() || code.is_some_and(|c| c >= 500),
            "2xx" => code.is_some_and(|c| (200..300).contains(&c)),
            "3xx" => code.is_some_and(|c| (300..400).contains(&c)),
            "4xx" => code.is_some_and(|c| (400..500).contains(&c)),
            "5xx" => code.is_some_and(|c| (500..600).contains(&c)),
            _ => low.parse::<i64>().ok().is_some_and(|n| code == Some(n)),
        };
        if !ok {
            return false;
        }
    }
    if let Some(ref q) = args.query {
        let needle = q.to_ascii_lowercase();
        let url = item.get("url").and_then(|v| v.as_str()).unwrap_or("").to_ascii_lowercase();
        if !url.contains(&needle) {
            return false;
        }
    }
    true
}

async fn cmd_flows_tail(ctx: &GlobalContext, args: FlowsTailArgs) -> Result<(), AppError> {
    let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
    let mut ws = client.connect_ws_tail().await?;
    let max_dur = match &args.timeout {
        Some(raw) => Some(
            parse_duration(raw).map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?,
        ),
        None => None,
    };
    let deadline = max_dur.map(|d| Instant::now() + d);
    let mut emitted = 0usize;

    loop {
        let next_msg = if let Some(dl) = deadline {
            let rem = dl.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match tokio::time::timeout(rem, ws.next()).await {
                Ok(Some(msg)) => msg,
                Ok(None) | Err(_) => break,
            }
        } else {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => break,
                item = ws.next() => match item {
                    Some(msg) => msg,
                    None => break,
                }
            }
        };

        let msg = match next_msg {
            Ok(m) => m,
            Err(_) => break,
        };
        if let Message::Text(txt) = msg {
            let Ok(parsed) = serde_json::from_str::<Value>(&txt) else {
                continue;
            };
            if parsed.get("type").and_then(|v| v.as_str()) != Some("flow.batch") {
                continue;
            }
            let Some(upserts) = parsed.get("upserts").and_then(|v| v.as_array()) else {
                continue;
            };
            for item in upserts {
                if !matches_tail_filter(item, &args) {
                    continue;
                }
                if args.jsonl || ctx.json {
                    println!("{}", serde_json::to_string(item).unwrap_or_default());
                } else {
                    let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("-");
                    let method = item.get("method").and_then(|v| v.as_str()).unwrap_or("-");
                    let status = item
                        .get("status_code")
                        .and_then(|v| v.as_i64())
                        .map(|c| c.to_string())
                        .unwrap_or_else(|| "...".into());
                    let url = item.get("url").and_then(|v| v.as_str()).unwrap_or("-");
                    println!("{id:<18} {method:<7} {status:<6} {url}");
                }
                emitted += 1;
                if args.count.is_some_and(|max_c| emitted >= max_c) {
                    return Ok(());
                }
            }
        }
    }
    Ok(())
}

async fn cmd_ssl(ctx: &GlobalContext, action: SslAction) -> Result<(), AppError> {
    let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
    let mode = client.runtime().mode.as_str().to_string();
    let data = match action {
        SslAction::List => client.get_ssl_rules().await?,
        SslAction::Enable {
            domain,
            persist,
            wildcard,
        } => {
            client
                .toggle_ssl_domain(&domain, true, wildcard, !persist)
                .await?
        }
        SslAction::Disable {
            domain,
            persist,
            wildcard,
        } => {
            client
                .toggle_ssl_domain(&domain, false, wildcard, !persist)
                .await?
        }
        SslAction::ClearEphemeral => client.clear_ephemeral_ssl().await?,
    };
    if ctx.json {
        emit_json_ok(&mode, None, data);
    } else {
        println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
    }
    Ok(())
}

async fn cmd_mock(ctx: &GlobalContext, action: MockAction) -> Result<(), AppError> {
    let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
    let mode = client.runtime().mode.as_str().to_string();
    let data = match action {
        MockAction::List { all } => {
            if all {
                client.get_rewrite_rules().await?
            } else {
                client.list_ephemeral_mocks().await?
            }
        }
        MockAction::Add(args) => {
            let args = *args;
            let ttl_seconds = match &args.ttl {
                Some(raw) => {
                    let dur = parse_duration(raw)
                        .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
                    Some(dur.as_secs().max(1))
                }
                None => None,
            };
            let payload = if let Some(ref target_url) = args.map_remote {
                json!({
                    "kind": "map_remote",
                    "source": "agent",
                    "ttl_seconds": ttl_seconds,
                    "rule": {
                        "name": args.name.unwrap_or_else(|| format!("Temp remote: {}", args.url_pattern)),
                        "url_pattern": args.url_pattern,
                        "target_url": target_url,
                        "is_regex": args.regex,
                        "methods": args.methods,
                        "enabled": true,
                    }
                })
            } else {
                let headers = parse_header_args(&args.headers)?;
                let (source_type, body_text, file_path) = if let Some(ref fp) = args.body_file {
                    let abs_path = if fp.is_absolute() {
                        fp.clone()
                    } else {
                        std::env::current_dir()?.join(fp)
                    };
                    ("file", String::new(), abs_path.to_string_lossy().to_string())
                } else {
                    ("inline", args.body.unwrap_or_default(), String::new())
                };
                json!({
                    "kind": "map_local",
                    "source": "agent",
                    "ttl_seconds": ttl_seconds,
                    "rule": {
                        "name": args.name.unwrap_or_else(|| format!("Temp mock: {}", args.url_pattern)),
                        "url_pattern": args.url_pattern,
                        "is_regex": args.regex,
                        "methods": args.methods,
                        "status_code": args.status.unwrap_or(200),
                        "content_type": args.content_type.unwrap_or_else(|| "application/json; charset=utf-8".to_string()),
                        "headers": headers,
                        "source_type": source_type,
                        "body_text": body_text,
                        "file_path": file_path,
                        "enabled": true,
                    }
                })
            };
            client.add_ephemeral_mock(payload).await?
        }
        MockAction::Remove { rule_id } => client.remove_ephemeral_mock(&rule_id).await?,
        MockAction::Clear => client.clear_ephemeral_mocks().await?,
    };
    if ctx.json {
        emit_json_ok(&mode, None, data);
    } else {
        println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
    }
    Ok(())
}

async fn cmd_replay(ctx: &GlobalContext, args: ReplayArgs) -> Result<(), AppError> {
    let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
    let mode = client.runtime().mode.as_str().to_string();
    let redaction = build_redaction_query(args.no_redact, &args.reveal_headers);
    let data = client
        .replay_flow(&args.flow_id, args.allow_mutating, args.max_bytes, &redaction)
        .await?;
    if ctx.json {
        emit_json_ok(&mode, Some(!args.no_redact), data);
    } else {
        println!(
            "Replayed -> flow {} (HTTP {}, {}ms)",
            data["flow_id"].as_str().unwrap_or("-"),
            data["status_code"]
                .as_i64()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".into()),
            data["duration_ms"].as_i64().unwrap_or(0)
        );
    }
    Ok(())
}

async fn cmd_compose(ctx: &GlobalContext, args: ComposeArgs) -> Result<(), AppError> {
    let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
    let mode = client.runtime().mode.as_str().to_string();
    let redaction = build_redaction_query(args.no_redact, &args.reveal_headers);
    let headers = parse_header_args(&args.headers)?;
    let body_text = if let Some(ref fp) = args.body_file {
        const MAX_COMPOSE_BODY_FILE_BYTES: u64 = 20 * 1024 * 1024;
        let meta = fs::metadata(fp)?;
        if !meta.is_file() {
            return Err(AppError::coded(
                "INVALID_ARGUMENTS",
                format!("Compose body file '{}' is not a regular file.", fp.display()),
                None,
            ));
        }
        if meta.len() > MAX_COMPOSE_BODY_FILE_BYTES {
            return Err(AppError::coded(
                "INVALID_ARGUMENTS",
                format!(
                    "Compose body file '{}' exceeds the 20 MiB safety limit.",
                    fp.display()
                ),
                None,
            ));
        }
        Some(fs::read_to_string(fp)?)
    } else {
        args.body
    };
    let payload = json!({
        "method": args.method.to_ascii_uppercase(),
        "url": args.url,
        "headers": headers,
        "body_text": body_text,
        "follow_redirects": args.follow_redirects,
        "insecure_ssl": args.insecure,
        "allow_mutating": args.allow_mutating,
        "max_bytes": args.max_bytes,
    });
    let data = client.compose_request(payload, &redaction).await?;
    if ctx.json {
        emit_json_ok(&mode, Some(!args.no_redact), data);
    } else {
        println!(
            "{} -> flow {} (HTTP {}, {}ms)",
            args.method.to_ascii_uppercase(),
            data["flow_id"].as_str().unwrap_or("-"),
            data["status_code"]
                .as_i64()
                .map(|c| c.to_string())
                .unwrap_or_else(|| "-".into()),
            data["duration_ms"].as_i64().unwrap_or(0)
        );
    }
    Ok(())
}

async fn cmd_sessions(ctx: &GlobalContext, action: SessionsAction) -> Result<(), AppError> {
    match action {
        SessionsAction::List { offline } => {
            let (mode, data) = if offline {
                let store = OfflineStore::open(&ctx.paths)?;
                ("offline".to_string(), store.list_sessions()?)
            } else {
                let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
                let mode = client.runtime().mode.as_str().to_string();
                (mode, client.list_sessions().await?)
            };
            if ctx.json {
                emit_json_ok(&mode, None, data);
            } else {
                println!("{}", serde_json::to_string_pretty(&data).unwrap_or_default());
            }
            Ok(())
        }
        SessionsAction::New { name } => {
            let client = EngineClient::attach(&ctx.paths, ctx.timeout).await?;
            let mode = client.runtime().mode.as_str().to_string();
            let data = client.create_session(name.as_deref()).await?;
            if ctx.json {
                emit_json_ok(&mode, None, data);
            } else {
                println!(
                    "Created active session: {}",
                    data["active_session_id"].as_str().unwrap_or("-")
                );
            }
            Ok(())
        }
    }
}

fn cmd_skill(ctx: &GlobalContext, action: SkillAction) -> Result<(), AppError> {
    match action {
        SkillAction::Show => {
            print!("{EMBEDDED_SKILL_MD}");
            Ok(())
        }
        SkillAction::Status { target, dir } => {
            let data = skill_status(target.as_deref(), dir.as_deref())?;
            if ctx.json {
                emit_json_ok("local", None, data);
            } else {
                println!(
                    "GlassProxy Agent Skill Status (bundled v{}):",
                    data["bundled_version"].as_str().unwrap_or("-")
                );
                if let Some(targets) = data["targets"].as_array() {
                    for item in targets {
                        let status = item["status"].as_str().unwrap_or("-");
                        let ver = item["installed_version"]
                            .as_str()
                            .map(|v| format!(" v{v}"))
                            .unwrap_or_default();
                        println!(
                            "  - [{}] {} ({}{})",
                            item["target"].as_str().unwrap_or("-"),
                            item["path"].as_str().unwrap_or("-"),
                            status,
                            ver
                        );
                    }
                }
                if let Some(warnings) = data["warnings"].as_array() {
                    for w in warnings {
                        if let Some(msg) = w.as_str() {
                            println!("  ! {msg}");
                        }
                    }
                }
            }
            Ok(())
        }
        SkillAction::Install { target, dir, force } => {
            let data = install_skill(&target, dir.as_deref(), force)?;
            if ctx.json {
                emit_json_ok("local", None, data);
            } else {
                println!("Installed GlassProxy Agent SKILL.md:");
                if let Some(items) = data["installed"].as_array() {
                    for item in items {
                        println!(
                            "  - [{}] {} ({})",
                            item["target"].as_str().unwrap_or("-"),
                            item["path"].as_str().unwrap_or("-"),
                            item["status"].as_str().unwrap_or("-")
                        );
                    }
                }
            }
            Ok(())
        }
        SkillAction::Update { target, dir, force } => {
            let data = update_skill(target.as_deref(), dir.as_deref(), force)?;
            if ctx.json {
                emit_json_ok("local", None, data);
            } else {
                let items = data["results"].as_array().map(Vec::as_slice).unwrap_or(&[]);
                if items.is_empty() {
                    println!(
                        "No existing GlassProxy skill installations found. Run `glassproxy skill install` first."
                    );
                } else {
                    println!(
                        "Updated GlassProxy Agent SKILL.md (bundled v{}):",
                        data["version"].as_str().unwrap_or("-")
                    );
                    for item in items {
                        println!(
                            "  - [{}] {} ({})",
                            item["target"].as_str().unwrap_or("-"),
                            item["path"].as_str().unwrap_or("-"),
                            item["status"].as_str().unwrap_or("-")
                        );
                    }
                    if let Some(warnings) = data["warnings"].as_array() {
                        for w in warnings {
                            if let Some(msg) = w.as_str() {
                                println!("  ! {msg}");
                            }
                        }
                    }
                }
            }
            Ok(())
        }
    }
}

async fn cmd_mcp(ctx: &GlobalContext, args: McpArgs) -> Result<(), AppError> {
    // 1. Offline stdio -> Streamable HTTP bridge to a remote LAN GlassProxy host
    if let Some(remote_url) = args.connect {
        let token = args.token.unwrap_or_default();
        return run_stdio_http_bridge(remote_url, token, ctx.timeout).await;
    }

    let source = McpEngineSource::RuntimeFile {
        paths: Box::new(ctx.paths.clone()),
        timeout: ctx.timeout,
    };

    // 2. Local zero-port stdio MCP server (default)
    if args.transport == McpTransportArg::Stdio && !args.lan && args.host.is_none() {
        return run_stdio_server(source).await;
    }

    // 3. Standalone Streamable HTTP MCP server (local or LAN)
    let bind_host = if args.lan {
        args.host.unwrap_or_else(|| "0.0.0.0".to_string())
    } else {
        args.host.unwrap_or_else(|| "127.0.0.1".to_string())
    };
    let (token, using_shared_secret) = match args.token.filter(|t| !t.trim().is_empty()) {
        Some(t) => (t, false),
        None => (
            load_or_create_mcp_lan_secret(&ctx.paths.mcp_lan_secret_path)?.token,
            true,
        ),
    };

    let mut manager = McpHttpManager::new(
        source,
        token,
        args.access_mode.into(),
        args.allow_unredacted,
    );
    if using_shared_secret {
        manager = manager.with_secret_file(ctx.paths.mcp_lan_secret_path.clone());
    }
    let bound_port = manager.start(&bind_host, args.port, false).await?;
    eprintln!(
        "GlassProxy MCP Streamable HTTP server listening on http://{bind_host}:{bound_port}/mcp (access_mode={}, unredacted={})",
        LanMcpAccessMode::from(args.access_mode).as_str(),
        args.allow_unredacted
    );
    eprintln!(
        "Auth token loaded from {} (or --token / GLASSPROXY_MCP_TOKEN). Press Ctrl+C to stop.",
        ctx.paths.mcp_lan_secret_path.display()
    );

    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sigterm = signal(SignalKind::terminate()).ok();
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = async {
                if let Some(ref mut s) = sigterm {
                    s.recv().await;
                } else {
                    std::future::pending::<()>().await;
                }
            } => {}
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }

    manager.stop().await;
    Ok(())
}
