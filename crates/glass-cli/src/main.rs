mod commands;
mod diff;
mod duration;
mod output;
mod skill;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::Parser;
use glass_core::config::{default_app_root, AppPaths};
use glass_core::error::AppError;
use tracing_subscriber::EnvFilter;

use crate::commands::{dispatch, Commands, GlobalContext};
use crate::duration::parse_duration;
use crate::output::{emit_error, exit_code_for_error};

#[derive(Debug, Parser)]
#[command(
    name = "glassproxy",
    version,
    about = "GlassProxy CLI & Headless Daemon — Agent-Native network debugging workbench"
)]
struct Cli {
    /// Emit structured JSON envelope on stdout (recommended for Coding Agents and scripts)
    #[arg(long, global = true)]
    json: bool,

    /// Override GlassProxy data directory (also configurable via GLASSPROXY_DATA_DIR)
    #[arg(long, global = true, env = "GLASSPROXY_DATA_DIR")]
    data_dir: Option<PathBuf>,

    /// Timeout for control plane requests (e.g. 10s, 30s)
    #[arg(long, default_value = "10s")]
    timeout: String,

    #[command(subcommand)]
    command: Commands,
}

#[tokio::main]
async fn main() -> ExitCode {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("warn")),
        )
        .with_writer(std::io::stderr)
        .try_init();

    let cli = Cli::parse();
    let json_mode = cli.json;

    let run_res = async {
        let timeout = parse_duration(&cli.timeout)
            .map_err(|m| AppError::coded("INVALID_ARGUMENTS", m, None))?;
        let root = cli.data_dir.unwrap_or_else(default_app_root);
        let paths = AppPaths::from_root_readonly(root);
        let ctx = GlobalContext {
            json: json_mode,
            paths,
            timeout,
        };
        dispatch(ctx, cli.command).await
    }
    .await;

    match run_res {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            emit_error(json_mode, &err);
            exit_code_for_error(&err)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::commands::{FlowsAction, MockAction};

    #[test]
    fn flows_tail_timeout_does_not_collide_with_top_level_timeout() {
        let cli = Cli::try_parse_from(["glassproxy", "flows", "tail"]).expect("parse tail");
        assert_eq!(cli.timeout, "10s");
        match cli.command {
            Commands::Flows {
                action: FlowsAction::Tail(args),
            } => assert_eq!(args.timeout, None),
            other => panic!("unexpected command: {other:?}"),
        }

        let cli2 = Cli::try_parse_from([
            "glassproxy",
            "--timeout",
            "3s",
            "flows",
            "tail",
            "--timeout",
            "25s",
        ])
        .expect("parse both timeouts");
        assert_eq!(cli2.timeout, "3s");
        match cli2.command {
            Commands::Flows {
                action: FlowsAction::Tail(args),
            } => assert_eq!(args.timeout.as_deref(), Some("25s")),
            other => panic!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn mock_add_enforces_mutual_exclusion_between_map_remote_and_local_flags() {
        assert!(Cli::try_parse_from([
            "glassproxy",
            "mock",
            "add",
            "--match",
            "https://api.example.com/*",
            "--map-remote",
            "http://127.0.0.1:9000",
            "--body",
            "{}"
        ])
        .is_err());

        assert!(Cli::try_parse_from([
            "glassproxy",
            "mock",
            "add",
            "--match",
            "https://api.example.com/*",
            "--body",
            "{}",
            "--body-file",
            "mock.json"
        ])
        .is_err());

        let valid_remote = Cli::try_parse_from([
            "glassproxy",
            "mock",
            "add",
            "--match",
            "https://api.example.com/*",
            "--map-remote",
            "http://127.0.0.1:9000",
        ])
        .expect("valid map-remote");
        assert!(matches!(
            valid_remote.command,
            Commands::Mock {
                action: MockAction::Add(_)
            }
        ));
    }
}
