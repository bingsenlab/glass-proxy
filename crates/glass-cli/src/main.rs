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
    #[arg(long, global = true, default_value = "10s")]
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
        let paths = AppPaths::from_root(root)?;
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
