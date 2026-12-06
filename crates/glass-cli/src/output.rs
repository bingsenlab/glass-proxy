use std::process::ExitCode;

use glass_core::error::AppError;
use serde_json::{json, Value};

pub fn exit_code_for_error(err: &AppError) -> ExitCode {
    let code = match err.code() {
        "BAD_REQUEST" | "CONFIG_ERROR" | "INVALID_ARGUMENTS" => 2,
        "NOT_RUNNING" | "STALE_RUNTIME" => 3,
        "AGENT_ACCESS_DISABLED"
        | "CLI_FORBIDDEN"
        | "CLI_ORIGIN_FORBIDDEN"
        | "MUTATING_REQUIRES_CONFIRMATION"
        | "REDACTION_ENFORCED"
        | "UNAUTHORIZED" => 4,
        "NOT_FOUND" => 5,
        "INSTANCE_LOCKED" | "GUI_INSTANCE_ACTIVE" => 6,
        _ => 1,
    };
    ExitCode::from(code)
}

pub fn emit_json_ok(mode: &str, redacted: Option<bool>, data: Value) {
    let mut meta = json!({ "mode": mode });
    if let Some(r) = redacted {
        meta["redacted"] = Value::Bool(r);
    }
    let envelope = json!({
        "ok": true,
        "data": data,
        "meta": meta,
    });
    println!("{}", serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".into()));
}

pub fn emit_error(json_mode: bool, err: &AppError) {
    if json_mode {
        let mut err_obj = json!({
            "code": err.code(),
            "message": err.to_string(),
        });
        if let Some(hint) = err.hint() {
            err_obj["hint"] = Value::String(hint.to_string());
        }
        let envelope = json!({
            "ok": false,
            "error": err_obj,
        });
        println!("{}", serde_json::to_string(&envelope).unwrap_or_else(|_| "{}".into()));
    } else {
        eprintln!("Error [{}]: {}", err.code(), err);
        if let Some(hint) = err.hint() {
            eprintln!("Hint: {hint}");
        }
    }
}

pub fn print_flows_table(data: &Value) {
    let items = data
        .get("items")
        .and_then(|v| v.as_array())
        .map(Vec::as_slice)
        .unwrap_or(&[]);
    let total = data
        .get("total_matched")
        .and_then(|v| v.as_u64())
        .unwrap_or(items.len() as u64);

    if items.is_empty() {
        println!("No matching flows (total: {total}).");
        return;
    }

    println!(
        "{:<18} {:<7} {:<6} {:<8} {:<10} URL",
        "FLOW_ID", "METHOD", "STATUS", "TIME", "STATE"
    );
    for item in items {
        let id = item.get("id").and_then(|v| v.as_str()).unwrap_or("-");
        let method = item.get("method").and_then(|v| v.as_str()).unwrap_or("-");
        let status = item
            .get("status_code")
            .and_then(|v| v.as_i64())
            .map(|c| c.to_string())
            .unwrap_or_else(|| "-".to_string());
        let dur = item
            .get("duration_ms")
            .and_then(|v| v.as_i64())
            .map(|d| format!("{d}ms"))
            .unwrap_or_else(|| "-".to_string());
        let state = item.get("state").and_then(|v| v.as_str()).unwrap_or("-");
        let url = item.get("url").and_then(|v| v.as_str()).unwrap_or("-");
        println!("{id:<18} {method:<7} {status:<6} {dur:<8} {state:<10} {url}");
    }
    println!("Showing {} of {} matching flows.", items.len(), total);
}
