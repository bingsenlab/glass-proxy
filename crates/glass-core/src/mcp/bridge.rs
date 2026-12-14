use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::AppError;

use super::protocol::{jsonrpc_error, DEFAULT_PROTOCOL_VERSION, JSONRPC_INTERNAL_ERROR};

const MCP_SESSION_HEADER: &str = "mcp-session-id";
const MCP_PROTOCOL_HEADER: &str = "mcp-protocol-version";

/// Lightweight offline `stdio` -> Streamable HTTP bridge for legacy stdio-only MCP clients
/// connecting across a LAN to a remote GlassProxy host (`glassproxy mcp --connect http://<ip>:8889/mcp`).
pub async fn run_stdio_http_bridge(
    endpoint_url: String,
    token: String,
    timeout: Duration,
) -> Result<(), AppError> {
    let url = endpoint_url.trim().to_string();
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(AppError::coded(
            "INVALID_ARGUMENTS",
            format!("Invalid remote MCP endpoint URL '{url}'. Expected http://<lan-ip>:<port>/mcp."),
            None,
        ));
    }
    if token.trim().is_empty() {
        return Err(AppError::coded(
            "MISSING_TOKEN",
            "A Bearer token is required to connect to a remote GlassProxy LAN MCP server.",
            Some("Pass `--token <token>` or set `GLASSPROXY_MCP_TOKEN`.".into()),
        ));
    }

    // Ensure bridge timeout accommodates `tail_flows` max wait (60s) + network headroom.
    let effective_timeout = timeout.max(Duration::from_secs(75));
    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(effective_timeout)
        .build()?;

    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    let mut session_id: Option<String> = None;
    let mut protocol_version: String = DEFAULT_PROTOCOL_VERSION.to_string();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let parsed: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let err_resp = jsonrpc_error(
                    Value::Null,
                    super::protocol::JSONRPC_PARSE_ERROR,
                    format!("Parse error: {err}"),
                    None,
                );
                write_line(&mut stdout, &err_resp).await?;
                continue;
            }
        };
        let mut req = http
            .post(&url)
            .bearer_auth(token.trim())
            .header("Accept", "application/json, text/event-stream")
            .header("Content-Type", "application/json")
            .header(MCP_PROTOCOL_HEADER, &protocol_version)
            .body(trimmed.to_string());
        if let Some(ref sid) = session_id {
            req = req.header(MCP_SESSION_HEADER, sid);
        }

        let resp = match req.send().await {
            Ok(r) => r,
            Err(err) => {
                if let Some(err_resp) = build_error_for_request(
                    &parsed,
                    JSONRPC_INTERNAL_ERROR,
                    format!("Remote MCP HTTP request failed: {err}"),
                    None,
                ) {
                    write_line(&mut stdout, &err_resp).await?;
                }
                continue;
            }
        };

        if let Some(new_sid) = resp
            .headers()
            .get(MCP_SESSION_HEADER)
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            session_id = Some(new_sid.to_string());
        }

        let status = resp.status();
        let content_type = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("")
            .to_ascii_lowercase();
        let body = match resp.text().await {
            Ok(b) => b,
            Err(err) => {
                if let Some(err_resp) = build_error_for_request(
                    &parsed,
                    JSONRPC_INTERNAL_ERROR,
                    format!("Failed reading remote MCP HTTP response body: {err}"),
                    Some(json!({ "http_status": status.as_u16() })),
                ) {
                    write_line(&mut stdout, &err_resp).await?;
                }
                continue;
            }
        };

        // Check non-success HTTP status BEFORE checking empty body so empty 401/403/404/413/429
        // responses never hang single OR batch stdio MCP callers.
        if !status.is_success() {
            if matches!(status.as_u16(), 401 | 404) {
                session_id = None;
            }
            let msg = format!(
                "Remote GlassProxy MCP server returned HTTP {}{}",
                status.as_u16(),
                if body.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", body.trim())
                }
            );
            if let Some(err_resp) = build_error_for_request(
                &parsed,
                JSONRPC_INTERNAL_ERROR,
                msg,
                Some(json!({
                    "http_status": status.as_u16(),
                    "session_cleared": matches!(status.as_u16(), 401 | 404),
                })),
            ) {
                write_line(&mut stdout, &err_resp).await?;
            }
            continue;
        }

        if status.as_u16() == 202 || body.trim().is_empty() {
            continue;
        }

        if content_type.contains("text/event-stream") {
            for raw_line in body.lines() {
                if let Some(data) = raw_line.strip_prefix("data:") {
                    let payload = data.trim();
                    if !payload.is_empty() {
                        if let Ok(val) = serde_json::from_str::<Value>(payload) {
                            capture_negotiated_version(&val, &mut protocol_version);
                            write_line(&mut stdout, &val).await?;
                        }
                    }
                }
            }
        } else if let Ok(val) = serde_json::from_str::<Value>(&body) {
            capture_negotiated_version(&val, &mut protocol_version);
            write_line(&mut stdout, &val).await?;
        }
    }

    // Best-effort session teardown on clean stdin EOF
    if let Some(ref sid) = session_id {
        let _ = http
            .delete(&url)
            .bearer_auth(token.trim())
            .header(MCP_PROTOCOL_HEADER, &protocol_version)
            .header(MCP_SESSION_HEADER, sid)
            .send()
            .await;
    }

    Ok(())
}

fn capture_negotiated_version(resp: &Value, target: &mut String) {
    if let Some(v) = resp
        .get("result")
        .and_then(|r| r.get("protocolVersion"))
        .and_then(|v| v.as_str())
    {
        if !v.trim().is_empty() {
            *target = v.trim().to_string();
        }
    }
}

async fn write_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<(), AppError> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    stdout.write_all(&bytes).await?;
    stdout.flush().await?;
    Ok(())
}

/// Build a JSON-RPC error payload matching either a single request object (with an `id`)
/// or a JSON-RPC batch array (emitting one error per item carrying an `id`).
/// Pure notification objects or notification-only batches return `None`.
fn build_error_for_request(
    parsed: &Value,
    code: i64,
    message: String,
    data: Option<Value>,
) -> Option<Value> {
    match parsed {
        Value::Object(obj) => obj
            .get("id")
            .cloned()
            .map(|id| jsonrpc_error(id, code, message, data)),
        Value::Array(items) => {
            let errors: Vec<Value> = items
                .iter()
                .filter_map(|item| {
                    item.as_object()
                        .and_then(|obj| obj.get("id"))
                        .cloned()
                        .map(|id| jsonrpc_error(id, code, message.clone(), data.clone()))
                })
                .collect();
            if errors.is_empty() {
                None
            } else {
                Some(Value::Array(errors))
            }
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_error_handles_single_notification_and_batch() {
        let single = json!({"jsonrpc": "2.0", "id": 7, "method": "tools/list"});
        let err = build_error_for_request(&single, -32603, "HTTP 401".into(), None).unwrap();
        assert_eq!(err["id"], 7);
        assert_eq!(err["error"]["code"], -32603);

        let notif = json!({"jsonrpc": "2.0", "method": "notifications/initialized"});
        assert!(build_error_for_request(&notif, -32603, "HTTP 401".into(), None).is_none());

        let batch = json!([
            {"jsonrpc": "2.0", "id": 1, "method": "tools/list"},
            {"jsonrpc": "2.0", "method": "notifications/initialized"},
            {"jsonrpc": "2.0", "id": "b", "method": "ping"}
        ]);
        let batch_err = build_error_for_request(
            &batch,
            -32603,
            "HTTP 401".into(),
            Some(json!({"http_status": 401})),
        )
        .unwrap();
        let arr = batch_err.as_array().expect("batch error must be array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 1);
        assert_eq!(arr[1]["id"], "b");
        assert_eq!(arr[1]["error"]["data"]["http_status"], 401);
    }
}
