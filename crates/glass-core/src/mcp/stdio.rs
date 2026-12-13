use serde_json::Value;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::error::AppError;

use super::protocol::{
    jsonrpc_error, JsonRpcRequest, McpClientInfo, JSONRPC_INVALID_REQUEST, JSONRPC_PARSE_ERROR,
};
use super::tools::{handle_jsonrpc_request, McpCallContext, McpEngineSource};

/// Run a spec-compliant newline-delimited JSON-RPC 2.0 MCP server over `stdin` / `stdout`.
/// Never writes diagnostic logs to `stdout`; all tracing goes strictly to `stderr`.
pub async fn run_stdio_server(source: McpEngineSource) -> Result<(), AppError> {
    let stdin = tokio::io::stdin();
    let mut stdout = tokio::io::stdout();
    let mut lines = BufReader::new(stdin).lines();
    let mut client_info = McpClientInfo::default();

    while let Some(line) = lines.next_line().await? {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        let parsed_val: Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(err) => {
                let resp = jsonrpc_error(
                    Value::Null,
                    JSONRPC_PARSE_ERROR,
                    format!("Parse error: {err}"),
                    None,
                );
                write_json_line(&mut stdout, &resp).await?;
                continue;
            }
        };

        let ctx = McpCallContext::local_stdio(client_info.display_label());

        if let Some(batch) = parsed_val.as_array() {
            if batch.is_empty() {
                let resp = jsonrpc_error(
                    Value::Null,
                    JSONRPC_INVALID_REQUEST,
                    "Empty JSON-RPC batch",
                    None,
                );
                write_json_line(&mut stdout, &resp).await?;
                continue;
            }
            let mut responses = Vec::new();
            for item in batch {
                match serde_json::from_value::<JsonRpcRequest>(item.clone()) {
                    Ok(req) => {
                        let (resp_opt, init_opt) =
                            handle_jsonrpc_request(&source, &ctx, req).await;
                        if let Some((_, info)) = init_opt {
                            client_info = info;
                        }
                        if let Some(r) = resp_opt {
                            responses.push(r);
                        }
                    }
                    Err(err) => {
                        responses.push(jsonrpc_error(
                            Value::Null,
                            JSONRPC_INVALID_REQUEST,
                            format!("Invalid request: {err}"),
                            None,
                        ));
                    }
                }
            }
            if !responses.is_empty() {
                write_json_line(&mut stdout, &Value::Array(responses)).await?;
            }
        } else {
            match serde_json::from_value::<JsonRpcRequest>(parsed_val) {
                Ok(req) => {
                    let (resp_opt, init_opt) = handle_jsonrpc_request(&source, &ctx, req).await;
                    if let Some((_, info)) = init_opt {
                        client_info = info;
                    }
                    if let Some(resp) = resp_opt {
                        write_json_line(&mut stdout, &resp).await?;
                    }
                }
                Err(err) => {
                    let resp = jsonrpc_error(
                        Value::Null,
                        JSONRPC_INVALID_REQUEST,
                        format!("Invalid JSON-RPC request: {err}"),
                        None,
                    );
                    write_json_line(&mut stdout, &resp).await?;
                }
            }
        }
    }

    Ok(())
}

async fn write_json_line(stdout: &mut tokio::io::Stdout, value: &Value) -> Result<(), AppError> {
    let mut bytes = serde_json::to_vec(value)?;
    bytes.push(b'\n');
    stdout.write_all(&bytes).await?;
    stdout.flush().await?;
    Ok(())
}
