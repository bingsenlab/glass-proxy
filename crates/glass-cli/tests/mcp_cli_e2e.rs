use std::io::{BufRead, BufReader, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};

use serde_json::{json, Value};

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_glassproxy"))
}

fn send_and_read(
    stdin: &mut impl Write,
    reader: &mut BufReader<impl std::io::Read>,
    msg: &Value,
) -> Value {
    let line = serde_json::to_string(msg).unwrap();
    writeln!(stdin, "{line}").unwrap();
    stdin.flush().unwrap();
    let mut resp_line = String::new();
    let n = reader.read_line(&mut resp_line).unwrap();
    assert!(n > 0, "unexpected EOF from glassproxy mcp stdout");
    serde_json::from_str(resp_line.trim()).unwrap_or_else(|e| {
        panic!("invalid JSON-RPC response ({e}): {resp_line:?}")
    })
}

#[test]
fn cli_mcp_stdio_and_remote_lan_bridge_e2e() {
    let tmp = std::env::temp_dir().join(format!(
        "glassproxy-mcp-cli-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Test `glassproxy mcp` (stdio) when stopped -> initialize + tools/list + get_status(running: false)
    let mut stdio_child = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn glassproxy mcp stdio");

    {
        let mut child_in = stdio_child.stdin.take().unwrap();
        let child_out = stdio_child.stdout.take().unwrap();
        let mut reader = BufReader::new(child_out);

        let init = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "stdio-e2e", "version": "0.1" }
                }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "glassproxy");
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");

        writeln!(
            child_in,
            "{}",
            json!({"jsonrpc": "2.0", "method": "notifications/initialized"})
        )
        .unwrap();
        child_in.flush().unwrap();

        let listed = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        );
        assert_eq!(listed["result"]["tools"].as_array().unwrap().len(), 11);

        let status_resp = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": { "name": "get_status", "arguments": {} }
            }),
        );
        assert_eq!(status_resp["result"]["isError"], false);
        let txt = status_resp["result"]["content"][0]["text"].as_str().unwrap();
        let payload: Value = serde_json::from_str(txt).unwrap();
        assert_eq!(payload["running"], false);
    }
    let exit = stdio_child.wait().unwrap();
    assert!(exit.success(), "stdio MCP should exit cleanly on stdin EOF");

    // 2. Start headless daemon WITH `--mcp-lan --mcp-port 0` and verify `glassproxy mcp --connect` bridge!
    let start_out = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args([
            "daemon",
            "start",
            "--port",
            "0",
            "--mcp-lan",
            "--mcp-port",
            "0",
        ])
        .output()
        .expect("start daemon with mcp-lan");
    assert!(
        start_out.status.success(),
        "daemon start failed: stdout={} stderr={}",
        String::from_utf8_lossy(&start_out.stdout),
        String::from_utf8_lossy(&start_out.stderr)
    );
    let started: Value =
        serde_json::from_str(String::from_utf8_lossy(&start_out.stdout).trim()).unwrap();
    let mcp_port = started["data"]["mcp_lan"]["port"]
        .as_u64()
        .expect("daemon must report active mcp_lan.port");
    assert!(mcp_port > 0);

    let secret_raw: Value = serde_json::from_str(
        &std::fs::read_to_string(tmp.join("mcp_lan_secret.json")).expect("read secret"),
    )
    .unwrap();
    let lan_token = secret_raw["token"].as_str().unwrap().to_string();

    // Connect via `glassproxy mcp --connect http://127.0.0.1:<mcp_port>/mcp` (stdio -> HTTP bridge)
    let mut bridge = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .args([
            "mcp",
            "--connect",
            &format!("http://127.0.0.1:{mcp_port}/mcp"),
        ])
        .env("GLASSPROXY_MCP_TOKEN", &lan_token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn stdio->HTTP bridge");

    {
        let mut child_in = bridge.stdin.take().unwrap();
        let child_out = bridge.stdout.take().unwrap();
        let mut reader = BufReader::new(child_out);

        let init = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-06-18",
                    "capabilities": {},
                    "clientInfo": { "name": "bridge-client", "version": "1.0" }
                }
            }),
        );
        assert_eq!(init["result"]["serverInfo"]["name"], "glassproxy");

        let status_resp = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": { "name": "get_status", "arguments": {} }
            }),
        );
        assert_eq!(status_resp["result"]["isError"], false);
        let txt = status_resp["result"]["content"][0]["text"].as_str().unwrap();
        let payload: Value = serde_json::from_str(txt).unwrap();
        assert_eq!(payload["running"], true);
        assert_eq!(payload["transport"], "mcp-http-lan");
        assert_eq!(payload["effective_access_mode"], "debug");
    }
    let bridge_exit = bridge.wait().unwrap();
    assert!(bridge_exit.success(), "bridge should exit cleanly on EOF");

    // 2b. Verify bridge surfaces empty-body HTTP 401 as a JSON-RPC error instead of hanging!
    let mut bad_bridge = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .args([
            "mcp",
            "--connect",
            &format!("http://127.0.0.1:{mcp_port}/mcp"),
        ])
        .env("GLASSPROXY_MCP_TOKEN", "wrong-token-for-401-test")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn bad-token bridge");
    {
        let mut child_in = bad_bridge.stdin.take().unwrap();
        let child_out = bad_bridge.stdout.take().unwrap();
        let mut reader = BufReader::new(child_out);
        let err_resp = send_and_read(
            &mut child_in,
            &mut reader,
            &json!({"jsonrpc": "2.0", "id": 77, "method": "initialize", "params": {"protocolVersion": "2025-06-18"}}),
        );
        assert_eq!(err_resp["id"], 77);
        assert_eq!(err_resp["error"]["data"]["http_status"], 401);

        // Batch HTTP 401 must emit a JSON-RPC error array with one error per id-bearing item (no hang).
        let batch_err = send_and_read(
            &mut child_in,
            &mut reader,
            &json!([
                {"jsonrpc": "2.0", "id": 78, "method": "tools/list"},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": "b79", "method": "ping"}
            ]),
        );
        let arr = batch_err
            .as_array()
            .expect("batch HTTP 401 must return a JSON-RPC error array");
        assert_eq!(arr.len(), 2);
        assert_eq!(arr[0]["id"], 78);
        assert_eq!(arr[0]["error"]["data"]["http_status"], 401);
        assert_eq!(arr[1]["id"], "b79");
        assert_eq!(arr[1]["error"]["data"]["http_status"], 401);
    }
    assert!(bad_bridge.wait().unwrap().success());

    // 3. Stop headless daemon cleanly
    let stop_out = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args(["daemon", "stop", "--timeout", "10s"])
        .output()
        .expect("stop daemon");
    assert!(stop_out.status.success());

    // 4. Verify plain `daemon start` uses camelCase settings.json properly:
    //    - when persisted global access is `off` + `mcpLanEnabled: true`, it does NOT resurrect LAN MCP
    //    - when persisted global access is `debug` + `mcpLanEnabled: true`, it DOES auto-start LAN MCP
    std::fs::write(
        tmp.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "proxyPort": 8888,
            "agentAccessMode": "off",
            "mcpLanEnabled": true,
            "mcpLanPort": 0
        }))
        .unwrap(),
    )
    .unwrap();
    let start_no_lan = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args(["daemon", "start", "--port", "0"])
        .output()
        .expect("start daemon with persisted global off");
    assert!(start_no_lan.status.success());
    let started2: Value =
        serde_json::from_str(String::from_utf8_lossy(&start_no_lan.stdout).trim()).unwrap();
    assert!(
        started2["data"]["mcp_lan"].is_null(),
        "plain daemon start must NOT silently resurrect LAN MCP when persisted global mode was off: {started2}"
    );
    let stop_out2 = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args(["daemon", "stop", "--timeout", "10s"])
        .output()
        .expect("stop daemon 2");
    assert!(stop_out2.status.success());

    // Control assertion proving camelCase `settings.json` fields are genuinely loaded by daemon start:
    std::fs::write(
        tmp.join("settings.json"),
        serde_json::to_string_pretty(&json!({
            "proxyPort": 8888,
            "agentAccessMode": "debug",
            "mcpLanEnabled": true,
            "mcpLanPort": 0
        }))
        .unwrap(),
    )
    .unwrap();
    let start_with_lan = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args(["daemon", "start", "--port", "0"])
        .output()
        .expect("start daemon with persisted debug + mcpLanEnabled");
    assert!(start_with_lan.status.success());
    let started3: Value =
        serde_json::from_str(String::from_utf8_lossy(&start_with_lan.stdout).trim()).unwrap();
    assert_eq!(
        started3["data"]["mcp_lan"]["enabled"], true,
        "persisted debug + mcpLanEnabled=true must auto-start LAN MCP: {started3}"
    );
    assert!(started3["data"]["mcp_lan"]["port"].as_u64().unwrap_or(0) > 0);
    let stop_out3 = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .arg("--json")
        .args(["daemon", "stop", "--timeout", "10s"])
        .output()
        .expect("stop daemon 3");
    assert!(stop_out3.status.success());

    let _ = std::fs::remove_dir_all(&tmp);
}
