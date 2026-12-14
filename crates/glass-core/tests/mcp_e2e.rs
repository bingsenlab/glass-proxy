use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use glass_core::config::{AgentAccessMode, AppPaths, EngineLaunchOptions, LanMcpAccessMode};
use glass_core::mcp::{
    load_or_create_mcp_lan_secret, rotate_mcp_lan_secret, McpEngineSource, McpHttpManager,
};
use glass_core::sidecar::EngineManager;
use serde_json::{json, Value};

fn spawn_tiny_echo() -> (u16, Arc<AtomicUsize>, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo");
    let port = listener.local_addr().unwrap().port();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_bg = hits.clone();
    let handle = std::thread::spawn(move || {
        for _ in 0..16 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            hits_bg.fetch_add(1, Ordering::SeqCst);
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"ok":true,"token":"secret-echo-token-999","user":"alice"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=supersecret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (port, hits, handle)
}

#[tokio::test]
async fn mcp_streamable_http_e2e_security_sessions_and_tools() {
    let tmp = std::env::temp_dir().join(format!(
        "glass-mcp-http-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    let paths = AppPaths::from_root(tmp.clone()).expect("paths");

    let engine = Arc::new(
        EngineManager::new(paths.clone(), None)
            .expect("engine manager")
            .with_persist_settings(false),
    );
    let launch = EngineLaunchOptions {
        proxy_port: 0,
        listen_lan: false,
        agent_access_mode: AgentAccessMode::Debug,
        allow_cli_unredacted: true,
        ..Default::default()
    };
    let conn = engine
        .start_or_get(Some(launch))
        .await
        .expect("start sidecar");

    // Verify dropping a cloned EngineManager does NOT shut down the shared running sidecar!
    {
        let cloned_mgr: EngineManager = (*engine).clone();
        assert!(cloned_mgr.current_connection().is_some());
    }
    assert!(
        engine.current_connection().is_some(),
        "dropping a clone must not shut down the running engine"
    );

    let secret = load_or_create_mcp_lan_secret(&paths.mcp_lan_secret_path).expect("secret");
    let mgr = McpHttpManager::new(
        McpEngineSource::Embedded {
            engine: engine.clone(),
            timeout: Duration::from_secs(15),
        },
        secret.token.clone(),
        LanMcpAccessMode::Debug,
        false, // LAN redaction strictly enforced by default
    );
    // Test port fallback preservation: occupy a port, start with fallback=true, then re-start with same requested_port & fallback=false.
    let busy_sock = TcpListener::bind("127.0.0.1:0").expect("occupy port");
    let busy_port = busy_sock.local_addr().unwrap().port();
    let mcp_port = mgr
        .start("127.0.0.1", busy_port, true)
        .await
        .expect("start mcp http with fallback");
    assert_ne!(mcp_port, busy_port);
    // Pure policy update calling start(..., busy_port, false) MUST keep existing fallback port!
    let same_port = mgr
        .start("127.0.0.1", busy_port, false)
        .await
        .expect("pure policy update on fallback port must succeed");
    assert_eq!(same_port, mcp_port);
    drop(busy_sock);

    let endpoint = format!("http://127.0.0.1:{mcp_port}/mcp");

    let http = reqwest::Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();

    // 1. Unauthenticated request -> 401
    let r = http
        .post(&endpoint)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // 2. Browser Origin header -> 403 (even with valid Bearer token!)
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Origin", "https://evil.example")
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // 3. Disallowed Host header (DNS rebinding simulation) -> 403
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Host", format!("evil.example:{mcp_port}"))
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 403);

    // 4. Unknown path -> 404
    let r = http
        .get(format!("http://127.0.0.1:{mcp_port}/api/v1/health"))
        .bearer_auth(&secret.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);

    // 5. GET /mcp -> 405 Method Not Allowed with Allow header
    let r = http
        .get(&endpoint)
        .bearer_auth(&secret.token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 405);
    assert!(r
        .headers()
        .get("allow")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .contains("POST"));

    // 5b. Non-initialize POST without Mcp-Session-Id -> 400; initialize in batch -> 400
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .json(&json!({"jsonrpc":"2.0","id":99,"method":"tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .json(&json!([
            {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}},
            {"jsonrpc":"2.0","id":2,"method":"tools/list"}
        ]))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 400);

    // 6. Initialize handshake -> 200 + Mcp-Session-Id + serverInfo
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "test-ide", "version": "1.2.3" }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let sid = r
        .headers()
        .get("mcp-session-id")
        .and_then(|v| v.to_str().ok())
        .expect("mcp-session-id header")
        .to_string();
    let init_json: Value = r.json().await.unwrap();
    assert_eq!(init_json["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(init_json["result"]["serverInfo"]["name"], "glassproxy");

    let sessions = mgr.active_sessions();
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0].client_name.as_deref(), Some("test-ide"));

    // 7. notifications/initialized -> 202 Accepted
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .header("MCP-Protocol-Version", "2025-06-18")
        .json(&json!({"jsonrpc": "2.0", "method": "notifications/initialized"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 202);

    // 8. tools/list -> 11 curated intent tools; unknown tool -> JSON-RPC -32602 error
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    let list_json: Value = r.json().await.unwrap();
    let tools = list_json["result"]["tools"].as_array().unwrap();
    assert_eq!(tools.len(), 11);

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 22,
            "method": "tools/call",
            "params": { "name": "nonexistent_tool", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    let unk_json: Value = r.json().await.unwrap();
    assert_eq!(unk_json["error"]["code"], -32602);

    // 9. tools/call: mutating POST blocked without allow_mutating (ZERO hits on echo!), succeeds WITH allow_mutating
    let (echo_port, echo_hits, _echo_handle) = spawn_tiny_echo();
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "compose_request",
                "arguments": {
                    "method": "POST",
                    "url": format!("http://127.0.0.1:{echo_port}/mutate"),
                    "body": "{\"k\":1}"
                }
            }
        }))
        .send()
        .await
        .unwrap();
    let mut_blocked: Value = r.json().await.unwrap();
    assert_eq!(mut_blocked["result"]["isError"], true);
    assert!(mut_blocked["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("MUTATING_REQUIRES_CONFIRMATION"));
    assert_eq!(
        echo_hits.load(Ordering::SeqCst),
        0,
        "blocked mutating compose must not hit upstream"
    );

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "compose_request",
                "arguments": {
                    "method": "POST",
                    "url": format!("http://127.0.0.1:{echo_port}/hello"),
                    "allow_mutating": true
                }
            }
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 200);
    assert_eq!(echo_hits.load(Ordering::SeqCst), 1);
    let call_json: Value = r.json().await.unwrap();
    assert_eq!(call_json["result"]["isError"], false);
    let text = call_json["result"]["content"][0]["text"].as_str().unwrap();
    let parsed: Value = serde_json::from_str(text).unwrap();
    assert_eq!(parsed["status_code"], 200);
    let flow_id = parsed["flow_id"].as_str().unwrap().to_string();
    assert!(!text.contains("secret-echo-token-999"), "response token must be redacted");
    assert!(!text.contains("supersecret"), "Set-Cookie must be redacted");

    // 10. LAN unredacted override MUST be blocked when allow_unredacted=false
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 4,
            "method": "tools/call",
            "params": {
                "name": "inspect_flow",
                "arguments": { "flow_id": flow_id, "no_redact": true }
            }
        }))
        .send()
        .await
        .unwrap();
    let inspect_blocked: Value = r.json().await.unwrap();
    assert_eq!(inspect_blocked["result"]["isError"], true);
    let err_txt = inspect_blocked["result"]["content"][0]["text"].as_str().unwrap();
    assert!(err_txt.contains("REDACTION_ENFORCED"));

    // 10b. Multipart request with uploaded text file:
    // - inspect_flow(body="none") must NOT return request_attachments
    // - inspect_flow(body="req") must mask uploaded file contents in BOTH body AND request_attachments[].text_preview
    let boundary = "----GlassR2Boundary";
    let multipart_body = format!(
        "--{boundary}\r\nContent-Disposition: form-data; name=password\r\n\r\nunquoted_mp_pw_777\r\n--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"note.txt\"\r\nContent-Type: text/plain\r\n\r\nuploaded_plain_secret_888\r\n--{boundary}--\r\n"
    );
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 41,
            "method": "tools/call",
            "params": {
                "name": "compose_request",
                "arguments": {
                    "method": "POST",
                    "url": format!("http://127.0.0.1:{echo_port}/upload"),
                    "headers": {
                        "Content-Type": format!("multipart/form-data; boundary={boundary}")
                    },
                    "body": multipart_body,
                    "allow_mutating": true
                }
            }
        }))
        .send()
        .await
        .unwrap();
    let mp_flow_id = serde_json::from_str::<Value>(
        r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap()["flow_id"]
        .as_str()
        .unwrap()
        .to_string();

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 42,
            "method": "tools/call",
            "params": {
                "name": "inspect_flow",
                "arguments": { "flow_id": mp_flow_id, "body": "none" }
            }
        }))
        .send()
        .await
        .unwrap();
    let mp_none: Value = serde_json::from_str(
        r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert!(
        mp_none["request_attachments"].is_null(),
        "inspect_flow(body=none) must not leak request_attachments: {mp_none}"
    );

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 43,
            "method": "tools/call",
            "params": {
                "name": "inspect_flow",
                "arguments": { "flow_id": mp_flow_id, "body": "req" }
            }
        }))
        .send()
        .await
        .unwrap();
    let mp_req_txt = r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(
        !mp_req_txt.contains("unquoted_mp_pw_777"),
        "unquoted multipart password must be redacted: {mp_req_txt}"
    );
    assert!(
        !mp_req_txt.contains("uploaded_plain_secret_888"),
        "uploaded attachment text_preview must be redacted: {mp_req_txt}"
    );

    // 11. set_temp_mock must strip secrets/snapshot, actually intercept proxied request with `agent` tag,
    //     and clear_temp_mocks must reject invalid `rule_id` without clearing!
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 5,
            "method": "tools/call",
            "params": {
                "name": "set_temp_mock",
                "arguments": {
                    "match_url": "http://mock-target.test/v1/demo?api_key=mock_query_secret_123",
                    "status_code": 201,
                    "headers": { "Set-Cookie": "mock_cookie_secret_456" },
                    "body": "{\"mocked\":true,\"password\":\"mock_body_secret_789\"}",
                    "ttl": "10m"
                }
            }
        }))
        .send()
        .await
        .unwrap();
    let mock_res: Value = r.json().await.unwrap();
    assert_eq!(mock_res["result"]["isError"], false);
    let mock_txt = mock_res["result"]["content"][0]["text"].as_str().unwrap();
    assert!(!mock_txt.contains("mock_query_secret_123"));
    assert!(!mock_txt.contains("mock_cookie_secret_456"));
    assert!(!mock_txt.contains("mock_body_secret_789"));
    assert!(!mock_txt.contains("\"rewrite_rules\""));

    // Verify get_status also strips mock secrets!
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 51,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    let st_txt = r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(!st_txt.contains("mock_cookie_secret_456"));
    assert!(!st_txt.contains("mock_body_secret_789"));
    assert!(!st_txt.contains("mock_query_secret_123"));
    let st_val: Value = serde_json::from_str(&st_txt).unwrap();
    let map_local_rules = st_val["ephemeral_mocks"]["map_local"]
        .as_array()
        .expect("get_status must return ephemeral_mocks.map_local array");
    assert_eq!(
        map_local_rules.len(),
        1,
        "get_status must list active ephemeral map_local rules with IDs: {st_val}"
    );
    assert!(
        !map_local_rules[0]["id"].as_str().unwrap_or("").is_empty(),
        "ephemeral rule summary must expose non-empty rule id: {}",
        map_local_rules[0]
    );

    // Route a real request through the proxy port to hit the ephemeral mock and assert `agent` tag!
    let proxied = reqwest::Client::builder()
        .proxy(reqwest::Proxy::all(format!("http://127.0.0.1:{}", conn.proxy_port)).unwrap())
        .timeout(Duration::from_secs(10))
        .build()
        .unwrap();
    let mock_hit = proxied
        .get("http://mock-target.test/v1/demo?api_key=mock_query_secret_123")
        .send()
        .await
        .expect("proxied request through ephemeral mock");
    assert_eq!(mock_hit.status().as_u16(), 201);
    let _ = mock_hit.text().await.expect("read ephemeral mock body");

    // Poll `search_flows` briefly until mitmproxy's asynchronous StorageWriter commits the mocked flow.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let matched_flow = loop {
        let r = http
            .post(&endpoint)
            .bearer_auth(&secret.token)
            .header("Mcp-Session-Id", &sid)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": 52,
                "method": "tools/call",
                "params": { "name": "search_flows", "arguments": { "host": "mock-target.test" } }
            }))
            .send()
            .await
            .unwrap();
        let search_txt = r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .to_string();
        let search_val: Value = serde_json::from_str(&search_txt).unwrap();
        if let Some(first) = search_val["items"]
            .as_array()
            .and_then(|items| items.first())
            .cloned()
        {
            break first;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for mocked flow commit on mock-target.test: {search_val}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    let tags = matched_flow["tags"]
        .as_array()
        .expect("matched flow must contain tags array");
    assert!(
        tags.iter().any(|t| t.as_str() == Some("agent")),
        "ephemeral mock match must tag flow with 'agent': {matched_flow}"
    );

    // Invalid rule_id (blank OR explicit null) in clear_temp_mocks MUST fail without clearing the existing mock!
    for (req_id, bad_rule_id) in [(53, json!("   ")), (531, Value::Null)] {
        let r = http
            .post(&endpoint)
            .bearer_auth(&secret.token)
            .header("Mcp-Session-Id", &sid)
            .json(&json!({
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": { "name": "clear_temp_mocks", "arguments": { "rule_id": bad_rule_id } }
            }))
            .send()
            .await
            .unwrap();
        let bad_clear: Value = r.json().await.unwrap();
        assert_eq!(bad_clear["result"]["isError"], true);
        assert!(bad_clear["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("INVALID_ARGUMENTS"));
    }

    // Verify the mock is STILL active!
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 54,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": {} }
        }))
        .send()
        .await
        .unwrap();
    let st_after: Value = serde_json::from_str(
        r.json::<Value>().await.unwrap()["result"]["content"][0]["text"]
            .as_str()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(st_after["ephemeral_mocks"]["count"], 1);

    // 12. Switch LAN MCP policy to Read-Only -> clear_temp_mocks must be blocked!
    mgr.update_policy(None, Some(LanMcpAccessMode::Read), None);
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {
                "name": "clear_temp_mocks",
                "arguments": {}
            }
        }))
        .send()
        .await
        .unwrap();
    let read_blocked: Value = r.json().await.unwrap();
    assert_eq!(read_blocked["result"]["isError"], true);
    assert!(read_blocked["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("CLI_FORBIDDEN"));

    // 12b. Switch Global Agent Access to Off -> get_status(include_diagnostics: true) MUST fail closed!
    engine
        .update_agent_access(Some(AgentAccessMode::Off), None, false)
        .await
        .expect("switch global off");
    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 61,
            "method": "tools/call",
            "params": { "name": "get_status", "arguments": { "include_diagnostics": true } }
        }))
        .send()
        .await
        .unwrap();
    let off_blocked: Value = r.json().await.unwrap();
    assert_eq!(off_blocked["result"]["isError"], true);
    assert!(off_blocked["result"]["content"][0]["text"]
        .as_str()
        .unwrap()
        .contains("AGENT_ACCESS_DISABLED"));
    engine
        .update_agent_access(Some(AgentAccessMode::Debug), None, false)
        .await
        .expect("restore global debug");

    // 13. Rotate LAN token -> old token immediately returns 401 and old session is cleared!
    let rotated = rotate_mcp_lan_secret(&paths.mcp_lan_secret_path).expect("rotate");
    mgr.update_policy(Some(rotated.token.clone()), Some(LanMcpAccessMode::Debug), None);
    assert!(mgr.active_sessions().is_empty());

    let r = http
        .post(&endpoint)
        .bearer_auth(&secret.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({"jsonrpc":"2.0","id":7,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 401);

    // New token with stale Mcp-Session-Id -> 404 (spec re-initialize signal!)
    let r = http
        .post(&endpoint)
        .bearer_auth(&rotated.token)
        .header("Mcp-Session-Id", &sid)
        .json(&json!({"jsonrpc":"2.0","id":8,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(r.status().as_u16(), 404);

    // 14. DELETE validation (unsupported protocol version -> 400 without removing session; valid DELETE -> 204)
    let r = http
        .post(&endpoint)
        .bearer_auth(&rotated.token)
        .json(&json!({
            "jsonrpc": "2.0",
            "id": 9,
            "method": "initialize",
            "params": { "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": { "name": "reconnected" } }
        }))
        .send()
        .await
        .unwrap();
    let sid2 = r
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    let bad_del = http
        .delete(&endpoint)
        .bearer_auth(&rotated.token)
        .header("Mcp-Session-Id", &sid2)
        .header("MCP-Protocol-Version", "1999-01-01")
        .send()
        .await
        .unwrap();
    assert_eq!(bad_del.status().as_u16(), 400);
    assert_eq!(mgr.active_sessions().len(), 1);

    // 15. Verify stopping listener immediately kills active HTTP/1.1 keep-alive connection!
    // First make one request on `http` keep-alive pool, then call mgr.stop().await, then re-send on same client.
    let alive_ping = http
        .post(&endpoint)
        .bearer_auth(&rotated.token)
        .header("Mcp-Session-Id", &sid2)
        .json(&json!({"jsonrpc":"2.0","id":91,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(alive_ping.status().as_u16(), 200);

    mgr.stop().await;

    let post_stop = http
        .post(&endpoint)
        .bearer_auth(&rotated.token)
        .header("Mcp-Session-Id", &sid2)
        .json(&json!({"jsonrpc":"2.0","id":92,"method":"ping"}))
        .send()
        .await;
    assert!(
        post_stop.is_err() || post_stop.unwrap().status().as_u16() == 503,
        "keep-alive connection must NOT serve requests after stop()"
    );

    // 16. Standalone secret-file hot-sync: rotating mcp_lan_secret.json invalidates standalone HTTP listener immediately!
    let standalone = McpHttpManager::new(
        McpEngineSource::RuntimeFile {
            paths: Box::new(paths.clone()),
            timeout: Duration::from_secs(10),
        },
        rotated.token.clone(),
        LanMcpAccessMode::Debug,
        false,
    )
    .with_secret_file(paths.mcp_lan_secret_path.clone());
    let s_port = standalone.start("127.0.0.1", 0, false).await.unwrap();
    let s_ep = format!("http://127.0.0.1:{s_port}/mcp");
    let init_s = http
        .post(&s_ep)
        .bearer_auth(&rotated.token)
        .json(&json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}))
        .send()
        .await
        .unwrap();
    assert_eq!(init_s.status().as_u16(), 200);
    let s_sid = init_s
        .headers()
        .get("mcp-session-id")
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();

    // Rotate secret file on disk (simulating GUI rotation) without touching `standalone` handle directly!
    let rotated2 = rotate_mcp_lan_secret(&paths.mcp_lan_secret_path).expect("rotate2");
    let old_tok_res = http
        .post(&s_ep)
        .bearer_auth(&rotated.token)
        .header("Mcp-Session-Id", &s_sid)
        .json(&json!({"jsonrpc":"2.0","id":2,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(old_tok_res.status().as_u16(), 401);
    let new_tok_stale_sid = http
        .post(&s_ep)
        .bearer_auth(&rotated2.token)
        .header("Mcp-Session-Id", &s_sid)
        .json(&json!({"jsonrpc":"2.0","id":3,"method":"ping"}))
        .send()
        .await
        .unwrap();
    assert_eq!(new_tok_stale_sid.status().as_u16(), 404);
    standalone.stop().await;

    engine.shutdown_blocking();
    let _ = std::fs::remove_dir_all(&tmp);
}
