use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::Command;

use serde_json::Value;

fn cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_glassproxy"))
}

fn run_cli(data_dir: &PathBuf, args: &[&str]) -> (i32, Value) {
    let out = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(data_dir)
        .arg("--json")
        .args(args)
        .output()
        .expect("failed executing glassproxy binary");
    let code = out.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let parsed: Value = serde_json::from_str(stdout.trim()).unwrap_or_else(|e| {
        panic!("invalid JSON stdout ({e}): stdout={stdout:?} stderr={stderr:?}")
    });
    (code, parsed)
}

fn spawn_tiny_http_echo() -> (u16, std::thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind echo server");
    let port = listener.local_addr().unwrap().port();
    let handle = std::thread::spawn(move || {
        for _ in 0..4 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let mut buf = [0u8; 4096];
            let _ = stream.read(&mut buf);
            let body = r#"{"ok":true,"message":"hello from echo","access_token":"echo-secret-999"}"#;
            let resp = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nSet-Cookie: sid=topsecret\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                body.len(),
                body
            );
            let _ = stream.write_all(resp.as_bytes());
        }
    });
    (port, handle)
}

#[test]
fn cli_full_e2e_daemon_attach_mock_ssl_replay_offline_and_skill() {
    let tmp = std::env::temp_dir().join(format!(
        "glassproxy-cli-e2e-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).unwrap();

    // 1. Stopped state -> status reports stopped, flows list exits 3 (NOT_RUNNING)
    let (code, status) = run_cli(&tmp, &["status"]);
    assert_eq!(code, 0);
    assert_eq!(status["ok"], true);
    assert_eq!(status["data"]["running"], false);

    let (code, err) = run_cli(&tmp, &["flows", "list"]);
    assert_eq!(code, 3);
    assert_eq!(err["ok"], false);
    assert_eq!(err["error"]["code"], "NOT_RUNNING");

    // 2. Start background headless daemon (ephemeral port, no OS system proxy)
    let (code, started) = run_cli(&tmp, &["daemon", "start", "--port", "0"]);
    assert_eq!(code, 0, "daemon start failed: {started}");
    assert_eq!(started["data"]["started"], true);
    assert_eq!(started["data"]["mode"], "headless");

    // Ensure daemon gets stopped even if an assertion panics
    struct DaemonCleanup(PathBuf);
    impl Drop for DaemonCleanup {
        fn drop(&mut self) {
            let _ = Command::new(cli_bin())
                .arg("--data-dir")
                .arg(&self.0)
                .args(["daemon", "stop", "--timeout", "8s"])
                .output();
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    let _cleanup = DaemonCleanup(tmp.clone());

    // 3. Status & ephemeral SSL + mock lifecycle
    let (code, st) = run_cli(&tmp, &["status"]);
    assert_eq!(code, 0);
    assert_eq!(st["data"]["running"], true);
    assert_eq!(st["data"]["mode"], "headless");

    let (code, ssl_res) = run_cli(&tmp, &["ssl", "enable", "api.sandbox.local"]);
    assert_eq!(code, 0, "ssl enable failed: {ssl_res}");
    assert_eq!(ssl_res["data"]["ephemeral_rules"].as_array().unwrap().len(), 1);

    let (code, mock_add) = run_cli(
        &tmp,
        &[
            "mock",
            "add",
            "--match",
            "https://api.sandbox.local/v1/*",
            "--status",
            "503",
            "--body",
            r#"{"error":"maintenance"}"#,
            "--ttl",
            "120s",
        ],
    );
    assert_eq!(code, 0, "mock add failed: {mock_add}");
    assert_eq!(mock_add["data"]["rule"]["ephemeral"], true);

    let (code, mock_list) = run_cli(&tmp, &["mock", "list"]);
    assert_eq!(code, 0);
    assert_eq!(mock_list["data"]["count"], 1);

    let (code, mock_clear) = run_cli(&tmp, &["mock", "clear"]);
    assert_eq!(code, 0);
    assert_eq!(mock_clear["data"]["cleared"], 1);

    // 4. Compose guardrail: POST blocked without --allow-mutating (exit 4), GET succeeds & redacts
    let (echo_port, _echo_thread) = spawn_tiny_http_echo();
    let echo_url = format!("http://127.0.0.1:{echo_port}/ping?api_key=secret-qs");

    let (code, post_blocked) = run_cli(&tmp, &["compose", "POST", &echo_url]);
    assert_eq!(code, 4, "POST should require --allow-mutating: {post_blocked}");
    assert_eq!(post_blocked["error"]["code"], "MUTATING_REQUIRES_CONFIRMATION");

    let (code, get_res) = run_cli(
        &tmp,
        &["compose", "GET", &echo_url, "--header", "Authorization: Bearer super-secret"],
    );
    assert_eq!(code, 0, "GET compose failed: {get_res}");
    let flow_id = get_res["data"]["flow_id"].as_str().unwrap().to_string();
    assert!(!get_res["data"]["body_text"].as_str().unwrap().contains("echo-secret-999"));

    // 5. Inspect & export captured flow while attached
    let (code, list_res) = run_cli(&tmp, &["flows", "list", "--limit", "10"]);
    assert_eq!(code, 0);
    assert!(list_res["data"]["total_matched"].as_i64().unwrap() >= 1);

    let (code, get_flow) = run_cli(&tmp, &["flows", "get", &flow_id]);
    assert_eq!(code, 0, "flows get failed: {get_flow}");
    assert_eq!(get_flow["meta"]["redacted"], true);
    assert!(!get_flow["data"]["flow"]["url"].as_str().unwrap().contains("secret-qs"));
    assert!(!get_flow["data"]["response_body"]["content"]
        .as_str()
        .unwrap()
        .contains("echo-secret-999"));

    let (code, export_res) = run_cli(&tmp, &["flows", "export", &flow_id, "--format", "curl"]);
    assert_eq!(code, 0);
    assert!(!export_res["data"]["code"].as_str().unwrap().contains("super-secret"));

    // 6. Stop headless daemon cleanly -> verify --offline SQLite reads the captured flow!
    let (code, stop_res) = run_cli(&tmp, &["daemon", "stop", "--timeout", "10s"]);
    assert_eq!(code, 0, "daemon stop failed: {stop_res}");
    assert_eq!(stop_res["data"]["stopped"], true);

    let (code, offline_list) = run_cli(&tmp, &["flows", "list", "--offline"]);
    assert_eq!(code, 0, "offline list failed: {offline_list}");
    assert_eq!(offline_list["meta"]["mode"], "offline");
    assert!(offline_list["data"]["total_matched"].as_i64().unwrap() >= 1);

    let (code, offline_get) = run_cli(&tmp, &["flows", "get", &flow_id, "--offline"]);
    assert_eq!(code, 0, "offline get failed: {offline_get}");
    assert!(!offline_get["data"]["response_body"]["content"]
        .as_str()
        .unwrap()
        .contains("echo-secret-999"));

    // 7. Offline bundled SKILL installation
    let skill_dir = tmp.join("installed-skill");
    let (code, skill_res) = run_cli(
        &tmp,
        &["skill", "install", "--dir", skill_dir.to_str().unwrap()],
    );
    assert_eq!(code, 0, "skill install failed: {skill_res}");
    assert!(skill_dir.join("SKILL.md").exists());
}
