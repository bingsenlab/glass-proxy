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
        for _ in 0..8 {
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

    // 1. Read-only `status` on non-existent data dir must NOT eagerly create data/ or certs/
    let readonly_probe_dir = tmp.join("nonexistent-probe-dir");
    let (code, probe_status) = run_cli(&readonly_probe_dir, &["status"]);
    assert_eq!(code, 0);
    assert_eq!(probe_status["data"]["running"], false);
    assert!(!readonly_probe_dir.join("data").exists());
    assert!(!readonly_probe_dir.join("certs").exists());

    // 1b. Stale runtime.json with a live unrelated PID (ours!) but NO instance lock must NOT signal or block
    let stale_runtime = serde_json::json!({
        "schema_version": 1,
        "protocol_version": 1,
        "mode": "headless",
        "host_pid": std::process::id(),
        "engine_pid": std::process::id(),
        "generation": 1,
        "started_at_ms": 1,
        "control_base_url": "http://127.0.0.1:1/api/v1",
        "ws_url": "ws://127.0.0.1:1/api/v1/ws",
        "proxy_host": "127.0.0.1",
        "proxy_port": 8888,
        "system_proxy_managed": false,
        "access_mode": "debug",
        "allow_cli_unredacted": true,
        "cli_token": "stale"
    });
    std::fs::write(tmp.join("runtime.json"), stale_runtime.to_string()).unwrap();
    let (code, stale_stop) = run_cli(&tmp, &["daemon", "stop", "--timeout", "2s"]);
    assert_eq!(code, 3, "stale runtime.json without lock must return NOT_RUNNING (never SIGTERM reused PID): {stale_stop}");
    assert_eq!(stale_stop["error"]["code"], "NOT_RUNNING");
    assert!(!tmp.join("runtime.json").exists(), "stale runtime.json must be cleaned up");

    // 1c. Stopped state -> status reports stopped, flows list exits 3 (NOT_RUNNING)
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

    // 5b. HAR export must redact query & JSON body secrets
    let (code, har_res) = run_cli(&tmp, &["flows", "export", &flow_id, "--format", "har"]);
    assert_eq!(code, 0, "HAR export failed: {har_res}");
    let har_str = har_res["data"]["content"].as_str().unwrap();
    assert!(!har_str.contains("secret-qs"));
    assert!(!har_str.contains("echo-secret-999"));
    assert!(!har_str.contains("super-secret"));

    // 5c. Replay safe GET flow & diff two flows online
    let (code, replay_res) = run_cli(&tmp, &["replay", &flow_id]);
    assert_eq!(code, 0, "replay failed: {replay_res}");
    let flow_id_2 = replay_res["data"]["flow_id"].as_str().unwrap().to_string();

    let (code, diff_res) = run_cli(&tmp, &["flows", "diff", &flow_id, &flow_id_2]);
    assert_eq!(code, 0, "flows diff failed: {diff_res}");
    assert_eq!(diff_res["data"]["flow_a"]["status_code"], 200);
    assert_eq!(diff_res["data"]["summary"]["status_changed"], false);

    // 5d. Live WS `flows tail --count 1 --timeout 8s --jsonl`
    let tail_child = Command::new(cli_bin())
        .arg("--data-dir")
        .arg(&tmp)
        .args(["flows", "tail", "--count", "1", "--timeout", "8s", "--jsonl"])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("spawn flows tail");
    std::thread::sleep(std::time::Duration::from_millis(350));
    let (code, _) = run_cli(&tmp, &["compose", "GET", &echo_url]);
    assert_eq!(code, 0);
    let tail_out = tail_child.wait_with_output().expect("wait flows tail");
    assert!(
        tail_out.status.success(),
        "flows tail failed: stderr={}",
        String::from_utf8_lossy(&tail_out.stderr)
    );
    let tail_stdout = String::from_utf8_lossy(&tail_out.stdout);
    let tail_line = tail_stdout.lines().next().expect("expected 1 JSONL flow line");
    let tail_json: Value = serde_json::from_str(tail_line).expect("valid JSONL");
    assert!(!tail_json["url"].as_str().unwrap().contains("secret-qs"));

    // 6. Stop headless daemon cleanly -> verify --offline SQLite reads & honors allowCliUnredacted=false!
    let (code, stop_res) = run_cli(&tmp, &["daemon", "stop", "--timeout", "10s"]);
    assert_eq!(code, 0, "daemon stop failed: {stop_res}");
    assert_eq!(stop_res["data"]["stopped"], true);

    let (code, offline_list) = run_cli(&tmp, &["flows", "list", "--offline"]);
    assert_eq!(code, 0, "offline list failed: {offline_list}");
    assert_eq!(offline_list["meta"]["mode"], "offline");
    assert!(offline_list["data"]["total_matched"].as_i64().unwrap() >= 2);

    let (code, offline_get) = run_cli(&tmp, &["flows", "get", &flow_id, "--offline"]);
    assert_eq!(code, 0, "offline get failed: {offline_get}");
    assert!(!offline_get["data"]["response_body"]["content"]
        .as_str()
        .unwrap()
        .contains("echo-secret-999"));
    assert!(offline_get["data"]["flow"]["query_params"].is_array());
    assert!(offline_get["data"]["flow"]["response_body_meta"].is_object());

    // Offline redaction lockout when settings.json has allowCliUnredacted: false
    std::fs::write(
        tmp.join("settings.json"),
        r#"{"proxyPort":8888,"allowCliUnredacted":false}"#,
    )
    .unwrap();
    let (code, locked_out) = run_cli(&tmp, &["flows", "get", &flow_id, "--offline", "--no-redact"]);
    assert_eq!(code, 4, "offline --no-redact must respect allowCliUnredacted=false: {locked_out}");
    assert_eq!(locked_out["error"]["code"], "REDACTION_ENFORCED");

    // Verify `daemon stop` refuses active GUI instance when instance lock is held
    let _gui_lock = glass_core::instance_lock::acquire_single_instance_lock(&tmp).unwrap();
    let gui_runtime = serde_json::json!({
        "schema_version": 1,
        "protocol_version": 1,
        "mode": "gui",
        "host_pid": std::process::id(),
        "engine_pid": std::process::id(),
        "generation": 2,
        "started_at_ms": 2,
        "control_base_url": "http://127.0.0.1:1/api/v1",
        "ws_url": "ws://127.0.0.1:1/api/v1/ws",
        "proxy_host": "127.0.0.1",
        "proxy_port": 8888,
        "system_proxy_managed": false,
        "access_mode": "debug",
        "allow_cli_unredacted": true,
        "cli_token": "gui-tok"
    });
    std::fs::write(tmp.join("runtime.json"), gui_runtime.to_string()).unwrap();
    let (code, gui_refused) = run_cli(&tmp, &["daemon", "stop", "--timeout", "2s"]);
    assert_eq!(code, 6, "daemon stop must refuse active GUI: {gui_refused}");
    assert_eq!(gui_refused["error"]["code"], "GUI_INSTANCE_ACTIVE");
    drop(_gui_lock);
    let _ = std::fs::remove_file(tmp.join("runtime.json"));

    // 7. Offline bundled SKILL installation, status, and update
    let skill_dir = tmp.join("installed-skill");
    let (code, skill_res) = run_cli(
        &tmp,
        &["skill", "install", "--dir", skill_dir.to_str().unwrap()],
    );
    assert_eq!(code, 0, "skill install failed: {skill_res}");
    assert!(skill_dir.join("SKILL.md").exists());
    assert!(skill_dir.join(".glassproxy-skill.json").exists());

    let (code, status_res) = run_cli(
        &tmp,
        &["skill", "status", "--dir", skill_dir.to_str().unwrap()],
    );
    assert_eq!(code, 0, "skill status failed: {status_res}");
    assert_eq!(status_res["data"]["installed_count"], 1);
    assert_eq!(status_res["data"]["targets"][0]["status"], "up_to_date");

    // Simulate a locally modified skill and verify `skill update` protects it unless --force is passed
    std::fs::write(skill_dir.join("SKILL.md"), "# customized locally\n").unwrap();
    let (code, skipped_res) = run_cli(
        &tmp,
        &["skill", "update", "--dir", skill_dir.to_str().unwrap()],
    );
    assert_eq!(code, 0, "skill update (non-force) failed: {skipped_res}");
    assert_eq!(skipped_res["data"]["skipped_count"], 1);
    assert_eq!(
        skipped_res["data"]["results"][0]["status"],
        "skipped_modified"
    );

    let (code, forced_res) = run_cli(
        &tmp,
        &[
            "skill",
            "update",
            "--dir",
            skill_dir.to_str().unwrap(),
            "--force",
        ],
    );
    assert_eq!(code, 0, "skill update --force failed: {forced_res}");
    assert_eq!(forced_res["data"]["updated_count"], 1);
}
