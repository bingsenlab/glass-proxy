use std::collections::BTreeMap;

use serde_json::{json, Value};

fn headers_to_map(detail: &Value, key: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let Some(arr) = detail.get(key).and_then(|v| v.as_array()) else {
        return map;
    };
    for pair in arr {
        if let Some(items) = pair.as_array() {
            if items.len() >= 2 {
                let k = items[0].as_str().unwrap_or_default().to_ascii_lowercase();
                let v = items[1].as_str().unwrap_or_default().to_string();
                if !k.is_empty() {
                    map.entry(k)
                        .and_modify(|existing: &mut String| {
                            existing.push_str(", ");
                            existing.push_str(&v);
                        })
                        .or_insert(v);
                }
            }
        }
    }
    map
}

fn diff_maps(a: &BTreeMap<String, String>, b: &BTreeMap<String, String>) -> Value {
    let mut added = serde_json::Map::new();
    let mut removed = serde_json::Map::new();
    let mut changed = serde_json::Map::new();

    for (k, va) in a {
        match b.get(k) {
            None => {
                removed.insert(k.clone(), Value::String(va.clone()));
            }
            Some(vb) if vb != va => {
                changed.insert(k.clone(), json!({ "a": va, "b": vb }));
            }
            _ => {}
        }
    }
    for (k, vb) in b {
        if !a.contains_key(k) {
            added.insert(k.clone(), Value::String(vb.clone()));
        }
    }
    json!({
        "added": added,
        "removed": removed,
        "changed": changed,
    })
}

fn diff_json_values(path: &str, a: &Value, b: &Value, diffs: &mut Vec<Value>, limit: usize) {
    if diffs.len() >= limit || a == b {
        return;
    }
    match (a, b) {
        (Value::Object(ma), Value::Object(mb)) => {
            for (k, va) in ma {
                let p = if path.is_empty() {
                    k.clone()
                } else {
                    format!("{path}.{k}")
                };
                match mb.get(k) {
                    None => diffs.push(json!({ "path": p, "kind": "removed", "a": va })),
                    Some(vb) => diff_json_values(&p, va, vb, diffs, limit),
                }
                if diffs.len() >= limit {
                    return;
                }
            }
            for (k, vb) in mb {
                if !ma.contains_key(k) {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    diffs.push(json!({ "path": p, "kind": "added", "b": vb }));
                    if diffs.len() >= limit {
                        return;
                    }
                }
            }
        }
        (Value::Array(aa), Value::Array(ab)) => {
            let max_len = aa.len().max(ab.len());
            for i in 0..max_len {
                let p = format!("{path}[{i}]");
                match (aa.get(i), ab.get(i)) {
                    (Some(va), Some(vb)) => diff_json_values(&p, va, vb, diffs, limit),
                    (Some(va), None) => diffs.push(json!({ "path": p, "kind": "removed", "a": va })),
                    (None, Some(vb)) => diffs.push(json!({ "path": p, "kind": "added", "b": vb })),
                    (None, None) => {}
                }
                if diffs.len() >= limit {
                    return;
                }
            }
        }
        _ => {
            diffs.push(json!({
                "path": if path.is_empty() { "$" } else { path },
                "kind": "changed",
                "a": a,
                "b": b,
            }));
        }
    }
}

fn diff_body(body_a: Option<&Value>, body_b: Option<&Value>) -> Value {
    let text_a = body_a
        .and_then(|v| v.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("");
    let text_b = body_b
        .and_then(|v| v.get("content"))
        .and_then(|v| v.as_str())
        .unwrap_or("");

    if text_a == text_b {
        return json!({ "equal": true });
    }

    if let (Ok(ja), Ok(jb)) = (
        serde_json::from_str::<Value>(text_a),
        serde_json::from_str::<Value>(text_b),
    ) {
        let mut diffs = Vec::new();
        diff_json_values("", &ja, &jb, &mut diffs, 64);
        return json!({
            "equal": diffs.is_empty(),
            "format": "json",
            "diff_count": diffs.len(),
            "diffs": diffs,
        });
    }

    let lines_a: Vec<&str> = text_a.lines().collect();
    let lines_b: Vec<&str> = text_b.lines().collect();
    let mut line_diffs = Vec::new();
    let max_lines = lines_a.len().max(lines_b.len());
    for i in 0..max_lines {
        if lines_a.get(i) != lines_b.get(i) {
            line_diffs.push(json!({
                "line": i + 1,
                "a": lines_a.get(i).copied(),
                "b": lines_b.get(i).copied(),
            }));
            if line_diffs.len() >= 64 {
                break;
            }
        }
    }
    json!({
        "equal": false,
        "format": "text",
        "diff_count": line_diffs.len(),
        "diffs": line_diffs,
    })
}

pub fn compute_flow_diff(
    detail_a: &Value,
    req_body_a: Option<&Value>,
    res_body_a: Option<&Value>,
    detail_b: &Value,
    req_body_b: Option<&Value>,
    res_body_b: Option<&Value>,
) -> Value {
    let req_headers_diff = diff_maps(
        &headers_to_map(detail_a, "req_headers"),
        &headers_to_map(detail_b, "req_headers"),
    );
    let res_headers_diff = diff_maps(
        &headers_to_map(detail_a, "res_headers"),
        &headers_to_map(detail_b, "res_headers"),
    );

    let dur_a = detail_a.get("duration_ms").and_then(|v| v.as_i64());
    let dur_b = detail_b.get("duration_ms").and_then(|v| v.as_i64());
    let duration_delta_ms = match (dur_a, dur_b) {
        (Some(a), Some(b)) => Some(b - a),
        _ => None,
    };

    json!({
        "flow_a": {
            "id": detail_a.get("id"),
            "method": detail_a.get("method"),
            "url": detail_a.get("url"),
            "status_code": detail_a.get("status_code"),
            "duration_ms": dur_a,
        },
        "flow_b": {
            "id": detail_b.get("id"),
            "method": detail_b.get("method"),
            "url": detail_b.get("url"),
            "status_code": detail_b.get("status_code"),
            "duration_ms": dur_b,
        },
        "summary": {
            "status_changed": detail_a.get("status_code") != detail_b.get("status_code"),
            "url_changed": detail_a.get("url") != detail_b.get("url"),
            "method_changed": detail_a.get("method") != detail_b.get("method"),
            "duration_delta_ms": duration_delta_ms,
        },
        "request_headers": req_headers_diff,
        "response_headers": res_headers_diff,
        "request_body": diff_body(req_body_a, req_body_b),
        "response_body": diff_body(res_body_a, res_body_b),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn diffs_headers_and_json_bodies() {
        let a = json!({
            "id": "a", "method": "GET", "url": "https://api.example.com/v1", "status_code": 200, "duration_ms": 100,
            "req_headers": [["X-Env", "dev"]], "res_headers": [["Content-Type", "application/json"]]
        });
        let b = json!({
            "id": "b", "method": "GET", "url": "https://api.example.com/v1", "status_code": 500, "duration_ms": 250,
            "req_headers": [["X-Env", "prod"]], "res_headers": [["Content-Type", "application/json"]]
        });
        let res_a = json!({ "content": r#"{"ok":true,"count":3}"# });
        let res_b = json!({ "content": r#"{"ok":false,"count":3,"error":"boom"}"# });
        let d = compute_flow_diff(&a, None, Some(&res_a), &b, None, Some(&res_b));
        assert_eq!(d["summary"]["status_changed"], true);
        assert_eq!(d["summary"]["duration_delta_ms"], 150);
        assert_eq!(d["request_headers"]["changed"]["x-env"]["b"], "prod");
        assert_eq!(d["response_body"]["format"], "json");
        assert_eq!(d["response_body"]["diff_count"], 2);
    }
}
