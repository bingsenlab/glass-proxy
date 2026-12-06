use serde_json::{json, Map, Value};
use url::Url;

const SENSITIVE_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "cookie",
    "set-cookie",
    "x-api-key",
    "x-auth-token",
    "x-access-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-session-token",
    "x-secret-key",
    "api-key",
];

const SENSITIVE_QUERY_KEYS_COMPACT: &[&str] = &[
    "token",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "apikey",
    "key",
    "secret",
    "clientsecret",
    "password",
    "passwd",
    "pwd",
    "sig",
    "signature",
    "session",
    "sessionid",
    "auth",
    "credential",
];

const SENSITIVE_JSON_KEYS_COMPACT: &[&str] = &[
    "password",
    "passwd",
    "pwd",
    "secret",
    "clientsecret",
    "privatekey",
    "accesstoken",
    "refreshtoken",
    "idtoken",
    "sessiontoken",
    "apikey",
    "authorization",
    "cookie",
    "creditcard",
    "cardnumber",
    "cvv",
    "token",
];

const AUTH_SCHEMES: &[&str] = &[
    "bearer",
    "basic",
    "token",
    "digest",
    "aws4-hmac-sha256",
    "apikey",
];

const DIAGNOSTIC_KEYS: &[&str] = &[
    "code",
    "error",
    "error_code",
    "message",
    "msg",
    "detail",
    "status",
    "ok",
    "success",
];

fn compact_key(name: &str) -> String {
    name.chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect()
}

pub fn is_sensitive_header(name: &str) -> bool {
    let low = name.trim().to_ascii_lowercase();
    SENSITIVE_HEADERS.contains(&low.as_str())
}

pub fn is_sensitive_query_key(name: &str) -> bool {
    let c = compact_key(name);
    SENSITIVE_QUERY_KEYS_COMPACT.contains(&c.as_str())
}

pub fn is_sensitive_json_key(name: &str) -> bool {
    let c = compact_key(name);
    SENSITIVE_JSON_KEYS_COMPACT.contains(&c.as_str())
}

fn placeholder(value: &str) -> String {
    format!("[REDACTED len={}]", value.chars().count())
}

pub fn redact_header_value(name: &str, value: &str, reveal_headers: &[String]) -> String {
    let low = name.trim().to_ascii_lowercase();
    if reveal_headers
        .iter()
        .any(|h| h.trim().eq_ignore_ascii_case(&low))
    {
        return value.to_string();
    }
    if !SENSITIVE_HEADERS.contains(&low.as_str()) {
        return value.to_string();
    }
    if low == "authorization" {
        let trimmed = value.trim();
        if let Some((scheme, rest)) = trimmed.split_once(char::is_whitespace) {
            let secret = rest.trim_start();
            if !secret.is_empty() && AUTH_SCHEMES.contains(&scheme.to_ascii_lowercase().as_str()) {
                return format!("{scheme} {}", placeholder(secret));
            }
        }
    }
    placeholder(value)
}

pub fn redact_headers(pairs: &[(String, String)], reveal_headers: &[String]) -> Vec<[String; 2]> {
    pairs
        .iter()
        .map(|(k, v)| [k.clone(), redact_header_value(k, v, reveal_headers)])
        .collect()
}

fn redact_query_pairs(raw_query: &str) -> Option<String> {
    if raw_query.is_empty() {
        return None;
    }
    let mut changed = false;
    let mut serializer = url::form_urlencoded::Serializer::new(String::new());
    for (k, v) in url::form_urlencoded::parse(raw_query.as_bytes()) {
        if !v.is_empty() && is_sensitive_query_key(&k) {
            serializer.append_pair(&k, &placeholder(&v));
            changed = true;
        } else {
            serializer.append_pair(&k, &v);
        }
    }
    if changed {
        Some(serializer.finish())
    } else {
        None
    }
}

pub fn redact_url(raw: &str) -> String {
    if !raw.contains('?') {
        return raw.to_string();
    }
    let Ok(mut parsed) = Url::parse(raw) else {
        return raw.to_string();
    };
    let Some(q) = parsed.query() else {
        return raw.to_string();
    };
    if let Some(redacted_q) = redact_query_pairs(q) {
        parsed.set_query(Some(&redacted_q));
        return parsed.to_string();
    }
    raw.to_string()
}

pub fn redact_path(raw: &str) -> String {
    let Some((base, q)) = raw.split_once('?') else {
        return raw.to_string();
    };
    if let Some(redacted_q) = redact_query_pairs(q) {
        format!("{base}?{redacted_q}")
    } else {
        raw.to_string()
    }
}

pub fn redact_json_value(val: &Value, depth: usize) -> Value {
    if depth > 32 {
        return val.clone();
    }
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if let Value::String(s) = v {
                    if !s.is_empty() && is_sensitive_json_key(k) {
                        out.insert(k.clone(), Value::String(placeholder(s)));
                        continue;
                    }
                }
                out.insert(k.clone(), redact_json_value(v, depth + 1));
            }
            Value::Object(out)
        }
        Value::Array(items) => {
            Value::Array(items.iter().map(|i| redact_json_value(i, depth + 1)).collect())
        }
        _ => val.clone(),
    }
}

pub fn redact_body_text(text: &str, content_type: Option<&str>) -> String {
    if text.is_empty() {
        return String::new();
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let trimmed = text.trim_start();
    if ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            let redacted = redact_json_value(&parsed, 0);
            if let Ok(pretty) = serde_json::to_string_pretty(&redacted) {
                return pretty;
            }
        }
    }
    if ct.contains("application/x-www-form-urlencoded") {
        if let Some(redacted_q) = redact_query_pairs(text) {
            return redacted_q;
        }
    }
    text.to_string()
}

pub fn build_json_outline(raw: &[u8], content_type: Option<&str>, redact: bool) -> Option<Value> {
    if raw.is_empty() {
        return None;
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    let text = std::str::from_utf8(raw).ok()?;
    let trimmed = text.trim_start();
    if !ct.contains("json") && !trimmed.starts_with('{') && !trimmed.starts_with('[') {
        return None;
    }
    let mut parsed: Value = serde_json::from_str(text).ok()?;
    if redact {
        parsed = redact_json_value(&parsed, 0);
    }
    match parsed {
        Value::Object(map) => {
            let keys: Vec<String> = map.keys().take(32).cloned().collect();
            let mut diagnostics = Map::new();
            for diag_k in DIAGNOSTIC_KEYS {
                if let Some((actual_k, actual_v)) =
                    map.iter().find(|(k, _)| k.eq_ignore_ascii_case(diag_k))
                {
                    match actual_v {
                        Value::String(s) => {
                            let clipped = if s.chars().count() > 256 {
                                format!("{}...", s.chars().take(256).collect::<String>())
                            } else {
                                s.clone()
                            };
                            diagnostics.insert(actual_k.clone(), Value::String(clipped));
                        }
                        Value::Number(_) | Value::Bool(_) | Value::Null => {
                            diagnostics.insert(actual_k.clone(), actual_v.clone());
                        }
                        _ => {}
                    }
                }
            }
            Some(json!({
                "root_type": "object",
                "key_count": map.len(),
                "keys": keys,
                "diagnostics": Value::Object(diagnostics),
            }))
        }
        Value::Array(items) => {
            let item_keys: Vec<String> = items
                .first()
                .and_then(|v| v.as_object())
                .map(|m| m.keys().take(32).cloned().collect())
                .unwrap_or_default();
            Some(json!({
                "root_type": "array",
                "length": items.len(),
                "item_keys": item_keys,
            }))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_headers_urls_and_camel_case_json_keys() {
        assert_eq!(
            redact_header_value("Authorization", "Bearer my-jwt-token", &[]),
            "Bearer [REDACTED len=12]"
        );
        assert_eq!(
            redact_header_value(
                "Authorization",
                "Bearer my-jwt-token",
                &["authorization".to_string()]
            ),
            "Bearer my-jwt-token"
        );
        let u = redact_url("https://api.example.com/v1?page=1&access_token=secret123");
        assert!(u.contains("page=1"));
        assert!(!u.contains("secret123"));

        let body = r#"{"user":{"accessToken":"tok-abc","name":"alice"}}"#;
        let out = redact_body_text(body, Some("application/json"));
        assert!(!out.contains("tok-abc"));
        assert!(out.contains("alice"));
    }
}
