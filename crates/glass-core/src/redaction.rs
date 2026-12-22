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

const URL_HEADERS: &[&str] = &[
    "location",
    "referer",
    "content-location",
    "x-original-url",
    "x-rewrite-url",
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
    "sessiontoken",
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

const BINARY_CONTENT_TYPE_SUBSTRS: &[&str] = &[
    "protobuf",
    "grpc",
    "octet-stream",
    "msgpack",
    "cbor",
];

pub fn is_binary_content_type(content_type: Option<&str>) -> bool {
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    BINARY_CONTENT_TYPE_SUBSTRS.iter().any(|tok| ct.contains(tok))
}

/// Single source of truth for whether a payload must be treated as opaque binary when redacting.
pub fn is_binary_for_redaction(is_binary: bool, content_type: Option<&str>) -> bool {
    is_binary || is_binary_content_type(content_type)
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
    if URL_HEADERS.contains(&low.as_str()) {
        return redact_url(value);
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

pub fn extract_query_params(raw_url: &str, redact: bool) -> Vec<[String; 2]> {
    let query = match url::Url::parse(raw_url) {
        Ok(parsed) => parsed.query().unwrap_or("").to_string(),
        Err(_) => raw_url
            .split_once('?')
            .map(|(_, q)| q.split('#').next().unwrap_or(q).to_string())
            .unwrap_or_default(),
    };
    if query.is_empty() {
        return Vec::new();
    }
    url::form_urlencoded::parse(query.as_bytes())
        .map(|(k, v)| {
            let ks = k.into_owned();
            let vs = v.into_owned();
            if redact && !vs.is_empty() && is_sensitive_query_key(&ks) {
                [ks, placeholder(&vs)]
            } else {
                [ks, vs]
            }
        })
        .collect()
}

pub fn redact_url(raw: &str) -> String {
    if !raw.contains('?') {
        return raw.to_string();
    }
    if let Ok(mut parsed) = Url::parse(raw) {
        if let Some(q) = parsed.query() {
            if let Some(redacted_q) = redact_query_pairs(q) {
                parsed.set_query(Some(&redacted_q));
                return parsed.to_string();
            }
        }
        return raw.to_string();
    }
    // Support relative URLs (e.g. `Location: /callback?access_token=...`) just like Python `urlsplit`.
    redact_path(raw)
}

fn find_http_scheme_ascii_ci(s: &str) -> Option<usize> {
    let bytes = s.as_bytes();
    if bytes.len() < 7 {
        return None;
    }
    for i in 0..=bytes.len().saturating_sub(7) {
        if matches!(bytes[i], b'h' | b'H') {
            let tail = &bytes[i..];
            if (tail.len() >= 8 && tail[..8].eq_ignore_ascii_case(b"https://"))
                || (tail.len() >= 7 && tail[..7].eq_ignore_ascii_case(b"http://"))
            {
                return Some(i);
            }
        }
    }
    None
}

pub fn redact_urls_in_text(text: &str) -> String {
    if find_http_scheme_ascii_ci(text).is_none() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    let mut prev_byte: Option<u8> = None;
    while let Some(pos) = find_http_scheme_ascii_ci(rest) {
        let before = &rest[..pos];
        out.push_str(before);
        if let Some(b) = before.as_bytes().last().copied() {
            prev_byte = Some(b);
        }
        let in_single_quote = prev_byte == Some(b'\'');
        let in_parens = prev_byte == Some(b'(');

        let after = &rest[pos..];
        let mut end = after.len();
        for (idx, ch) in after.char_indices() {
            if ch.is_whitespace() || matches!(ch, '"' | '<' | '>') {
                end = idx;
                break;
            }
            if in_single_quote && ch == '\'' {
                let next_ch = after[idx + ch.len_utf8()..].chars().next();
                if next_ch.is_none()
                    || next_ch.is_some_and(|n| {
                        n.is_whitespace() || matches!(n, ')' | ']' | '}' | ',' | ';' | ':' | '.')
                    })
                {
                    end = idx;
                    break;
                }
            }
            if in_parens && ch == ')' {
                let next_ch = after[idx + ch.len_utf8()..].chars().next();
                if next_ch.is_none()
                    || next_ch.is_some_and(|n| {
                        n.is_whitespace() || matches!(n, '\'' | '"' | ',' | ';' | ':' | '.')
                    })
                {
                    end = idx;
                    break;
                }
            }
        }
        let candidate = &after[..end];
        out.push_str(&redact_url(candidate));
        if let Some(b) = candidate.as_bytes().last().copied() {
            prev_byte = Some(b);
        }
        rest = &after[end..];
    }
    out.push_str(rest);
    out
}

pub fn redact_path(raw: &str) -> String {
    let Some((base, q_and_frag)) = raw.split_once('?') else {
        return raw.to_string();
    };
    let (q, frag) = match q_and_frag.split_once('#') {
        Some((q_part, f_part)) => (q_part, Some(f_part)),
        None => (q_and_frag, None),
    };
    if let Some(redacted_q) = redact_query_pairs(q) {
        match frag {
            Some(f) => format!("{base}?{redacted_q}#{f}"),
            None => format!("{base}?{redacted_q}"),
        }
    } else {
        raw.to_string()
    }
}

pub fn redact_json_value(val: &Value, depth: usize) -> Value {
    if depth > 32 {
        return Value::String("[REDACTED_MAX_DEPTH]".into());
    }
    match val {
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                if is_sensitive_json_key(k) {
                    match v {
                        Value::String(s) if !s.is_empty() => {
                            out.insert(k.clone(), Value::String(placeholder(s)));
                            continue;
                        }
                        Value::Number(n) => {
                            out.insert(k.clone(), Value::String(placeholder(&n.to_string())));
                            continue;
                        }
                        Value::Array(arr) if !arr.is_empty() => {
                            out.insert(k.clone(), Value::String(placeholder(&v.to_string())));
                            continue;
                        }
                        Value::Object(obj) if !obj.is_empty() => {
                            out.insert(k.clone(), Value::String(placeholder(&v.to_string())));
                            continue;
                        }
                        _ => {}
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

/// Linear-time scanner fallback for truncated or malformed JSON text (e.g. >2 MiB bodies)
/// so sensitive string and numeric values never fail open when `serde_json::from_str` fails.
fn redact_json_text_fallback(text: &str) -> String {
    let bytes = text.as_bytes();
    let len = bytes.len();
    let mut out = String::with_capacity(len);
    let mut i = 0usize;

    while i < len {
        if bytes[i] != b'"' {
            let ch = text[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }
        // Scan a quoted JSON string token starting at `i`
        let key_start = i;
        let mut j = i + 1;
        let mut escaped = false;
        while j < len {
            let b = bytes[j];
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                break;
            }
            j += 1;
        }
        if j >= len {
            out.push_str(&text[key_start..]);
            break;
        }
        let key_inner = &text[key_start + 1..j];
        let mut k = j + 1;
        while k < len && matches!(bytes[k], b' ' | b'\t' | b'\r' | b'\n') {
            k += 1;
        }
        let key_is_sensitive = if key_inner.contains('\\') {
            match serde_json::from_str::<String>(&text[key_start..=j]) {
                Ok(unescaped) => is_sensitive_json_key(&unescaped),
                Err(_) => true,
            }
        } else {
            is_sensitive_json_key(key_inner)
        };
        if k >= len || bytes[k] != b':' || !key_is_sensitive {
            out.push_str(&text[key_start..=j]);
            i = j + 1;
            continue;
        }
        // Found `"sensitive_key" : <value>`
        let mut v_start = k + 1;
        while v_start < len && matches!(bytes[v_start], b' ' | b'\t' | b'\r' | b'\n') {
            v_start += 1;
        }
        if v_start >= len {
            out.push_str(&text[key_start..]);
            break;
        }
        if bytes[v_start] == b'"' {
            let mut v_end = v_start + 1;
            let mut v_esc = false;
            while v_end < len {
                let b = bytes[v_end];
                if v_esc {
                    v_esc = false;
                } else if b == b'\\' {
                    v_esc = true;
                } else if b == b'"' {
                    break;
                }
                v_end += 1;
            }
            let val_inner = &text[v_start + 1..v_end];
            out.push_str(&text[key_start..v_start]);
            if val_inner.is_empty() {
                out.push_str(if v_end < len { "\"\"" } else { "\"" });
            } else {
                out.push('"');
                out.push_str(&placeholder(val_inner));
                if v_end < len {
                    out.push('"');
                }
            }
            i = if v_end < len { v_end + 1 } else { len };
            continue;
        } else if bytes[v_start] == b'-' || bytes[v_start].is_ascii_digit() {
            let mut v_end = v_start;
            while v_end < len
                && matches!(
                    bytes[v_end],
                    b'0'..=b'9' | b'-' | b'+' | b'.' | b'e' | b'E'
                )
            {
                v_end += 1;
            }
            let num_str = &text[v_start..v_end];
            out.push_str(&text[key_start..v_start]);
            out.push('"');
            out.push_str(&placeholder(num_str));
            out.push('"');
            i = v_end;
            continue;
        } else if bytes[v_start] == b'[' || bytes[v_start] == b'{' {
            let mut v_end = v_start + 1;
            let mut depth = 1usize;
            let mut in_str = false;
            let mut v_esc = false;
            while v_end < len && depth > 0 {
                let b = bytes[v_end];
                if in_str {
                    if v_esc {
                        v_esc = false;
                    } else if b == b'\\' {
                        v_esc = true;
                    } else if b == b'"' {
                        in_str = false;
                    }
                } else if b == b'"' {
                    in_str = true;
                } else if b == b'[' || b == b'{' {
                    depth += 1;
                } else if b == b']' || b == b'}' {
                    depth -= 1;
                }
                v_end += 1;
            }
            let raw_compound = &text[v_start..v_end];
            let inner_empty = depth == 0 && raw_compound[1..raw_compound.len() - 1].trim().is_empty();
            out.push_str(&text[key_start..v_start]);
            if inner_empty {
                out.push_str(raw_compound);
            } else {
                out.push('"');
                out.push_str(&placeholder(raw_compound));
                if depth == 0 {
                    out.push('"');
                }
            }
            i = v_end;
            continue;
        }
        out.push_str(&text[key_start..=j]);
        i = j + 1;
    }
    out
}

fn extract_multipart_boundary<'a>(content_type: Option<&'a str>, text: &'a str) -> Option<String> {
    if let Some(ct) = content_type {
        for part in ct.split(';').skip(1) {
            let trimmed = part.trim();
            if let Some((k, v)) = trimmed.split_once('=') {
                if k.trim().eq_ignore_ascii_case("boundary") {
                    let b = v.trim().trim_matches('"');
                    if !b.is_empty() {
                        return Some(b.to_string());
                    }
                }
            }
        }
    }
    let first_line = text.lines().next().unwrap_or("").trim();
    if let Some(rest) = first_line.strip_prefix("--") {
        let b = rest.trim_end_matches('-');
        if !b.is_empty() {
            return Some(b.to_string());
        }
    }
    None
}

fn extract_disposition_params(val: &str, param_name: &str) -> Vec<String> {
    let mut results = Vec::new();
    let lower = val.to_ascii_lowercase();
    let needle = format!("{param_name}=");
    let mut search_from = 0usize;
    while let Some(rel) = lower[search_from..].find(&needle) {
        let idx = search_from + rel;
        let boundary_ok = idx == 0
            || matches!(lower.as_bytes()[idx - 1], b';' | b' ' | b'\t');
        if boundary_ok {
            let rest = &val[idx + needle.len()..];
            if let Some(quoted) = rest.strip_prefix('"') {
                let mut end = 0usize;
                let mut escaped = false;
                let mut closed = false;
                for (ci, ch) in quoted.char_indices() {
                    if escaped {
                        escaped = false;
                    } else if ch == '\\' {
                        escaped = true;
                    } else if ch == '"' {
                        end = ci;
                        closed = true;
                        break;
                    }
                }
                if closed && end > 0 {
                    results.push(quoted[..end].to_string());
                }
            } else {
                let end = rest
                    .find(|c: char| c.is_whitespace() || c == ';')
                    .unwrap_or(rest.len());
                if end > 0 {
                    results.push(rest[..end].to_string());
                }
            }
        }
        search_from = idx + needle.len();
    }
    results
}

fn has_disposition_filename(val: &str) -> bool {
    let lower = val.to_ascii_lowercase();
    for needle in ["filename=", "filename*="] {
        let mut search_from = 0usize;
        while let Some(rel) = lower[search_from..].find(needle) {
            let idx = search_from + rel;
            if idx == 0 || matches!(lower.as_bytes()[idx - 1], b';' | b' ' | b'\t') {
                return true;
            }
            search_from = idx + needle.len();
        }
    }
    false
}

/// Parse MIME part headers line by line:
/// - Extract `filename` / `name` ONLY from `Content-Disposition` headers (never `Content-Type`)
/// - Redact every part header via `redact_header_value` so part-level credentials never leak
fn parse_and_redact_multipart_headers(
    header_block: &str,
) -> (String, bool, Vec<String>, Option<String>) {
    if header_block.is_empty() {
        return (String::new(), false, Vec::new(), None);
    }

    let eol = if header_block.contains("\r\n") {
        "\r\n"
    } else {
        "\n"
    };

    let (leading_prefix, rest) = if let Some(nl_idx) = header_block.find('\n') {
        let first_line = header_block[..nl_idx].trim_end_matches('\r');
        if !first_line.contains(':') {
            (&header_block[..=nl_idx], &header_block[nl_idx + 1..])
        } else {
            ("", header_block)
        }
    } else if !header_block.contains(':') {
        return (header_block.to_string(), false, Vec::new(), None);
    } else {
        ("", header_block)
    };

    let mut logical_lines: Vec<String> = Vec::new();
    for raw_line in rest.lines() {
        if (raw_line.starts_with(' ') || raw_line.starts_with('\t')) && !logical_lines.is_empty() {
            if let Some(last) = logical_lines.last_mut() {
                last.push(' ');
                last.push_str(raw_line.trim());
            }
        } else {
            logical_lines.push(raw_line.to_string());
        }
    }

    let mut is_file = false;
    let mut field_names: Vec<String> = Vec::new();
    let mut part_content_type: Option<String> = None;
    let mut redacted_lines: Vec<String> = Vec::with_capacity(logical_lines.len());

    for line in &logical_lines {
        if line.is_empty() {
            redacted_lines.push(String::new());
            continue;
        }
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            redacted_lines.push("[REDACTED_HEADER_LINE]".to_string());
            continue;
        };
        let name_clean = raw_name.trim();
        let val_clean = raw_val.trim();

        if name_clean.eq_ignore_ascii_case("content-disposition") {
            if has_disposition_filename(val_clean) {
                is_file = true;
            }
            field_names.extend(extract_disposition_params(val_clean, "name"));
        } else if name_clean.eq_ignore_ascii_case("content-type") && !val_clean.is_empty() {
            part_content_type = Some(val_clean.to_string());
        }

        let redacted_val = redact_header_value(name_clean, val_clean, &[]);
        redacted_lines.push(format!("{raw_name}: {redacted_val}"));
    }

    let mut rebuilt = String::with_capacity(header_block.len());
    rebuilt.push_str(leading_prefix);
    rebuilt.push_str(&redacted_lines.join(eol));
    (rebuilt, is_file, field_names, part_content_type)
}

fn redact_multipart_body(text: &str, content_type: Option<&str>) -> String {
    let Some(boundary) = extract_multipart_boundary(content_type, text) else {
        return format!("[REDACTED_MULTIPART len={}]", text.chars().count());
    };
    let delim = format!("--{boundary}");
    if !text.contains(&delim) {
        return format!("[REDACTED_MULTIPART len={}]", text.chars().count());
    }
    let mut parts = text.split(&delim);
    let mut rebuilt = String::with_capacity(text.len());
    if let Some(preamble) = parts.next() {
        rebuilt.push_str(preamble);
    }
    for seg in parts {
        rebuilt.push_str(&delim);
        if seg.starts_with("--") {
            rebuilt.push_str(seg);
            continue;
        }
        let split_opt = seg
            .find("\r\n\r\n")
            .map(|i| (i, "\r\n\r\n"))
            .or_else(|| seg.find("\n\n").map(|i| (i, "\n\n")));
        let Some((sep_idx, sep)) = split_opt else {
            rebuilt.push_str(seg);
            continue;
        };
        let header_block = &seg[..sep_idx];
        let body_block = &seg[sep_idx + sep.len()..];
        let (body_val, trailing) = if let Some(stripped) = body_block.strip_suffix("\r\n") {
            (stripped, "\r\n")
        } else if let Some(stripped) = body_block.strip_suffix('\n') {
            (stripped, "\n")
        } else {
            (body_block, "")
        };
        let (redacted_headers, is_file, field_names, part_ct) =
            parse_and_redact_multipart_headers(header_block);
        let has_sensitive_name = field_names
            .iter()
            .any(|f| is_sensitive_json_key(f) || is_sensitive_query_key(f));
        let redacted_val = if is_file || is_binary_content_type(part_ct.as_deref()) {
            format!("[REDACTED_ATTACHMENT len={}]", body_val.chars().count())
        } else if has_sensitive_name {
            if body_val.is_empty() {
                String::new()
            } else {
                placeholder(body_val)
            }
        } else {
            redact_body_text(body_val, part_ct.as_deref())
        };
        rebuilt.push_str(&redacted_headers);
        rebuilt.push_str(sep);
        rebuilt.push_str(&redacted_val);
        rebuilt.push_str(trailing);
    }
    rebuilt
}

pub fn redact_body_text(text: &str, content_type: Option<&str>) -> String {
    if text.is_empty() {
        return String::new();
    }
    if is_binary_content_type(content_type) {
        return format!("<REDACTED_BINARY len={} bytes>", text.len());
    }
    let ct = content_type.unwrap_or("").to_ascii_lowercase();
    if ct.contains("multipart/form-data") {
        return redact_multipart_body(text, content_type);
    }
    let trimmed = text.trim_start();
    if ct.contains("json") || trimmed.starts_with('{') || trimmed.starts_with('[') {
        if let Ok(parsed) = serde_json::from_str::<Value>(text) {
            let redacted = redact_json_value(&parsed, 0);
            if let Ok(pretty) = serde_json::to_string_pretty(&redacted) {
                return pretty;
            }
        }
        return redact_json_text_fallback(text);
    }
    if ct.contains("application/x-www-form-urlencoded") {
        if let Some(redacted_q) = redact_query_pairs(text) {
            return redacted_q;
        }
    }
    text.to_string()
}

/// Strictly parse and redact a decoded binary payload ONLY when it is complete structured JSON.
pub fn redact_decoded_binary_json(text: &str) -> Option<String> {
    let trimmed = text.trim();
    if trimmed.is_empty() || (!trimmed.starts_with('{') && !trimmed.starts_with('[')) {
        return None;
    }
    let parsed: Value = serde_json::from_str(trimmed).ok()?;
    if !matches!(parsed, Value::Object(_) | Value::Array(_)) {
        return None;
    }
    let redacted = redact_json_value(&parsed, 0);
    serde_json::to_string_pretty(&redacted).ok()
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
                        Value::Object(sub) => {
                            let mut nested = Map::new();
                            for (sk, sv) in sub.iter().take(8) {
                                match sv {
                                    Value::String(s) => {
                                        let clipped = if s.chars().count() > 256 {
                                            format!("{}...", s.chars().take(256).collect::<String>())
                                        } else {
                                            s.clone()
                                        };
                                        nested.insert(sk.clone(), Value::String(clipped));
                                    }
                                    Value::Number(_) | Value::Bool(_) | Value::Null => {
                                        nested.insert(sk.clone(), sv.clone());
                                    }
                                    _ => {}
                                }
                            }
                            diagnostics.insert(actual_k.clone(), Value::Object(nested));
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

        // URL-bearing headers redact query secrets (both absolute and relative URLs)
        let loc = redact_header_value(
            "Location",
            "https://app.example.com/cb?access_token=redir_secret_99&ok=1",
            &[],
        );
        assert!(!loc.contains("redir_secret_99"));
        assert!(loc.contains("ok=1"));

        let rel_loc = redact_header_value("Location", "/callback?access_token=rel_secret_42&step=2", &[]);
        assert!(!rel_loc.contains("rel_secret_42"));
        assert!(rel_loc.contains("step=2"));

        let err_txt = redact_urls_in_text("connect failed for https://api.test/a?api_key=err_sec_7&p=1 (timeout)");
        assert!(!err_txt.contains("err_sec_7"));
        assert!(err_txt.contains("p=1"));

        // Case-insensitive HTTP(S) schemes and apostrophes inside URL paths (R3-04)
        let err_r3 = redact_urls_in_text(
            "Failed HTTPS://api.test/a?access_token=upper_sec_1 and https://api.test/O'Neil?access_token=apos_sec_2 and 'https://api.test/O'Neil?access_token=quoted_apos_sec_3'",
        );
        assert!(!err_r3.contains("upper_sec_1"));
        assert!(!err_r3.contains("apos_sec_2"));
        assert!(!err_r3.contains("quoted_apos_sec_3"));
        assert!(err_r3.contains("O'Neil"));

        // Multipart form-data: quoted & unquoted fields, Content-Type `name=` must not shadow Content-Disposition,
        // and part-level sensitive headers must be redacted (R3-02, R3-03)
        let mp = "--bnd\r\nContent-Type: text/plain; name=note\r\nContent-Disposition: form-data; name=\"password\"\r\n\r\nmp_shadow_pw_99\r\n--bnd\r\nContent-Disposition: form-data; name=password\r\n\r\nmp_pw_123\r\n--bnd\r\nContent-Disposition: form-data; name=\"file\"; filename=\"a.bin\"\r\nAuthorization: Bearer part_bearer_secret\r\n\r\nRAW_SECRET\r\n--bnd--\r\n";
        let mp_out = redact_body_text(mp, Some("multipart/form-data; boundary=bnd"));
        assert!(!mp_out.contains("mp_shadow_pw_99"));
        assert!(!mp_out.contains("mp_pw_123"));
        assert!(!mp_out.contains("part_bearer_secret"));
        assert!(!mp_out.contains("RAW_SECRET"));
        assert!(mp_out.contains("Authorization: Bearer [REDACTED len=18]"));
        assert!(mp_out.contains("[REDACTED_ATTACHMENT len=10]"));

        // Truncated JSON with escaped characters and no closing quote (R3-05 parity)
        let trunc_escaped = redact_body_text(
            r#"{"private_key": "-----BEGIN\nsecret_line_1\n\"quoted_sec"#,
            Some("application/json"),
        );
        assert!(!trunc_escaped.contains("secret_line_1"));

        // F-01 parity: Sensitive JSON keys holding arrays or objects must be fully redacted,
        // and session_token query parameter must be redacted.
        let compound = redact_body_text(
            r#"{"token":["arr-secret-1"],"api_key":{"_base64":"ZGVtbw==","_len":4},"ok":"visible"}"#,
            Some("application/json"),
        );
        assert!(!compound.contains("arr-secret-1"));
        assert!(!compound.contains("ZGVtbw=="));
        assert!(compound.contains("visible"));

        let q = redact_url("https://api.example.com/v1?session_token=sess_secret_9&page=1");
        assert!(!q.contains("sess_secret_9"));
        assert!(q.contains("page=1"));

        // F-01b parity: Truncated JSON fallback must redact sensitive arrays & nested objects
        let trunc_compound = redact_body_text(
            r#"{"token":["trunc-arr-sec"],"api_key":{"_base64":"ZGVtbw=="},"ok":"keep","pad":"unterminated"#,
            Some("application/json"),
        );
        assert!(!trunc_compound.contains("trunc-arr-sec"));
        assert!(!trunc_compound.contains("ZGVtbw=="));
        assert!(trunc_compound.contains("keep"));

        let trunc_open_arr = redact_body_text(r#"{"password":["open-tail-sec"#, Some("application/json"));
        assert!(!trunc_open_arr.contains("open-tail-sec"));
        assert!(!trunc_escaped.contains("quoted_sec"));
        assert!(trunc_escaped.contains("[REDACTED len="));

        // UTF-8-looking protobuf content-type must fail closed as binary when redacting (R3-01 parity)
        let pb_out = redact_body_text("\n\x03bob\x12\x0fproto-secret-pw", Some("application/x-protobuf"));
        assert!(!pb_out.contains("proto-secret-pw"));
        assert!(pb_out.contains("REDACTED_BINARY"));
    }
}
