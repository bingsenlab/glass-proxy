use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Component, Path, PathBuf};

use rusqlite::{params_from_iter, Connection, OpenFlags, types::Value as SqlValue};
use serde_json::{json, Value};

use crate::client::FlowListQuery;
use crate::config::{AppPaths, EngineLaunchOptions};
use crate::error::AppError;
use crate::redaction::{
    build_json_outline, extract_query_params, is_binary_for_redaction, redact_body_text,
    redact_decoded_binary_json, redact_headers, redact_path, redact_url, redact_urls_in_text,
};
use crate::runtime::{is_runtime_live, read_runtime};
use crate::sidecar::process_guard::is_pid_alive;

const MAX_BODY_READ_BYTES: usize = 2 * 1024 * 1024;
const MAX_TIMING_MS: i64 = 86_400_000 * 365;

fn detect_ws_magic_encoding(bytes: &[u8]) -> Option<&'static str> {
    if bytes.len() < 2 {
        return None;
    }
    let b0 = bytes[0];
    let b1 = bytes[1];
    if b0 == 0x1f && b1 == 0x8b {
        return Some("gzip");
    }
    if b0 == 0x78
        && matches!(b1, 0x01 | 0x5e | 0x9c | 0xda)
        && (((u16::from(b0) << 8) | u16::from(b1)) % 31 == 0)
    {
        return Some("zlib");
    }
    None
}

fn flows_has_column(conn: &Connection, col_name: &str) -> bool {
    let Ok(mut stmt) = conn.prepare("PRAGMA table_info(flows)") else {
        return false;
    };
    let Ok(mut rows) = stmt.query_map([], |row| row.get::<_, String>(1)) else {
        return false;
    };
    while let Some(Ok(name)) = rows.next() {
        if name == col_name {
            return true;
        }
    }
    false
}

fn opt_nonneg_ms(val: Option<&Value>) -> Value {
    match val {
        Some(Value::Number(n)) => {
            if let Some(i) = n.as_i64() {
                if (0..=MAX_TIMING_MS).contains(&i) {
                    return json!(i);
                }
            } else if let Some(f) = n.as_f64() {
                if f.is_finite() && f >= 0.0 && f <= (MAX_TIMING_MS as f64) {
                    return json!(f.round() as i64);
                }
            }
            Value::Null
        }
        _ => Value::Null,
    }
}

fn parse_timings_json(raw: Option<String>) -> Value {
    let Some(text) = raw.filter(|s| !s.is_empty()) else {
        return Value::Null;
    };
    let Ok(Value::Object(map)) = serde_json::from_str::<Value>(&text) else {
        return Value::Null;
    };
    json!({
        "connect_ms": opt_nonneg_ms(map.get("connect_ms")),
        "tls_ms": opt_nonneg_ms(map.get("tls_ms")),
        "send_ms": opt_nonneg_ms(map.get("send_ms")),
        "wait_ms": opt_nonneg_ms(map.get("wait_ms")),
        "receive_ms": opt_nonneg_ms(map.get("receive_ms")),
        "reused": map.get("reused").and_then(|v| v.as_bool()).unwrap_or(false),
    })
}

/// Enforce the strictest redaction policy across BOTH persisted `settings.json` and any
/// live running host (`runtime.json`, e.g. a daemon launched with `--forbid-unredacted`).
/// Uses PID liveness fallback in addition to `is_runtime_live` so read-only sandboxes that cannot
/// open `.glassproxy.instance.lock` for writing still fail closed when a live host forbids unredacted reads.
pub fn enforce_offline_redaction_policy(
    paths: &AppPaths,
    no_redact: bool,
    reveal_headers: &[String],
) -> Result<(), AppError> {
    if !no_redact && reveal_headers.is_empty() {
        return Ok(());
    }
    let persisted = EngineLaunchOptions::load_or_default(&paths.settings_path);
    let live_forbids = read_runtime(&paths.runtime_path)
        .ok()
        .flatten()
        .is_some_and(|info| {
            !info.allow_cli_unredacted
                && (is_runtime_live(&paths.root_dir, &info)
                    || (is_pid_alive(info.host_pid) && is_pid_alive(info.engine_pid)))
        });
    if !persisted.allow_cli_unredacted || live_forbids {
        return Err(AppError::coded(
            "REDACTION_ENFORCED",
            "Unredacted CLI/Agent responses (--no-redact / --reveal-header) are disabled in GlassProxy settings (allow_cli_unredacted=false).",
            Some("Re-enable \"Allow --no-redact / --reveal-header\" in GlassProxy Settings to inspect raw credentials.".into()),
        ));
    }
    Ok(())
}

pub struct OfflineStore {
    db_path: PathBuf,
    blobs_dir: PathBuf,
}

impl OfflineStore {
    pub fn open(paths: &AppPaths) -> Result<Self, AppError> {
        let db_path = paths.data_dir.join("glass_proxy.db");
        if !db_path.exists() {
            return Err(AppError::coded(
                "NOT_FOUND",
                format!("No offline capture database found at {}.", db_path.display()),
                Some("Capture traffic in GlassProxy first, or verify `--data-dir`.".into()),
            ));
        }
        Ok(Self {
            db_path,
            blobs_dir: paths.data_dir.join("blobs"),
        })
    }

    fn connect(&self) -> Result<Connection, AppError> {
        let conn = Connection::open_with_flags(
            &self.db_path,
            OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| AppError::coded("SQLITE_OPEN_FAILED", format!("Failed opening SQLite database: {e}"), None))?;
        let _ = conn.busy_timeout(std::time::Duration::from_secs(5));
        Ok(conn)
    }

    pub fn list_sessions(&self) -> Result<Value, AppError> {
        let conn = self.connect()?;
        let mut stmt = conn
            .prepare(
                "SELECT s.id, s.name, s.created_at_ms, s.closed_at_ms,
                        COALESCE(s.source, 'live') AS source,
                        COALESCE(s.pinned, 0) AS pinned,
                        COUNT(f.id) AS flow_count,
                        COALESCE(SUM(f.req_size_bytes + f.res_size_bytes), 0) AS total_bytes
                 FROM sessions s
                 LEFT JOIN flows f ON f.session_id = s.id
                 GROUP BY s.id
                 ORDER BY s.created_at_ms DESC",
            )
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;

        let rows = stmt
            .query_map([], |row| {
                Ok(json!({
                    "id": row.get::<_, String>(0)?,
                    "name": row.get::<_, String>(1)?,
                    "created_at_ms": row.get::<_, i64>(2)?,
                    "closed_at_ms": row.get::<_, Option<i64>>(3)?,
                    "source": row.get::<_, String>(4)?,
                    "pinned": row.get::<_, i64>(5)? != 0,
                    "is_active": false,
                    "flow_count": row.get::<_, i64>(6)?,
                    "total_bytes": row.get::<_, i64>(7)?,
                }))
            })
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;

        let mut sessions = Vec::new();
        for item in rows {
            sessions.push(item.map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?);
        }
        let latest_id = sessions
            .first()
            .and_then(|s| s.get("id"))
            .and_then(|v| v.as_str())
            .map(str::to_string);

        Ok(json!({
            "active_session_id": latest_id,
            "sessions": sessions,
        }))
    }

    fn resolve_session_id(&self, conn: &Connection, explicit: Option<&str>) -> Result<String, AppError> {
        if let Some(sid) = explicit.map(str::trim).filter(|s| !s.is_empty()) {
            return Ok(sid.to_string());
        }
        let latest: Option<String> = conn
            .query_row(
                "SELECT id FROM sessions ORDER BY created_at_ms DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .ok();
        latest.ok_or_else(|| {
            AppError::coded("NOT_FOUND", "No capture sessions found in offline database.", None)
        })
    }

    pub fn list_flows(&self, query: &FlowListQuery) -> Result<Value, AppError> {
        let conn = self.connect()?;
        let session_id = self.resolve_session_id(&conn, query.session_id.as_deref())?;
        let redact = query.redact.unwrap_or(true);
        let limit = query.limit.unwrap_or(30).clamp(1, 1000) as i64;

        let mut where_parts: Vec<String> = vec!["f.session_id = ?".to_string()];
        let mut params: Vec<SqlValue> = vec![SqlValue::Text(session_id.clone())];
        let mut free_terms: Vec<String> = Vec::new();

        if let Some(ref host) = query.host {
            where_parts.push("LOWER(f.host) = ?".to_string());
            params.push(SqlValue::Text(host.to_ascii_lowercase()));
        }
        if let Some(ref client_ip) = query.client_ip {
            where_parts.push("LOWER(f.client_ip) = ?".to_string());
            params.push(SqlValue::Text(client_ip.to_ascii_lowercase()));
        }
        if let Some(ref protocol) = query.protocol {
            let p = protocol.to_ascii_lowercase();
            if p == "ws" {
                where_parts.push("f.protocol IN ('ws', 'wss')".to_string());
            } else {
                where_parts.push("f.protocol = ?".to_string());
                params.push(SqlValue::Text(p));
            }
        }
        if let Some(ref method) = query.method {
            where_parts.push("UPPER(f.method) = ?".to_string());
            params.push(SqlValue::Text(method.to_ascii_uppercase()));
        }
        if let Some(ref sg) = query.status_group {
            apply_status_group(&mut where_parts, &mut params, sg);
        }
        if let Some(since_ms) = query.since_ms {
            if since_ms > 0 {
                where_parts.push("f.started_at_ms >= ?".to_string());
                params.push(SqlValue::Integer(since_ms));
            }
        }

        if let Some(ref raw_q) = query.q {
            const PATHNAME_LOWER_SQL: &str = "(CASE WHEN INSTR(f.path, '?') > 0 THEN LOWER(SUBSTR(f.path, 1, INSTR(f.path, '?') - 1)) ELSE LOWER(f.path) END)";
            for tok in raw_q.split_whitespace() {
                if let Some((k, v)) = tok.split_once(':') {
                    let key = k.to_ascii_lowercase();
                    let val = v.trim();
                    let is_known_key = matches!(
                        key.as_str(),
                        "host" | "-host" | "path" | "-path" | "method" | "status" | "proto" | "protocol" | "client"
                    );
                    if !is_known_key {
                        free_terms.push(tok.to_string());
                        continue;
                    }
                    if val.is_empty() {
                        continue;
                    }
                    let escape_like = |s: &str| {
                        s.replace('\\', "\\\\")
                            .replace('%', "\\%")
                            .replace('_', "\\_")
                    };
                    match key.as_str() {
                        "host" => {
                            where_parts.push("LOWER(f.host) LIKE ? ESCAPE '\\'".to_string());
                            params.push(SqlValue::Text(format!(
                                "%{}%",
                                escape_like(&val.to_ascii_lowercase())
                            )));
                        }
                        "-host" => {
                            where_parts.push("LOWER(f.host) NOT LIKE ? ESCAPE '\\'".to_string());
                            params.push(SqlValue::Text(format!(
                                "%{}%",
                                escape_like(&val.to_ascii_lowercase())
                            )));
                        }
                        "path" => {
                            where_parts.push(format!("{PATHNAME_LOWER_SQL} LIKE ? ESCAPE '\\'"));
                            params.push(SqlValue::Text(format!(
                                "%{}%",
                                escape_like(&val.to_ascii_lowercase())
                            )));
                        }
                        "-path" => {
                            where_parts.push(format!("{PATHNAME_LOWER_SQL} NOT LIKE ? ESCAPE '\\'"));
                            params.push(SqlValue::Text(format!(
                                "%{}%",
                                escape_like(&val.to_ascii_lowercase())
                            )));
                        }
                        "method" => {
                            where_parts.push("UPPER(f.method) = ?".to_string());
                            params.push(SqlValue::Text(val.to_ascii_uppercase()));
                        }
                        "status" => apply_status_group(&mut where_parts, &mut params, val),
                        "proto" | "protocol" => {
                            let p = val.to_ascii_lowercase();
                            if p == "ws" {
                                where_parts.push("f.protocol IN ('ws', 'wss')".to_string());
                            } else {
                                where_parts.push("f.protocol = ?".to_string());
                                params.push(SqlValue::Text(p));
                            }
                        }
                        "client" => {
                            where_parts.push("LOWER(f.client_ip) LIKE ? ESCAPE '\\'".to_string());
                            params.push(SqlValue::Text(format!(
                                "%{}%",
                                escape_like(&val.to_ascii_lowercase())
                            )));
                        }
                        _ => unreachable!(),
                    }
                } else {
                    free_terms.push(tok.to_string());
                }
            }
        }

        let mut joins = String::new();
        if let Some(fts_expr) = build_fts_match(&free_terms) {
            joins = "INNER JOIN flows_fts ON flows_fts.rowid = f.seq_id".to_string();
            where_parts.push("flows_fts MATCH ?".to_string());
            params.push(SqlValue::Text(fts_expr));
        } else if !free_terms.is_empty() {
            for term in &free_terms {
                where_parts.push("f.url LIKE ?".to_string());
                params.push(SqlValue::Text(format!("%{term}%")));
            }
        }

        let base_where = where_parts.join(" AND ");
        let total_sql = format!("SELECT COUNT(*) FROM flows f {joins} WHERE {base_where}");
        let total_matched: i64 = conn
            .query_row(&total_sql, params_from_iter(params.iter()), |row| row.get(0))
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;

        let mut page_where = where_parts;
        let mut page_params = params;
        if let Some(cursor) = query.cursor_seq.filter(|&c| c > 0) {
            page_where.push("f.seq_id < ?".to_string());
            page_params.push(SqlValue::Integer(cursor));
        }
        page_params.push(SqlValue::Integer(limit + 1));

        let has_timings_col = flows_has_column(&conn, "timings_json");
        let timings_select = if has_timings_col {
            "f.timings_json"
        } else {
            "NULL AS timings_json"
        };
        let select_sql = format!(
            "SELECT f.seq_id, f.id, f.protocol, f.http_version, f.method, f.scheme, f.host, f.port, f.path, f.url,
                    f.status_code, f.state, f.req_content_type, f.res_content_type,
                    f.req_size_bytes, f.res_size_bytes, f.started_at_ms, f.duration_ms,
                    f.client_ip, f.tls_error_category, f.is_req_streamed, f.is_res_streamed,
                    f.event_count, f.tags_json, {timings_select}
             FROM flows f
             {joins}
             WHERE {}
             ORDER BY f.seq_id DESC
             LIMIT ?",
            page_where.join(" AND ")
        );

        let mut stmt = conn
            .prepare(&select_sql)
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;
        let rows = stmt
            .query_map(params_from_iter(page_params.iter()), |row| {
                let raw_path: String = row.get(8)?;
                let raw_url: String = row.get(9)?;
                let tags_raw: String = row.get::<_, Option<String>>(23)?.unwrap_or_else(|| "[]".into());
                let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();
                let timings = parse_timings_json(row.get::<_, Option<String>>(24)?);
                Ok(json!({
                    "seq_id": row.get::<_, i64>(0)?,
                    "id": row.get::<_, String>(1)?,
                    "protocol": row.get::<_, String>(2)?,
                    "http_version": row.get::<_, String>(3)?,
                    "method": row.get::<_, String>(4)?,
                    "scheme": row.get::<_, String>(5)?,
                    "host": row.get::<_, String>(6)?,
                    "port": row.get::<_, i64>(7)?,
                    "path": if redact { redact_path(&raw_path) } else { raw_path },
                    "url": if redact { redact_url(&raw_url) } else { raw_url },
                    "status_code": row.get::<_, Option<i64>>(10)?,
                    "state": row.get::<_, String>(11)?,
                    "req_content_type": row.get::<_, Option<String>>(12)?,
                    "res_content_type": row.get::<_, Option<String>>(13)?,
                    "req_size_bytes": row.get::<_, i64>(14)?,
                    "res_size_bytes": row.get::<_, i64>(15)?,
                    "started_at_ms": row.get::<_, i64>(16)?,
                    "duration_ms": row.get::<_, Option<i64>>(17)?,
                    "client_ip": row.get::<_, String>(18)?,
                    "tls_error_category": row.get::<_, Option<String>>(19)?,
                    "is_req_streamed": row.get::<_, i64>(20)? != 0,
                    "is_res_streamed": row.get::<_, i64>(21)? != 0,
                    "event_count": row.get::<_, i64>(22)?,
                    "tags": tags,
                    "timings": timings,
                }))
            })
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;

        let mut items = Vec::new();
        for r in rows {
            items.push(r.map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?);
        }
        let has_more = (items.len() as i64) > limit;
        if has_more {
            items.truncate(limit as usize);
        }
        let next_cursor = if has_more {
            items.last().and_then(|v| v.get("seq_id")).and_then(|v| v.as_i64())
        } else {
            None
        };

        Ok(json!({
            "session_id": session_id,
            "items": items,
            "next_cursor": next_cursor,
            "total_matched": total_matched,
            "redacted": redact,
        }))
    }

    pub fn get_flow_detail(
        &self,
        flow_id: &str,
        redact: bool,
        reveal_headers: &[String],
    ) -> Result<Value, AppError> {
        let conn = self.connect()?;
        let has_timings_col = flows_has_column(&conn, "timings_json");
        let detail_sql = if has_timings_col {
            "SELECT seq_id, id, session_id, protocol, http_version, method, scheme, host, port, path, url,
                    status_code, reason, state, req_content_type, res_content_type,
                    req_size_bytes, res_size_bytes, started_at_ms, ended_at_ms, duration_ms,
                    req_headers_json, res_headers_json, client_ip, server_ip, tls_version, tls_alpn,
                    tls_error_category, error_message, is_req_streamed, is_res_streamed, event_count,
                    app_name, tags_json, timings_json
             FROM flows WHERE id = ?"
        } else {
            "SELECT seq_id, id, session_id, protocol, http_version, method, scheme, host, port, path, url,
                    status_code, reason, state, req_content_type, res_content_type,
                    req_size_bytes, res_size_bytes, started_at_ms, ended_at_ms, duration_ms,
                    req_headers_json, res_headers_json, client_ip, server_ip, tls_version, tls_alpn,
                    tls_error_category, error_message, is_req_streamed, is_res_streamed, event_count,
                    app_name, tags_json, NULL AS timings_json
             FROM flows WHERE id = ?"
        };
        let row_res = conn.query_row(
            detail_sql,
            [flow_id],
            |row| {
                let raw_path: String = row.get(9)?;
                let raw_url: String = row.get(10)?;
                let req_h_raw: String = row.get(21)?;
                let res_h_raw: String = row.get(22)?;
                let tags_raw: String = row.get::<_, Option<String>>(33)?.unwrap_or_else(|| "[]".into());
                let timings = parse_timings_json(row.get::<_, Option<String>>(34)?);
                let req_pairs = parse_header_pairs(&req_h_raw);
                let res_pairs = parse_header_pairs(&res_h_raw);
                let tags: Vec<String> = serde_json::from_str(&tags_raw).unwrap_or_default();

                let req_headers_val: Value = if redact {
                    json!(redact_headers(&req_pairs, reveal_headers))
                } else {
                    json!(req_pairs.iter().map(|(k, v)| [k, v]).collect::<Vec<_>>())
                };
                let res_headers_val: Value = if redact {
                    json!(redact_headers(&res_pairs, reveal_headers))
                } else {
                    json!(res_pairs.iter().map(|(k, v)| [k, v]).collect::<Vec<_>>())
                };

                Ok(json!({
                    "seq_id": row.get::<_, i64>(0)?,
                    "id": row.get::<_, String>(1)?,
                    "session_id": row.get::<_, String>(2)?,
                    "protocol": row.get::<_, String>(3)?,
                    "http_version": row.get::<_, String>(4)?,
                    "method": row.get::<_, String>(5)?,
                    "scheme": row.get::<_, String>(6)?,
                    "host": row.get::<_, String>(7)?,
                    "port": row.get::<_, i64>(8)?,
                    "path": if redact { redact_path(&raw_path) } else { raw_path },
                    "url": if redact { redact_url(&raw_url) } else { raw_url.clone() },
                    "_raw_url": raw_url,
                    "status_code": row.get::<_, Option<i64>>(11)?,
                    "reason": row.get::<_, Option<String>>(12)?,
                    "state": row.get::<_, String>(13)?,
                    "req_content_type": row.get::<_, Option<String>>(14)?,
                    "res_content_type": row.get::<_, Option<String>>(15)?,
                    "req_size_bytes": row.get::<_, i64>(16)?,
                    "res_size_bytes": row.get::<_, i64>(17)?,
                    "started_at_ms": row.get::<_, i64>(18)?,
                    "ended_at_ms": row.get::<_, Option<i64>>(19)?,
                    "duration_ms": row.get::<_, Option<i64>>(20)?,
                    "req_headers": req_headers_val,
                    "res_headers": res_headers_val,
                    "client_ip": row.get::<_, String>(23)?,
                    "server_ip": row.get::<_, Option<String>>(24)?,
                    "tls_version": row.get::<_, Option<String>>(25)?,
                    "tls_alpn": row.get::<_, Option<String>>(26)?,
                    "tls_error_category": row.get::<_, Option<String>>(27)?,
                    "error_message": row
                        .get::<_, Option<String>>(28)?
                        .map(|m| if redact { redact_urls_in_text(&m) } else { m }),
                    "is_req_streamed": row.get::<_, i64>(29)? != 0,
                    "is_res_streamed": row.get::<_, i64>(30)? != 0,
                    "event_count": row.get::<_, i64>(31)?,
                    "app_name": row.get::<_, Option<String>>(32)?,
                    "tags": tags,
                    "timings": timings,
                    "redacted": redact,
                }))
            },
        );

        let query_params_raw = extract_query_params(
            match &row_res {
                Ok(v) => v.get("_raw_url").and_then(|s| s.as_str()).unwrap_or(""),
                Err(_) => "",
            },
            redact,
        );

        let mut detail = match row_res {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => {
                return Err(AppError::coded(
                    "NOT_FOUND",
                    format!("Flow '{flow_id}' not found in offline database."),
                    None,
                ))
            }
            Err(e) => return Err(AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None)),
        };

        if let Some(obj) = detail.as_object_mut() {
            obj.remove("_raw_url");
            obj.insert("query_params".into(), json!(query_params_raw));
            let mut req_meta = Value::Null;
            let mut res_meta = Value::Null;
            if let Ok(mut bstmt) = conn.prepare(
                "SELECT side, encoding, content_type, size_bytes, decoded_size_bytes, is_binary, is_truncated, sha256,
                        CASE WHEN blob_rel_path IS NOT NULL THEN 1 ELSE 0 END AS is_blob
                 FROM flow_bodies
                 WHERE flow_id = ?",
            ) {
                if let Ok(brows) = bstmt.query_map([flow_id], |br| {
                    Ok((
                        br.get::<_, String>(0)?,
                        json!({
                            "encoding": br.get::<_, Option<String>>(1)?,
                            "content_type": br.get::<_, Option<String>>(2)?,
                            "size_bytes": br.get::<_, i64>(3)?,
                            "decoded_size_bytes": br.get::<_, i64>(4)?,
                            "is_binary": br.get::<_, i64>(5)? != 0,
                            "is_truncated": br.get::<_, i64>(6)? != 0,
                            "sha256": br.get::<_, Option<String>>(7)?,
                            "is_blob": br.get::<_, i64>(8)? != 0,
                        }),
                    ))
                }) {
                    for (side_name, meta_val) in brows.flatten() {
                        if side_name == "request" {
                            req_meta = meta_val;
                        } else if side_name == "response" {
                            res_meta = meta_val;
                        }
                    }
                }
            }
            obj.insert("request_body_meta".into(), req_meta);
            obj.insert("response_body_meta".into(), res_meta);
        }
        Ok(detail)
    }

    pub fn get_flow_body(
        &self,
        flow_id: &str,
        side: &str,
        offset: usize,
        max_bytes: usize,
        redact: bool,
    ) -> Result<Option<Value>, AppError> {
        let conn = self.connect()?;
        let row_res = conn.query_row(
            "SELECT encoding, content_type, decoded_size_bytes, is_binary, is_truncated, sha256, inline_body, blob_rel_path
             FROM flow_bodies
             WHERE flow_id = ? AND side = ?",
            [flow_id, side],
            |row| {
                Ok((
                    row.get::<_, Option<String>>(0)?,
                    row.get::<_, Option<String>>(1)?,
                    row.get::<_, i64>(2)?,
                    row.get::<_, i64>(3)? != 0,
                    row.get::<_, i64>(4)? != 0,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, Option<Vec<u8>>>(6)?,
                    row.get::<_, Option<String>>(7)?,
                ))
            },
        );

        let (encoding, content_type, _decoded_size, is_binary, is_truncated, sha256, inline_body, blob_rel_path) =
            match row_res {
                Ok(v) => v,
                Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(None),
                Err(e) => return Err(AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None)),
            };

        let effective_binary = if redact {
            is_binary_for_redaction(is_binary, content_type.as_deref())
        } else {
            is_binary
        };

        let clamped_max = max_bytes.clamp(1, MAX_BODY_READ_BYTES);
        let (raw_bytes, total_raw) = self.read_payload_bytes(
            inline_body.as_deref(),
            blob_rel_path.as_deref(),
            if redact && !effective_binary { 0 } else { offset },
            if redact && !effective_binary { MAX_BODY_READ_BYTES } else { clamped_max },
        )?;
        let is_blob = blob_rel_path.as_deref().is_some_and(|s| !s.trim().is_empty());

        if effective_binary {
            return Ok(Some(json!({
                "flow_id": flow_id,
                "side": side,
                "view": "text",
                "encoding": encoding,
                "content_type": content_type,
                "size_bytes": total_raw,
                "decoded_size_bytes": total_raw,
                "is_binary": true,
                "is_blob": is_blob,
                "is_truncated": is_truncated,
                "sha256": sha256,
                "offset": offset,
                "returned_bytes": 0,
                "total_bytes": total_raw,
                "has_more": false,
                "content": format!("<{total_raw} bytes binary>"),
                "redacted": redact,
            })));
        }

        let decoded_str = String::from_utf8_lossy(&raw_bytes).into_owned();
        let processed = if redact {
            redact_body_text(&decoded_str, content_type.as_deref())
        } else {
            decoded_str
        };

        let bytes = processed.as_bytes();
        let raw_truncated_by_cap = redact && total_raw > MAX_BODY_READ_BYTES;
        let (sliced, total_bytes, has_more) = if redact {
            let start = offset.min(bytes.len());
            let end = start.saturating_add(clamped_max).min(bytes.len());
            let effective_total = if raw_truncated_by_cap { total_raw } else { bytes.len() };
            let more = raw_truncated_by_cap || end < bytes.len();
            (&bytes[start..end], effective_total, more)
        } else {
            (bytes, total_raw, offset.saturating_add(bytes.len()) < total_raw)
        };
        let effective_truncated = is_truncated || raw_truncated_by_cap;

        let mut payload = json!({
            "flow_id": flow_id,
            "side": side,
            "view": "text",
            "encoding": encoding,
            "content_type": content_type,
            "size_bytes": total_raw,
            "decoded_size_bytes": total_raw,
            "is_binary": false,
            "is_blob": is_blob,
            "is_truncated": effective_truncated,
            "sha256": sha256,
            "offset": offset,
            "returned_bytes": sliced.len(),
            "total_bytes": total_bytes,
            "has_more": has_more,
            "content": String::from_utf8_lossy(sliced),
            "redacted": redact,
        });

        if has_more || effective_truncated {
            if let Some(outline) = build_json_outline(&raw_bytes, content_type.as_deref(), redact) {
                payload["json_outline"] = outline;
            }
        }
        Ok(Some(payload))
    }

    pub fn get_flow_events(
        &self,
        flow_id: &str,
        limit: usize,
        redact: bool,
    ) -> Result<Value, AppError> {
        const PREVIEW_CHAR_LIMIT: usize = 4096;
        let conn = self.connect()?;
        let lim = limit.clamp(1, 500) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT id, flow_id, seq, kind, direction, timestamp_ms,
                        sse_event, sse_id, sse_retry, ws_opcode,
                        size_bytes, is_binary,
                        LENGTH(inline_payload) AS inline_len,
                        CASE WHEN blob_rel_path IS NULL AND is_binary = 0 AND LENGTH(inline_payload) <= 65536 THEN inline_payload ELSE NULL END AS inline_payload,
                        CASE WHEN is_binary = 1 AND blob_rel_path IS NULL THEN SUBSTR(inline_payload, 1, 2) ELSE NULL END AS magic_prefix,
                        blob_rel_path, preview_text
                 FROM flow_events
                 WHERE flow_id = ?
                 ORDER BY seq ASC
                 LIMIT ?",
            )
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;
        let rows = stmt
            .query_map(rusqlite::params![flow_id, lim], |row| {
                let size_bytes: i64 = row.get(10)?;
                let is_binary = row.get::<_, i64>(11)? != 0;
                let inline_len: i64 = row.get::<_, Option<i64>>(12)?.unwrap_or(0);
                let inline_payload: Option<Vec<u8>> = row.get(13)?;
                let magic_prefix: Option<Vec<u8>> = row.get(14)?;
                let blob_rel_path: Option<String> = row.get(15)?;
                let preview_text: Option<String> = row.get(16)?;

                let is_blob = blob_rel_path.is_some();
                let is_truncated = (!is_blob) && (size_bytes > inline_len);

                let (raw_text, is_preview, detected_encoding) = match inline_payload {
                    Some(bytes) => (String::from_utf8_lossy(&bytes).into_owned(), false, None),
                    None if is_binary => match preview_text {
                        Some(preview) => {
                            let head = match magic_prefix {
                                Some(prefix) => Some(prefix),
                                None if is_blob => self
                                    .read_payload_bytes(None, blob_rel_path.as_deref(), 0, 2)
                                    .ok()
                                    .map(|(b, _)| b),
                                None => None,
                            };
                            let enc = head.as_deref().and_then(detect_ws_magic_encoding);
                            let preview_flag = is_blob
                                || inline_len > 65536
                                || preview.chars().count() >= PREVIEW_CHAR_LIMIT;
                            (preview, preview_flag, enc)
                        }
                        None => {
                            let placeholder = if size_bytes > 0 {
                                format!("<{size_bytes} bytes binary>")
                            } else {
                                String::new()
                            };
                            let preview_flag = is_blob || inline_len > 65536 || size_bytes > 0;
                            (placeholder, preview_flag, None)
                        }
                    },
                    None => (
                        preview_text.unwrap_or_default(),
                        is_blob || inline_len > 65536,
                        None,
                    ),
                };
                let payload_text = if redact && !raw_text.is_empty() {
                    if is_binary {
                        redact_decoded_binary_json(&raw_text).unwrap_or_else(|| {
                            if let Some(enc) = detected_encoding {
                                format!("<REDACTED_DECODED_BINARY ({enc}) len={size_bytes} bytes>")
                            } else if size_bytes > 0 {
                                format!("<{size_bytes} bytes binary>")
                            } else {
                                String::new()
                            }
                        })
                    } else {
                        redact_body_text(&raw_text, None)
                    }
                } else {
                    raw_text
                };

                Ok(json!({
                    "id": row.get::<_, i64>(0)?,
                    "flow_id": row.get::<_, String>(1)?,
                    "seq": row.get::<_, i64>(2)?,
                    "kind": row.get::<_, String>(3)?,
                    "direction": row.get::<_, String>(4)?,
                    "timestamp_ms": row.get::<_, i64>(5)?,
                    "sse_event": row.get::<_, Option<String>>(6)?,
                    "sse_id": row.get::<_, Option<String>>(7)?,
                    "sse_retry": row.get::<_, Option<i64>>(8)?,
                    "ws_opcode": row.get::<_, Option<String>>(9)?,
                    "size_bytes": size_bytes,
                    "is_binary": is_binary,
                    "is_blob": is_blob,
                    "is_preview": is_preview,
                    "is_truncated": is_truncated,
                    "detected_encoding": detected_encoding,
                    "payload_text": payload_text,
                }))
            })
            .map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?;

        let mut events = Vec::new();
        for item in rows {
            events.push(item.map_err(|e| AppError::coded("SQLITE_QUERY_FAILED", e.to_string(), None))?);
        }
        Ok(json!({
            "flow_id": flow_id,
            "events": events,
            "redacted": redact,
        }))
    }

    fn read_payload_bytes(
        &self,
        inline: Option<&[u8]>,
        blob_rel: Option<&str>,
        offset: usize,
        limit: usize,
    ) -> Result<(Vec<u8>, usize), AppError> {
        if let Some(data) = inline {
            let total = data.len();
            let start = offset.min(total);
            let end = start.saturating_add(limit).min(total);
            return Ok((data[start..end].to_vec(), total));
        }
        let Some(rel) = blob_rel.filter(|s| !s.trim().is_empty()) else {
            return Ok((Vec::new(), 0));
        };
        let path = self.resolve_safe_blob_path(rel)?;
        let mut file = File::open(&path)?;
        let total = file.metadata()?.len() as usize;
        let start = offset.min(total);
        file.seek(SeekFrom::Start(start as u64))?;
        let to_read = limit.min(total.saturating_sub(start));
        let mut buf = vec![0u8; to_read];
        file.read_exact(&mut buf)?;
        Ok((buf, total))
    }

    fn resolve_safe_blob_path(&self, rel: &str) -> Result<PathBuf, AppError> {
        let rel_path = Path::new(rel);
        for comp in rel_path.components() {
            match comp {
                Component::Normal(_) => {}
                _ => {
                    return Err(AppError::coded(
                        "INVALID_BLOB_PATH",
                        "Refusing to read blob path outside blobs directory.",
                        None,
                    ));
                }
            }
        }
        let joined = self.blobs_dir.join(rel_path);
        let root_canon = self.blobs_dir.canonicalize().map_err(|_| {
            AppError::coded("NOT_FOUND", "Offline blobs directory is missing.", None)
        })?;
        let target_canon = joined.canonicalize().map_err(|_| {
            AppError::coded("NOT_FOUND", format!("Offline blob file missing: {rel}"), None)
        })?;
        if !target_canon.starts_with(&root_canon) {
            return Err(AppError::coded(
                "INVALID_BLOB_PATH",
                "Refusing to read blob outside blobs directory.",
                None,
            ));
        }
        Ok(target_canon)
    }
}

fn parse_header_pairs(raw: &str) -> Vec<(String, String)> {
    let Ok(val) = serde_json::from_str::<Value>(raw) else {
        return Vec::new();
    };
    let Some(arr) = val.as_array() else {
        return Vec::new();
    };
    let mut out = Vec::with_capacity(arr.len());
    for item in arr {
        if let Some(pair) = item.as_array() {
            if pair.len() >= 2 {
                let k = pair[0].as_str().unwrap_or_default().to_string();
                let v = pair[1].as_str().unwrap_or_default().to_string();
                if !k.is_empty() {
                    out.push((k, v));
                }
            }
        }
    }
    out
}

fn apply_status_group(where_parts: &mut Vec<String>, params: &mut Vec<SqlValue>, group: &str) {
    let g = group.trim().to_ascii_lowercase();
    match g.as_str() {
        "error" => where_parts.push(
            "(f.state = 'error' OR f.tls_error_category IS NOT NULL OR f.status_code >= 500)"
                .to_string(),
        ),
        "1xx" => where_parts.push("(f.status_code >= 100 AND f.status_code < 200)".to_string()),
        "2xx" => where_parts.push("(f.status_code >= 200 AND f.status_code < 300)".to_string()),
        "3xx" => where_parts.push("(f.status_code >= 300 AND f.status_code < 400)".to_string()),
        "4xx" => where_parts.push("(f.status_code >= 400 AND f.status_code < 500)".to_string()),
        "5xx" => where_parts.push("(f.status_code >= 500 AND f.status_code < 600)".to_string()),
        _ => {
            if let Ok(code) = g.parse::<i64>() {
                where_parts.push("f.status_code = ?".to_string());
                params.push(SqlValue::Integer(code));
            }
        }
    }
}

fn build_fts_match(terms: &[String]) -> Option<String> {
    let mut parts = Vec::new();
    for term in terms {
        let words: Vec<String> = term
            .split(|c: char| !(c.is_alphanumeric() || c == '_'))
            .filter(|w| !w.is_empty())
            .map(|w| w.replace('"', "\"\""))
            .collect();
        if words.is_empty() {
            continue;
        }
        if words.len() == 1 {
            parts.push(format!("\"{}\"*", words[0]));
        } else {
            parts.push(format!("\"{}\"", words.join(" ")));
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" AND "))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn offline_store_reads_sessions_fts_blob_and_redacts() {
        let dir = std::env::temp_dir().join(format!(
            "glass-offline-test-{}-{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        let paths = AppPaths::from_root(dir.clone()).expect("paths");
        let db_path = paths.data_dir.join("glass_proxy.db");
        let blobs_dir = paths.data_dir.join("blobs");
        std::fs::create_dir_all(&blobs_dir).expect("blobs dir");
        std::fs::write(
            blobs_dir.join("body1.bin"),
            br#"{"ok":false,"message":"token expired","access_token":"secret-blob-tok"}"#,
        )
        .expect("write blob");

        let conn = Connection::open(&db_path).expect("open db");
        conn.execute_batch(
            "CREATE TABLE sessions (id TEXT PRIMARY KEY, name TEXT NOT NULL, created_at_ms INTEGER NOT NULL, closed_at_ms INTEGER, source TEXT NOT NULL DEFAULT 'live', pinned INTEGER NOT NULL DEFAULT 0);
             CREATE TABLE flows (seq_id INTEGER PRIMARY KEY AUTOINCREMENT, id TEXT NOT NULL UNIQUE, session_id TEXT NOT NULL, protocol TEXT NOT NULL, http_version TEXT NOT NULL DEFAULT 'HTTP/1.1', method TEXT NOT NULL, scheme TEXT NOT NULL, host TEXT NOT NULL, port INTEGER NOT NULL, path TEXT NOT NULL, url TEXT NOT NULL, status_code INTEGER, reason TEXT, state TEXT NOT NULL, req_content_type TEXT, res_content_type TEXT, req_size_bytes INTEGER NOT NULL DEFAULT 0, res_size_bytes INTEGER NOT NULL DEFAULT 0, started_at_ms INTEGER NOT NULL, ended_at_ms INTEGER, duration_ms INTEGER, req_headers_json TEXT NOT NULL DEFAULT '[]', res_headers_json TEXT NOT NULL DEFAULT '[]', client_ip TEXT NOT NULL DEFAULT '127.0.0.1', server_ip TEXT, tls_version TEXT, tls_alpn TEXT, tls_error_category TEXT, error_message TEXT, is_req_streamed INTEGER NOT NULL DEFAULT 0, is_res_streamed INTEGER NOT NULL DEFAULT 0, event_count INTEGER NOT NULL DEFAULT 0, app_name TEXT, tags_json TEXT NOT NULL DEFAULT '[]');
             CREATE TABLE flow_bodies (flow_id TEXT NOT NULL, side TEXT NOT NULL, encoding TEXT, content_type TEXT, size_bytes INTEGER NOT NULL DEFAULT 0, decoded_size_bytes INTEGER NOT NULL DEFAULT 0, is_binary INTEGER NOT NULL DEFAULT 0, is_truncated INTEGER NOT NULL DEFAULT 0, sha256 TEXT, inline_body BLOB, blob_rel_path TEXT, preview_text TEXT, PRIMARY KEY (flow_id, side));
             CREATE TABLE flow_events (id INTEGER PRIMARY KEY AUTOINCREMENT, flow_id TEXT NOT NULL, seq INTEGER NOT NULL, kind TEXT NOT NULL, direction TEXT NOT NULL, timestamp_ms INTEGER NOT NULL, sse_event TEXT, sse_id TEXT, sse_retry INTEGER, ws_opcode TEXT, size_bytes INTEGER NOT NULL DEFAULT 0, is_binary INTEGER NOT NULL DEFAULT 0, inline_payload BLOB, blob_rel_path TEXT, preview_text TEXT);
             CREATE VIRTUAL TABLE flows_fts USING fts5(session_id UNINDEXED, flow_id UNINDEXED, url, host, path, req_headers, res_headers, req_body_text, res_body_text);",
        )
        .expect("schema");
        conn.execute(
            "INSERT INTO sessions (id, name, created_at_ms) VALUES ('s1', 'Offline Session', 1000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO flows (seq_id, id, session_id, protocol, method, scheme, host, port, path, url, status_code, state, req_headers_json, res_headers_json, started_at_ms)
             VALUES (1, 'f1', 's1', 'https', 'POST', 'https', 'api.example.com', 443, '/v1/pay?token=abc', 'https://api.example.com/v1/pay?token=abc', 500, 'completed', '[[\"Authorization\",\"Bearer top-secret\"]]', '[]', 2000)",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO flows_fts (rowid, session_id, flow_id, url, host, path, req_headers, res_headers, req_body_text, res_body_text)
             VALUES (1, 's1', 'f1', 'https://api.example.com/v1/pay', 'api.example.com', '/v1/pay', '', '', '', 'token expired')",
            [],
        )
        .unwrap();
        conn.execute(
            "INSERT INTO flow_bodies (flow_id, side, content_type, decoded_size_bytes, is_binary, blob_rel_path)
             VALUES ('f1', 'response', 'application/json', 72, 0, 'body1.bin')",
            [],
        )
        .unwrap();
        drop(conn);

        let store = OfflineStore::open(&paths).expect("open offline");
        let sessions = store.list_sessions().expect("sessions");
        assert_eq!(sessions["sessions"].as_array().unwrap().len(), 1);

        let flows = store
            .list_flows(&FlowListQuery {
                q: Some("expired".into()),
                status_group: Some("5xx".into()),
                ..Default::default()
            })
            .expect("list flows");
        assert_eq!(flows["total_matched"], 1);
        assert!(!flows["items"][0]["url"].as_str().unwrap().contains("abc"));

        let detail = store.get_flow_detail("f1", true, &[]).expect("detail");
        assert!(detail["req_headers"][0][1]
            .as_str()
            .unwrap()
            .starts_with("Bearer [REDACTED"));
        assert_eq!(detail["query_params"][0][0], "token");
        assert!(detail["query_params"][0][1]
            .as_str()
            .unwrap()
            .starts_with("[REDACTED"));
        assert_eq!(detail["response_body_meta"]["content_type"], "application/json");
        assert!(detail["request_body_meta"].is_null());

        let body = store
            .get_flow_body("f1", "response", 0, 16384, true)
            .expect("body")
            .expect("some");
        assert!(!body["content"].as_str().unwrap().contains("secret-blob-tok"));
        assert!(body["content"].as_str().unwrap().contains("token expired"));

        // Verify events schema parity (`payload_text` redacted, `is_blob`, `is_preview`, `is_truncated`)
        let evt_payload = br#"{"password":"evt-secret","msg":"ok"}"#;
        let conn2 = Connection::open(&db_path).expect("reopen");
        conn2
            .execute(
                "INSERT INTO flow_events (flow_id, seq, kind, direction, timestamp_ms, size_bytes, is_binary, inline_payload, preview_text)
                 VALUES ('f1', 1, 'sse', 'in', 2005, ?1, 0, ?2, 'preview')",
                rusqlite::params![evt_payload.len() as i64, evt_payload.as_slice()],
            )
            .unwrap();
        drop(conn2);

        let evts = store.get_flow_events("f1", 20, true).expect("events");
        let first_ev = &evts["events"][0];
        assert!(first_ev["payload_text"].as_str().unwrap().contains("[REDACTED"));
        assert!(!first_ev["payload_text"].as_str().unwrap().contains("evt-secret"));
        assert_eq!(first_ev["is_blob"], false);
        assert_eq!(first_ev["is_preview"], false);
        assert_eq!(first_ev["is_truncated"], false);
        assert!(first_ev["detected_encoding"].is_null());

        // Verify offline auto-decoded GZIP/Zlib binary WS events expose detected_encoding,
        // redact JSON credentials, mask non-JSON binary text (Socket.IO / Bearer), and match preview boundaries.
        // Valid GZIP payload: gzip.compress(b'{"token":"ws-offline-secret","channel":"trades"}', mtime=0)
        let gz_valid: &[u8] = &[
            0x1f, 0x8b, 0x08, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0xff, 0xab, 0x56, 0x2a, 0xc9,
            0xcf, 0x4e, 0xcd, 0x53, 0xb2, 0x52, 0x2a, 0x2f, 0xd6, 0xcd, 0x4f, 0x4b, 0xcb, 0xc9,
            0xcc, 0x4b, 0xd5, 0x2d, 0x4e, 0x4d, 0x2e, 0x4a, 0x2d, 0x51, 0xd2, 0x51, 0x4a, 0xce,
            0x48, 0xcc, 0xcb, 0x4b, 0xcd, 0x51, 0xb2, 0x52, 0x2a, 0x29, 0x4a, 0x4c, 0x49, 0x2d,
            0x56, 0xaa, 0x05, 0x00, 0x6f, 0x3b, 0x99, 0xe8, 0x30, 0x00, 0x00, 0x00,
        ];
        // Valid Zlib blob spillover sample (`78 9c` header on disk blob)
        let zl_blob_rel = "s1/f1_evt_3.bin";
        let zl_blob_abs = blobs_dir.join(zl_blob_rel);
        std::fs::create_dir_all(zl_blob_abs.parent().unwrap()).unwrap();
        std::fs::write(&zl_blob_abs, [0x78, 0x9c, 0xab, 0x56, 0x00, 0x00]).unwrap();
        let long_4096_preview = format!(r#"{{"msg":"{}"}}"#, "a".repeat(4086));
        assert_eq!(long_4096_preview.chars().count(), 4096);

        let conn_ws = Connection::open(&db_path).expect("reopen_ws");
        conn_ws
            .execute(
                "INSERT INTO flow_events (flow_id, seq, kind, direction, timestamp_ms, ws_opcode, size_bytes, is_binary, inline_payload, preview_text)
                 VALUES ('f1', 2, 'ws', 'in', 2010, 'binary', ?1, 1, ?2, ?3)",
                rusqlite::params![
                    gz_valid.len() as i64,
                    gz_valid,
                    r#"{"token":"ws-offline-secret","channel":"trades"}"#
                ],
            )
            .unwrap();
        conn_ws
            .execute(
                "INSERT INTO flow_events (flow_id, seq, kind, direction, timestamp_ms, ws_opcode, size_bytes, is_binary, inline_payload, blob_rel_path, preview_text)
                 VALUES ('f1', 3, 'ws', 'in', 2011, 'binary', 6, 1, NULL, ?1, ?2)",
                rusqlite::params![zl_blob_rel, long_4096_preview],
            )
            .unwrap();
        conn_ws
            .execute(
                "INSERT INTO flow_events (flow_id, seq, kind, direction, timestamp_ms, ws_opcode, size_bytes, is_binary, inline_payload, preview_text)
                 VALUES ('f1', 4, 'ws', 'in', 2012, 'binary', ?1, 1, ?2, ?3)",
                rusqlite::params![
                    gz_valid.len() as i64,
                    gz_valid,
                    r#"42["auth",{"token":"ws-offline-sio-secret"}]"#
                ],
            )
            .unwrap();
        conn_ws
            .execute(
                "INSERT INTO flow_events (flow_id, seq, kind, direction, timestamp_ms, ws_opcode, size_bytes, is_binary, inline_payload, preview_text)
                 VALUES ('f1', 5, 'ws', 'in', 2013, 'binary', 4, 1, ?1, NULL)",
                rusqlite::params![&[0x00u8, 0xff, 0xfe, 0x01][..]],
            )
            .unwrap();
        drop(conn_ws);

        let evts_after_ws = store.get_flow_events("f1", 20, true).expect("events with ws");
        let ws_gz = &evts_after_ws["events"][1];
        assert_eq!(ws_gz["is_binary"], true);
        assert_eq!(ws_gz["is_preview"], false);
        assert_eq!(ws_gz["detected_encoding"], "gzip");
        assert!(!ws_gz["payload_text"].as_str().unwrap().contains("ws-offline-secret"));
        assert!(ws_gz["payload_text"].as_str().unwrap().contains("trades"));

        let ws_zl_blob = &evts_after_ws["events"][2];
        assert_eq!(ws_zl_blob["is_blob"], true);
        assert_eq!(ws_zl_blob["is_preview"], true);
        assert_eq!(ws_zl_blob["detected_encoding"], "zlib");

        // Non-JSON decoded binary preview (Socket.IO) fails closed to placeholder
        let ws_sio = &evts_after_ws["events"][3];
        assert_eq!(ws_sio["detected_encoding"], "gzip");
        assert!(!ws_sio["payload_text"].as_str().unwrap().contains("ws-offline-sio-secret"));
        assert!(ws_sio["payload_text"].as_str().unwrap().contains("REDACTED_DECODED_BINARY"));

        // Unreadable binary fallback returns placeholder with null detected_encoding
        let ws_raw = &evts_after_ws["events"][4];
        assert!(ws_raw["detected_encoding"].is_null());
        assert_eq!(ws_raw["payload_text"], "<4 bytes binary>");
        assert_eq!(ws_raw["is_preview"], true);

        // Deep JSON (>32 levels) and escaped Unicode key in truncated JSON both redact safely in Rust
        let mut deep_val = json!({"token": "rust-deep-secret"});
        for _ in 0..40 {
            deep_val = json!({"n": deep_val});
        }
        let deep_redacted = crate::redaction::redact_json_value(&deep_val, 0).to_string();
        assert!(!deep_redacted.contains("rust-deep-secret"));
        assert!(deep_redacted.contains("[REDACTED_MAX_DEPTH]"));

        let trunc_uni_rust = crate::redaction::redact_body_text(
            r#"{"to\u006ben":"rust-uni-secret","more":"#,
            Some("application/json"),
        );
        assert!(!trunc_uni_rust.contains("rust-uni-secret"));
        assert!(trunc_uni_rust.contains("[REDACTED"));

        // Verify offline binary content-type redaction parity (UTF-8-looking protobuf stored with is_binary=0)
        let pb_bytes = b"\n\x03bob\x12\x0fproto-secret-pw";
        let conn3 = Connection::open(&db_path).expect("reopen3");
        conn3
            .execute(
                "INSERT INTO flow_bodies (flow_id, side, content_type, decoded_size_bytes, is_binary, inline_body)
                 VALUES ('f1', 'request', 'application/x-protobuf', ?1, 0, ?2)",
                rusqlite::params![pb_bytes.len() as i64, pb_bytes.as_slice()],
            )
            .unwrap();
        drop(conn3);

        let pb_body = store
            .get_flow_body("f1", "request", 0, 16384, true)
            .expect("pb body")
            .expect("some");
        assert_eq!(pb_body["is_binary"], true);
        assert!(!pb_body["content"].as_str().unwrap().contains("proto-secret-pw"));
        assert!(pb_body["content"].as_str().unwrap().contains("bytes binary>"));

        // Verify Rust redaction truncated-JSON fallback & numeric secret redaction
        let trunc = crate::redaction::redact_body_text(
            r#"{"password":"trunc-pw","cvv":321,"nested":"#,
            Some("application/json"),
        );
        assert!(!trunc.contains("trunc-pw"));
        assert!(!trunc.contains("321"));

        // Legacy DB without `timings_json` column returns `timings: null` cleanly
        assert!(flows["items"][0]["timings"].is_null());
        assert!(detail["timings"].is_null());

        // Verify offline parity when `timings_json` column IS present
        let conn4 = Connection::open(&db_path).expect("reopen4");
        conn4
            .execute("ALTER TABLE flows ADD COLUMN timings_json TEXT", [])
            .unwrap();
        conn4
            .execute(
                "UPDATE flows SET timings_json = ?1 WHERE id = 'f1'",
                [r#"{"connect_ms":14,"tls_ms":29,"send_ms":1,"wait_ms":72,"receive_ms":8,"reused":false}"#],
            )
            .unwrap();
        drop(conn4);

        let flows_with_timings = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                ..Default::default()
            })
            .expect("list flows with timings");
        assert_eq!(
            flows_with_timings["items"][0]["timings"],
            json!({
                "connect_ms": 14,
                "tls_ms": 29,
                "send_ms": 1,
                "wait_ms": 72,
                "receive_ms": 8,
                "reused": false
            })
        );
        let detail_with_timings = store.get_flow_detail("f1", true, &[]).expect("detail with timings");
        assert_eq!(
            detail_with_timings["timings"],
            flows_with_timings["items"][0]["timings"]
        );

        // Verify path:, -host:, and -path: query tokens (including LIKE underscore escaping)
        let path_hit = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("path:/v1/pay".into()),
                ..Default::default()
            })
            .expect("path query");
        assert_eq!(path_hit["total_matched"], 1);

        let neg_host = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("-host:api.example".into()),
                ..Default::default()
            })
            .expect("neg host query");
        assert_eq!(neg_host["total_matched"], 0);

        let neg_path = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("-path:/v1/pay".into()),
                ..Default::default()
            })
            .expect("neg path query");
        assert_eq!(neg_path["total_matched"], 0);

        let underscore_miss = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("path:/v1_pay".into()),
                ..Default::default()
            })
            .expect("escaped underscore query");
        assert_eq!(underscore_miss["total_matched"], 0);

        // F-01: path: and -path: must only match pathname, never redacted query params (?token=abc)
        let query_secret_probe = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("path:abc".into()),
                ..Default::default()
            })
            .expect("query secret probe");
        assert_eq!(query_secret_probe["total_matched"], 0);

        let neg_query_secret = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("-path:abc".into()),
                ..Default::default()
            })
            .expect("negated query secret probe");
        assert_eq!(neg_query_secret["total_matched"], 1);

        // F-12: Known empty-value structured keys are ignored (no spurious FTS), unknown keys fall through to FTS
        let empty_structured = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("path: -host: -path:".into()),
                ..Default::default()
            })
            .expect("empty structured tokens");
        assert_eq!(empty_structured["total_matched"], 1);

        let unknown_prefix = store
            .list_flows(&FlowListQuery {
                session_id: Some("s1".into()),
                q: Some("unknownkey:".into()),
                ..Default::default()
            })
            .expect("unknown key prefix goes to FTS");
        assert_eq!(unknown_prefix["total_matched"], 0);

        let _ = std::fs::remove_dir_all(&dir);
    }
}
