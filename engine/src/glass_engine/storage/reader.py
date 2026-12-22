"""Read-only SQLite query layer supporting WAL concurrent reads, facets, FTS5 search, and body slicing."""

from __future__ import annotations

import base64
import json
import math
import re
import shlex
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..config import BLOB_THRESHOLD_DEFAULT, PREVIEW_CHAR_LIMIT
from ..protobuf_codec import ProtobufWireError, decode_blind_message
from ..redaction import is_binary_for_redaction, redact_body_text, redact_header_value, redact_url
from ..ws_decode import (
    DEFAULT_MAX_DECOMPRESSED_BYTES,
    MAX_RAW_EVENT_DECODE_BYTES,
    DecompressionLimitError,
    WsDecodeError,
    decompress_bytes,
    detect_magic_encoding,
    is_readable_utf8_text,
)
from .blob_store import BlobStore
from .schema import apply_pragmas

_TOKEN_PREFIX_RE = re.compile(r"^(-?host|-?path|method|status|proto|protocol|client):(.*)$", re.IGNORECASE)
_FTS_WORD_RE = re.compile(r"[A-Za-z0-9_\u4e00-\u9fff]+")
_SCHEME_PREFIX_RE = re.compile(r"^(?:https?|wss?)://", re.IGNORECASE)
MAX_SCOPE_PATTERNS = 100
MAX_SCOPE_PATTERN_LENGTH = 256
MAX_HEX_VIEW_BYTES = 64 * 1024  # 64 KiB cap for hexdump rendering (~320 KiB text)
_PATHNAME_LOWER_SQL = (
    "(CASE WHEN INSTR(f.path, '?') > 0 "
    "THEN LOWER(SUBSTR(f.path, 1, INSTR(f.path, '?') - 1)) "
    "ELSE LOWER(f.path) END)"
)


@dataclass(slots=True)
class ParsedFilter:
    hosts: list[str]
    exclude_hosts: list[str]
    paths: list[str]
    exclude_paths: list[str]
    methods: list[str]
    status_filters: list[str]
    protocols: list[str]
    clients: list[str]
    free_terms: list[str]


def _escape_like(value: str) -> str:
    return value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _glob_to_like(pattern: str) -> str:
    return _escape_like(pattern).replace("*", "%")


def normalize_scope_pattern(raw: str) -> str:
    """Normalize a Focus/Exclude rule into canonical lowercase host[:port][/path] or /path form."""
    text = raw.strip()
    if not text:
        return ""
    text = _SCHEME_PREFIX_RE.sub("", text)
    text = text.split("#", 1)[0].split("?", 1)[0].strip()
    if not text:
        return ""
    while text.endswith("/*"):
        text = text[:-2]
    while len(text) > 1 and text.endswith("/"):
        text = text[:-1]
    text = text.strip().lower()
    if not text or text == "/":
        return ""
    return text


def parse_scope_pattern(raw: str) -> tuple[str | None, int | None, str | None] | None:
    """Parse a Focus/Exclude rule into (host_pattern, port, path_prefix)."""
    norm = normalize_scope_pattern(raw)
    if not norm:
        return None
    if norm.startswith("/"):
        return (None, None, norm)
    if "/" in norm:
        authority, rest = norm.split("/", 1)
        path_prefix: str | None = "/" + rest if rest else None
    else:
        authority, path_prefix = norm, None

    host_pat: str
    port: int | None = None
    if authority.startswith("["):
        if "]:" in authority:
            h_part, p_part = authority[1:].rsplit("]:", 1)
            if h_part and p_part.isdigit() and 1 <= int(p_part) <= 65535:
                host_pat, port = h_part, int(p_part)
            else:
                host_pat = authority
        elif authority.endswith("]"):
            host_pat = authority[1:-1]
        else:
            host_pat = authority
    elif authority.count(":") == 1:
        h_part, p_part = authority.rsplit(":", 1)
        if h_part and p_part.isdigit() and 1 <= int(p_part) <= 65535:
            host_pat, port = h_part, int(p_part)
        else:
            host_pat = authority
    else:
        host_pat = authority

    if not host_pat:
        return None
    return (host_pat, port, path_prefix)


def _build_scope_pattern_sql(raw: str) -> tuple[str, list[Any]] | None:
    parsed = parse_scope_pattern(raw)
    if parsed is None:
        return None
    host_pat, port, path_prefix = parsed
    clauses: list[str] = []
    params: list[Any] = []

    if host_pat is not None and host_pat != "*":
        if host_pat.startswith("*.") and "*" not in host_pat[2:]:
            suffix = host_pat[2:]
            clauses.append("(LOWER(f.host) = ? OR LOWER(f.host) LIKE ? ESCAPE '\\')")
            params.extend([suffix, f"%.{_escape_like(suffix)}"])
        elif "*" in host_pat:
            clauses.append("LOWER(f.host) LIKE ? ESCAPE '\\'")
            params.append(_glob_to_like(host_pat))
        else:
            clauses.append("LOWER(f.host) = ?")
            params.append(host_pat)

    if port is not None:
        clauses.append("f.port = ?")
        params.append(port)

    if path_prefix is not None:
        if "*" in path_prefix:
            clauses.append(f"{_PATHNAME_LOWER_SQL} LIKE ? ESCAPE '\\'")
            params.append(_glob_to_like(path_prefix))
        else:
            esc = _escape_like(path_prefix)
            clauses.append("(LOWER(f.path) = ? OR LOWER(f.path) LIKE ? ESCAPE '\\' OR LOWER(f.path) LIKE ? ESCAPE '\\')")
            params.extend([path_prefix, f"{esc}/%", f"{esc}?%"])

    if not clauses:
        return ("1 = 1", [])
    return ("(" + " AND ".join(clauses) + ")", params)


def parse_search_query(q: str | None) -> ParsedFilter:
    parsed = ParsedFilter(
        hosts=[],
        exclude_hosts=[],
        paths=[],
        exclude_paths=[],
        methods=[],
        status_filters=[],
        protocols=[],
        clients=[],
        free_terms=[],
    )
    if not q or not q.strip():
        return parsed
    for raw_token in q.strip().split():
        m = _TOKEN_PREFIX_RE.match(raw_token)
        if m:
            key = m.group(1).lower()
            val = m.group(2).strip()
            if not val:
                continue
            if key == "host":
                parsed.hosts.append(val.lower())
            elif key == "-host":
                parsed.exclude_hosts.append(val.lower())
            elif key == "path":
                parsed.paths.append(val.lower())
            elif key == "-path":
                parsed.exclude_paths.append(val.lower())
            elif key == "method":
                parsed.methods.append(val.upper())
            elif key == "status":
                parsed.status_filters.append(val.lower())
            elif key in ("proto", "protocol"):
                parsed.protocols.append(val.lower())
            elif key == "client":
                parsed.clients.append(val.lower())
        else:
            parsed.free_terms.append(raw_token)
    return parsed


def _build_fts_match(terms: list[str]) -> str | None:
    parts: list[str] = []
    for term in terms:
        words = _FTS_WORD_RE.findall(term)
        if not words:
            continue
        if len(words) == 1:
            escaped = words[0].replace('"', '""')
            parts.append(f'"{escaped}"*')
        else:
            phrase = " ".join(w.replace('"', '""') for w in words)
            parts.append(f'"{phrase}"')
    return " AND ".join(parts) if parts else None


def _trim_incomplete_utf8_tail(chunk: bytes) -> bytes:
    """Trim trailing incomplete UTF-8 multi-byte sequence when slicing a larger text buffer."""
    if not chunk:
        return chunk
    # Walk back over up to 3 trailing continuation bytes (10xxxxxx)
    n = len(chunk)
    i = n - 1
    cont = 0
    while i >= 0 and cont < 3 and (chunk[i] & 0xC0) == 0x80:
        i -= 1
        cont += 1
    if i < 0:
        return chunk
    lead = chunk[i]
    if lead < 0x80:
        return chunk
    if (lead & 0xE0) == 0xC0:
        expected = 2
    elif (lead & 0xF0) == 0xE0:
        expected = 3
    elif (lead & 0xF8) == 0xF0:
        expected = 4
    else:
        return chunk
    actual = n - i
    if actual < expected and i > 0:
        return chunk[:i]
    return chunk


def _format_hexdump(data: bytes, base_offset: int = 0) -> str:
    lines: list[str] = []
    for i in range(0, len(data), 16):
        chunk = data[i : i + 16]
        hex_left = " ".join(f"{b:02x}" for b in chunk[:8])
        hex_right = " ".join(f"{b:02x}" for b in chunk[8:])
        hex_part = f"{hex_left:<23}  {hex_right:<23}"
        ascii_part = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base_offset + i:08x}  {hex_part}  |{ascii_part}|")
    return "\n".join(lines)


def _parse_tags(raw: str | None) -> list[str]:
    if not raw:
        return []
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, list):
            return [str(t) for t in parsed if t]
    except Exception:  # noqa: BLE001
        pass
    return []


_MAX_TIMING_MS = 86_400_000 * 365  # 1 year in ms (well within JS Number.MAX_SAFE_INTEGER)


def _opt_nonneg_int(val: Any) -> int | None:
    if isinstance(val, bool):
        return None
    if isinstance(val, int):
        return val if 0 <= val <= _MAX_TIMING_MS else None
    if isinstance(val, float):
        if not math.isfinite(val) or val < 0 or val > _MAX_TIMING_MS:
            return None
        return int(round(val))
    return None


def _parse_timings(raw: str | None) -> dict[str, Any] | None:
    if not raw:
        return None
    try:
        parsed = json.loads(raw)
        if not isinstance(parsed, dict):
            return None
        return {
            "connect_ms": _opt_nonneg_int(parsed.get("connect_ms")),
            "tls_ms": _opt_nonneg_int(parsed.get("tls_ms")),
            "send_ms": _opt_nonneg_int(parsed.get("send_ms")),
            "wait_ms": _opt_nonneg_int(parsed.get("wait_ms")),
            "receive_ms": _opt_nonneg_int(parsed.get("receive_ms")),
            "reused": bool(parsed.get("reused", False)),
        }
    except Exception:  # noqa: BLE001
        return None


def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
    keys = row.keys()
    tags_raw = row["tags_json"] if "tags_json" in keys else "[]"
    timings_raw = row["timings_json"] if "timings_json" in keys else None
    return {
        "seq_id": row["seq_id"],
        "id": row["id"],
        "protocol": row["protocol"],
        "http_version": row["http_version"],
        "method": row["method"],
        "scheme": row["scheme"],
        "host": row["host"],
        "port": row["port"],
        "path": row["path"],
        "url": row["url"],
        "status_code": row["status_code"],
        "state": row["state"],
        "req_content_type": row["req_content_type"],
        "res_content_type": row["res_content_type"],
        "req_size_bytes": row["req_size_bytes"],
        "res_size_bytes": row["res_size_bytes"],
        "started_at_ms": row["started_at_ms"],
        "duration_ms": row["duration_ms"],
        "client_ip": row["client_ip"],
        "tls_error_category": row["tls_error_category"],
        "is_req_streamed": bool(row["is_req_streamed"]),
        "is_res_streamed": bool(row["is_res_streamed"]),
        "event_count": row["event_count"],
        "tags": _parse_tags(tags_raw),
        "timings": _parse_timings(timings_raw),
    }


def _apply_status_group(where: list[str], params: list[Any], group: str) -> None:
    g = group.lower()
    if g == "error":
        where.append("(f.state = 'error' OR f.tls_error_category IS NOT NULL OR f.status_code >= 500)")
    elif g == "1xx":
        where.append("(f.status_code >= 100 AND f.status_code < 200)")
    elif g == "2xx":
        where.append("(f.status_code >= 200 AND f.status_code < 300)")
    elif g == "3xx":
        where.append("(f.status_code >= 300 AND f.status_code < 400)")
    elif g == "4xx":
        where.append("(f.status_code >= 400 AND f.status_code < 500)")
    elif g == "5xx":
        where.append("(f.status_code >= 500 AND f.status_code < 600)")
    elif g.isdigit():
        where.append("f.status_code = ?")
        params.append(int(g))


class StorageReader:
    """Concurrent read-only SQLite accessor (WAL mode)."""

    def __init__(self, db_path: Path, blob_store: BlobStore) -> None:
        self.db_path = db_path
        self.blob_store = blob_store

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(f"file:{self.db_path}?mode=ro", uri=True, timeout=10.0)
        conn.row_factory = sqlite3.Row
        apply_pragmas(conn, read_only=True)
        return conn

    def count_flows(self, session_id: str) -> int:
        conn = self._connect()
        try:
            row = conn.execute("SELECT COUNT(*) FROM flows WHERE session_id = ?", (session_id,)).fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    def query_flows(
        self,
        *,
        session_id: str,
        cursor_seq: int | None = None,
        limit: int = 200,
        q: str | None = None,
        host: str | None = None,
        client_ip: str | None = None,
        protocol: str | None = None,
        status_group: str | None = None,
        method: str | None = None,
        since_ms: int | None = None,
        exclude_patterns: list[str] | None = None,
        focus_patterns: list[str] | None = None,
    ) -> dict[str, Any]:
        limit = max(1, min(limit, 1000))
        parsed = parse_search_query(q)

        joins = ""
        where: list[str] = ["f.session_id = ?"]
        params: list[Any] = [session_id]

        if host:
            where.append("LOWER(f.host) = ?")
            params.append(host.lower())
        for h in parsed.hosts:
            where.append("LOWER(f.host) LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(h)}%")
        for eh in parsed.exclude_hosts:
            where.append("LOWER(f.host) NOT LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(eh)}%")
        for p_sub in parsed.paths:
            where.append(f"{_PATHNAME_LOWER_SQL} LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(p_sub)}%")
        for ep_sub in parsed.exclude_paths:
            where.append(f"{_PATHNAME_LOWER_SQL} NOT LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(ep_sub)}%")

        if client_ip:
            where.append("LOWER(f.client_ip) = ?")
            params.append(client_ip.lower())
        for c_tok in parsed.clients:
            where.append("LOWER(f.client_ip) LIKE ? ESCAPE '\\'")
            params.append(f"%{_escape_like(c_tok)}%")

        if exclude_patterns:
            if len(exclude_patterns) > MAX_SCOPE_PATTERNS:
                raise ValueError(f"exclude patterns exceed limit of {MAX_SCOPE_PATTERNS}")
            for pat in exclude_patterns:
                if len(pat) > MAX_SCOPE_PATTERN_LENGTH:
                    raise ValueError(f"exclude pattern exceeds {MAX_SCOPE_PATTERN_LENGTH} characters")
                built = _build_scope_pattern_sql(pat)
                if built is not None:
                    expr, pat_params = built
                    where.append(f"NOT {expr}")
                    params.extend(pat_params)

        if focus_patterns:
            if len(focus_patterns) > MAX_SCOPE_PATTERNS:
                raise ValueError(f"focus patterns exceed limit of {MAX_SCOPE_PATTERNS}")
            focus_clauses: list[str] = []
            focus_params: list[Any] = []
            for pat in focus_patterns:
                if len(pat) > MAX_SCOPE_PATTERN_LENGTH:
                    raise ValueError(f"focus pattern exceeds {MAX_SCOPE_PATTERN_LENGTH} characters")
                built = _build_scope_pattern_sql(pat)
                if built is not None:
                    expr, pat_params = built
                    focus_clauses.append(expr)
                    focus_params.extend(pat_params)
            if focus_clauses:
                where.append("(" + " OR ".join(focus_clauses) + ")")
                params.extend(focus_params)

        if protocol:
            p_low = protocol.lower()
            if p_low == "ws":
                where.append("f.protocol IN ('ws', 'wss')")
            else:
                where.append("f.protocol = ?")
                params.append(p_low)
        for p_tok in parsed.protocols:
            if p_tok == "ws":
                where.append("f.protocol IN ('ws', 'wss')")
            else:
                where.append("f.protocol = ?")
                params.append(p_tok)

        if method:
            where.append("UPPER(f.method) = ?")
            params.append(method.upper())
        for m_tok in parsed.methods:
            where.append("UPPER(f.method) = ?")
            params.append(m_tok)

        if status_group:
            _apply_status_group(where, params, status_group)
        for st in parsed.status_filters:
            _apply_status_group(where, params, st)

        if since_ms is not None and since_ms > 0:
            where.append("f.started_at_ms >= ?")
            params.append(int(since_ms))

        fts_expr = _build_fts_match(parsed.free_terms)
        if fts_expr:
            joins = "INNER JOIN flows_fts ON flows_fts.rowid = f.seq_id"
            where.append("flows_fts MATCH ?")
            params.append(fts_expr)
        elif parsed.free_terms:
            # Pure punctuation query fallback
            for term in parsed.free_terms:
                where.append("f.url LIKE ?")
                params.append(f"%{term}%")

        where_base_sql = " AND ".join(where)
        count_params = list(params)

        page_where = list(where)
        page_params = list(params)
        if cursor_seq is not None:
            page_where.append("f.seq_id < ?")
            page_params.append(cursor_seq)
        page_params.append(limit + 1)

        conn = self._connect()
        try:
            total_row = conn.execute(
                f"SELECT COUNT(*) FROM flows f {joins} WHERE {where_base_sql}",
                count_params,
            ).fetchone()
            total_matched = int(total_row[0]) if total_row else 0

            rows = conn.execute(
                f"""
                SELECT
                    f.seq_id, f.id, f.protocol, f.http_version, f.method, f.scheme, f.host, f.port, f.path, f.url,
                    f.status_code, f.state, f.req_content_type, f.res_content_type,
                    f.req_size_bytes, f.res_size_bytes, f.started_at_ms, f.duration_ms,
                    f.client_ip, f.tls_error_category, f.is_req_streamed, f.is_res_streamed, f.event_count,
                    f.tags_json, f.timings_json
                FROM flows f
                {joins}
                WHERE {" AND ".join(page_where)}
                ORDER BY f.seq_id DESC
                LIMIT ?
                """,
                page_params,
            ).fetchall()

            has_more = len(rows) > limit
            sliced = rows[:limit]
            items = [_row_to_summary(r) for r in sliced]
            next_cursor = items[-1]["seq_id"] if has_more and items else None
            return {
                "items": items,
                "next_cursor": next_cursor,
                "total_matched": total_matched,
            }
        finally:
            conn.close()

    def get_facets(self, session_id: str) -> dict[str, Any]:
        conn = self._connect()
        try:
            proto_rows = conn.execute(
                "SELECT protocol, COUNT(*) AS cnt FROM flows WHERE session_id = ? GROUP BY protocol",
                (session_id,),
            ).fetchall()
            protocols = {r["protocol"]: int(r["cnt"]) for r in proto_rows}

            status_row = conn.execute(
                """
                SELECT
                    COUNT(*) AS total,
                    SUM(CASE WHEN status_code >= 200 AND status_code < 300 THEN 1 ELSE 0 END) AS s2xx,
                    SUM(CASE WHEN status_code >= 300 AND status_code < 400 THEN 1 ELSE 0 END) AS s3xx,
                    SUM(CASE WHEN status_code >= 400 AND status_code < 500 THEN 1 ELSE 0 END) AS s4xx,
                    SUM(CASE WHEN status_code >= 500 AND status_code < 600 THEN 1 ELSE 0 END) AS s5xx,
                    SUM(CASE WHEN state = 'error' OR tls_error_category IS NOT NULL OR status_code >= 500 THEN 1 ELSE 0 END) AS serr
                FROM flows WHERE session_id = ?
                """,
                (session_id,),
            ).fetchone()

            host_rows = conn.execute(
                """
                SELECT host, COUNT(*) AS cnt, MAX(seq_id) AS last_seq
                FROM flows
                WHERE session_id = ?
                GROUP BY host
                ORDER BY cnt DESC, last_seq DESC
                LIMIT 200
                """,
                (session_id,),
            ).fetchall()

            client_rows = conn.execute(
                """
                SELECT client_ip, COUNT(*) AS cnt, MAX(seq_id) AS last_seq
                FROM flows
                WHERE session_id = ?
                GROUP BY client_ip
                ORDER BY cnt DESC, last_seq DESC
                LIMIT 50
                """,
                (session_id,),
            ).fetchall()

            return {
                "total": int(status_row["total"] or 0) if status_row else 0,
                "protocols": protocols,
                "status_groups": {
                    "2xx": int(status_row["s2xx"] or 0) if status_row else 0,
                    "3xx": int(status_row["s3xx"] or 0) if status_row else 0,
                    "4xx": int(status_row["s4xx"] or 0) if status_row else 0,
                    "5xx": int(status_row["s5xx"] or 0) if status_row else 0,
                    "error": int(status_row["serr"] or 0) if status_row else 0,
                },
                "hosts": [{"host": r["host"], "count": int(r["cnt"])} for r in host_rows],
                "clients": [{"ip": r["client_ip"], "count": int(r["cnt"])} for r in client_rows],
            }
        finally:
            conn.close()

    def get_flow_detail(self, flow_id: str) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            row = conn.execute("SELECT * FROM flows WHERE id = ?", (flow_id,)).fetchone()
            if not row:
                return None

            body_rows = conn.execute(
                """
                SELECT side, encoding, content_type, size_bytes, decoded_size_bytes,
                       is_binary, is_truncated, sha256,
                       CASE WHEN blob_rel_path IS NOT NULL THEN 1 ELSE 0 END AS is_blob
                FROM flow_bodies
                WHERE flow_id = ?
                """,
                (flow_id,),
            ).fetchall()

            bodies_meta: dict[str, Any] = {}
            for br in body_rows:
                bodies_meta[br["side"]] = {
                    "encoding": br["encoding"],
                    "content_type": br["content_type"],
                    "size_bytes": br["size_bytes"],
                    "decoded_size_bytes": br["decoded_size_bytes"],
                    "is_binary": bool(br["is_binary"]),
                    "is_truncated": bool(br["is_truncated"]),
                    "is_blob": bool(br["is_blob"]),
                    "sha256": br["sha256"],
                }

            parsed_url = urlsplit(row["url"])
            query_params = [[k, v] for k, v in parse_qsl(parsed_url.query, keep_blank_values=True)]

            return {
                **_row_to_summary(row),
                "session_id": row["session_id"],
                "port": row["port"],
                "url": row["url"],
                "reason": row["reason"],
                "ended_at_ms": row["ended_at_ms"],
                "req_headers": json.loads(row["req_headers_json"] or "[]"),
                "res_headers": json.loads(row["res_headers_json"] or "[]"),
                "query_params": query_params,
                "server_ip": row["server_ip"],
                "tls_version": row["tls_version"],
                "tls_alpn": row["tls_alpn"],
                "error_message": row["error_message"],
                "app_name": row["app_name"],
                "request_body_meta": bodies_meta.get("request"),
                "response_body_meta": bodies_meta.get("response"),
            }
        finally:
            conn.close()

    def get_flow_body(
        self,
        *,
        flow_id: str,
        side: str,
        view: str = "text",
        offset: int = 0,
        limit: int = BLOB_THRESHOLD_DEFAULT,
    ) -> dict[str, Any] | None:
        if side not in ("request", "response"):
            raise ValueError("side must be 'request' or 'response'")
        limit = max(1, min(limit, 2 * 1024 * 1024))
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT encoding, content_type, size_bytes, decoded_size_bytes,
                       is_binary, is_truncated, sha256, inline_body, blob_rel_path
                FROM flow_bodies
                WHERE flow_id = ? AND side = ?
                """,
                (flow_id, side),
            ).fetchone()
            if not row:
                return None

            chunk, total = self.blob_store.read_slice(
                row["inline_body"],
                row["blob_rel_path"],
                offset=offset,
                limit=limit,
            )
            has_more = (offset + len(chunk)) < total
            is_binary = bool(row["is_binary"])

            content = ""
            if view == "hex":
                content = _format_hexdump(chunk, base_offset=offset)
            elif view == "base64":
                content = base64.b64encode(chunk).decode("ascii")
            else:
                if is_binary and view == "text":
                    content = _format_hexdump(chunk[:4096], base_offset=offset)
                else:
                    content = chunk.decode("utf-8", errors="replace")

            return {
                "flow_id": flow_id,
                "side": side,
                "view": view,
                "encoding": row["encoding"],
                "content_type": row["content_type"],
                "size_bytes": row["size_bytes"],
                "decoded_size_bytes": total,
                "offset": offset,
                "returned_bytes": len(chunk),
                "has_more": has_more,
                "is_binary": is_binary,
                "is_truncated": bool(row["is_truncated"]),
                "is_blob": row["blob_rel_path"] is not None,
                "sha256": row["sha256"],
                "content": content,
            }
        finally:
            conn.close()

    def get_flow_events(self, *, flow_id: str, after_seq: int = 0, limit: int = 200) -> list[dict[str, Any]]:
        limit = max(1, min(limit, 1000))
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT id, flow_id, seq, kind, direction, timestamp_ms,
                       sse_event, sse_id, sse_retry, ws_opcode,
                       size_bytes, is_binary,
                       LENGTH(inline_payload) AS inline_len,
                       CASE WHEN blob_rel_path IS NULL AND is_binary = 0 AND LENGTH(inline_payload) <= 65536 THEN inline_payload ELSE NULL END AS inline_payload,
                       CASE WHEN is_binary = 1 AND blob_rel_path IS NULL THEN SUBSTR(inline_payload, 1, 2) ELSE NULL END AS magic_prefix,
                       blob_rel_path, preview_text
                FROM flow_events
                WHERE flow_id = ? AND seq > ?
                ORDER BY seq ASC
                LIMIT ?
                """,
                (flow_id, after_seq, limit),
            ).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                is_binary = bool(r["is_binary"])
                is_disk_blob = r["blob_rel_path"] is not None
                inline_len = r["inline_len"] if r["inline_len"] is not None else 0
                is_truncated = (not is_disk_blob) and (r["size_bytes"] > inline_len)
                detected_encoding: str | None = None

                if r["inline_payload"] is not None:
                    text = r["inline_payload"].decode("utf-8", errors="replace")
                    is_preview = False
                else:
                    preview_val = r["preview_text"]
                    if is_binary and preview_val is not None:
                        magic_bytes = r["magic_prefix"]
                        if magic_bytes is None and is_disk_blob:
                            magic_bytes, _ = self.blob_store.read_slice(
                                None, r["blob_rel_path"], offset=0, limit=2
                            )
                        if isinstance(magic_bytes, (bytes, bytearray)):
                            detected_encoding = detect_magic_encoding(bytes(magic_bytes))
                        text = preview_val
                        is_preview = (
                            is_disk_blob
                            or inline_len > 65536
                            or len(preview_val) >= PREVIEW_CHAR_LIMIT
                        )
                    elif is_binary:
                        text = f"<{r['size_bytes']} bytes binary>" if r["size_bytes"] > 0 else ""
                        is_preview = is_disk_blob or inline_len > 65536 or r["size_bytes"] > 0
                    else:
                        text = preview_val or ""
                        is_preview = is_disk_blob or inline_len > 65536

                out.append(
                    {
                        "id": r["id"],
                        "flow_id": r["flow_id"],
                        "seq": r["seq"],
                        "kind": r["kind"],
                        "direction": r["direction"],
                        "timestamp_ms": r["timestamp_ms"],
                        "sse_event": r["sse_event"],
                        "sse_id": r["sse_id"],
                        "sse_retry": r["sse_retry"],
                        "ws_opcode": r["ws_opcode"],
                        "size_bytes": r["size_bytes"],
                        "is_binary": is_binary,
                        "is_blob": is_disk_blob,
                        "is_preview": is_preview,
                        "is_truncated": is_truncated,
                        "detected_encoding": detected_encoding,
                        "payload_text": text,
                    }
                )
            return out
        finally:
            conn.close()

    def get_event_payload(
        self,
        event_id: int,
        offset: int = 0,
        limit: int = BLOB_THRESHOLD_DEFAULT,
        *,
        decode: str = "none",
        view: str = "auto",
        proto_schemas: Any | None = None,
        message_type: str | None = None,
        force_blind: bool = False,
        max_decompressed_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    ) -> dict[str, Any] | None:
        offset = max(0, offset)
        limit = max(1, min(limit, 2 * 1024 * 1024))
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT e.id, e.flow_id, e.seq, e.kind, e.direction, e.ws_opcode,
                       e.size_bytes, e.is_binary, e.inline_payload, e.blob_rel_path,
                       f.method, f.url, f.host, f.path
                FROM flow_events e
                LEFT JOIN flows f ON f.id = e.flow_id
                WHERE e.id = ?
                """,
                (event_id,),
            ).fetchone()
            if not row:
                return None

            # Fail closed when a persisted blob file is missing on disk or payload storage was dropped
            # so callers never mistake missing storage for a complete 0-byte event.
            if row["blob_rel_path"] is not None:
                if not self.blob_store.exists(row["blob_rel_path"]):
                    return None
            elif row["inline_payload"] is None and int(row["size_bytes"] or 0) > 0:
                return None

            is_binary = bool(row["is_binary"])

            # Fast zero-decompression slicing path for raw/legacy reads (supports arbitrarily large blobs).
            if decode == "none" and view in ("auto", "text", "hex"):
                if view == "hex":
                    effective_view = "hex"
                elif view == "text":
                    effective_view = "text"
                else:
                    effective_view = "hex" if is_binary else "text"

                effective_limit = min(limit, MAX_HEX_VIEW_BYTES) if effective_view == "hex" else limit
                chunk, total = self.blob_store.read_slice(
                    row["inline_payload"], row["blob_rel_path"], offset=offset, limit=effective_limit
                )
                if effective_view == "text" and (offset + len(chunk)) < total:
                    chunk = _trim_incomplete_utf8_tail(chunk)

                detected_encoding: str | None = None
                if is_binary and total >= 2:
                    if offset == 0:
                        detected_encoding = detect_magic_encoding(chunk[:2])
                    else:
                        head, _ = self.blob_store.read_slice(
                            row["inline_payload"], row["blob_rel_path"], offset=0, limit=2
                        )
                        detected_encoding = detect_magic_encoding(head)

                content = (
                    _format_hexdump(chunk, offset)
                    if effective_view == "hex"
                    else chunk.decode("utf-8", errors="replace")
                )
                return {
                    "id": row["id"],
                    "flow_id": row["flow_id"],
                    "seq": row["seq"],
                    "offset": offset,
                    "returned_bytes": len(chunk),
                    "total_bytes": total,
                    "raw_size_bytes": total,
                    "has_more": (offset + len(chunk)) < total,
                    "is_binary": is_binary,
                    "is_readable_text": not is_binary,
                    "detected_encoding": detected_encoding,
                    "applied_decode": "none",
                    "decode_ok": True,
                    "decode_error": None,
                    "view": effective_view,
                    "content": content,
                    "protobuf": None,
                }

            # Full-frame bounded decode / Protobuf path.
            raw_bytes, raw_total = self.blob_store.read_slice(
                row["inline_payload"],
                row["blob_rel_path"],
                offset=0,
                limit=MAX_RAW_EVENT_DECODE_BYTES + 1,
            )
            magic_enc = detect_magic_encoding(raw_bytes)
            detected_encoding = magic_enc
            applied_decode = "none"
            decode_ok = True
            decode_error: str | None = None
            work_bytes = raw_bytes
            readable_text_cache: str | None = None
            checked_readable = False

            if len(raw_bytes) > MAX_RAW_EVENT_DECODE_BYTES:
                work_bytes = raw_bytes[:MAX_RAW_EVENT_DECODE_BYTES]
                decode_ok = False
                decode_error = (
                    f"Raw event payload exceeds {MAX_RAW_EVENT_DECODE_BYTES // (1024 * 1024)} MiB decode limit"
                )
            elif decode == "auto":
                if magic_enc in ("gzip", "zlib"):
                    try:
                        decompressed = decompress_bytes(
                            raw_bytes, magic_enc, max_bytes=max_decompressed_bytes
                        )
                    except DecompressionLimitError as exc:
                        decode_ok = False
                        decode_error = str(exc)
                    except WsDecodeError:
                        # Silent fallback on false magic match or corrupt stream
                        detected_encoding = None
                    else:
                        if view == "protobuf":
                            work_bytes = decompressed
                            applied_decode = magic_enc
                        else:
                            readable = is_readable_utf8_text(decompressed)
                            checked_readable = True
                            if readable is not None:
                                readable_text_cache = readable
                                work_bytes = decompressed
                                applied_decode = magic_enc
                            else:
                                # Non-text decompressed payload silently falls back to raw binary
                                detected_encoding = None
                else:
                    detected_encoding = None
            elif decode in ("gzip", "zlib", "raw_deflate", "brotli"):
                try:
                    work_bytes = decompress_bytes(
                        raw_bytes, decode, max_bytes=max_decompressed_bytes
                    )
                    applied_decode = decode
                except WsDecodeError as exc:
                    decode_ok = False
                    decode_error = str(exc)
            # else decode == "none" with view == "protobuf": keep work_bytes = raw_bytes

            if view == "protobuf":
                if not decode_ok:
                    pb_res: dict[str, Any] = {
                        "ok": False,
                        "is_grpc": False,
                        "frame_count": 0,
                        "schema_applied": False,
                        "message_type": None,
                        "trailers": {},
                        "warnings": [],
                        "decoded": None,
                        "formatted_json": "",
                        "error": decode_error or "Decompression failed",
                    }
                elif proto_schemas is not None:
                    pb_res = proto_schemas.decode_payload(
                        work_bytes,
                        content_type=None,
                        message_type=message_type,
                        force_blind=force_blind,
                        flow_context={
                            "side": "request" if row["direction"] == "out" else "response",
                            "method": row["method"] or "GET",
                            "url": row["url"] or "",
                            "host": row["host"] or "",
                            "path": row["path"] or "/",
                        },
                        max_total_decompressed_bytes=max_decompressed_bytes,
                    )
                else:
                    if not work_bytes:
                        pb_res = {
                            "ok": True,
                            "is_grpc": False,
                            "frame_count": 0,
                            "schema_applied": False,
                            "message_type": None,
                            "trailers": {},
                            "warnings": [],
                            "decoded": {},
                            "formatted_json": "{}",
                            "error": None,
                        }
                    else:
                        try:
                            blind_obj = decode_blind_message(work_bytes)
                            pb_res = {
                                "ok": True,
                                "is_grpc": False,
                                "frame_count": 1,
                                "schema_applied": False,
                                "message_type": None,
                                "trailers": {},
                                "warnings": [],
                                "decoded": blind_obj,
                                "formatted_json": json.dumps(blind_obj, indent=2, ensure_ascii=False),
                                "error": None,
                            }
                        except ProtobufWireError as exc:
                            pb_res = {
                                "ok": False,
                                "is_grpc": False,
                                "frame_count": 1,
                                "schema_applied": False,
                                "message_type": None,
                                "trailers": {},
                                "warnings": [],
                                "decoded": None,
                                "formatted_json": "",
                                "error": f"Not valid Protobuf wire format: {exc}",
                            }

                return {
                    "id": row["id"],
                    "flow_id": row["flow_id"],
                    "seq": row["seq"],
                    "offset": 0,
                    "returned_bytes": len(work_bytes),
                    "total_bytes": len(work_bytes),
                    "raw_size_bytes": raw_total,
                    "has_more": False,
                    "is_binary": is_binary,
                    "detected_encoding": detected_encoding,
                    "applied_decode": applied_decode,
                    "decode_ok": decode_ok,
                    "decode_error": decode_error,
                    "view": "protobuf",
                    "content": pb_res["formatted_json"] if pb_res.get("ok") else "",
                    "protobuf": pb_res,
                }

            total = len(work_bytes)
            if applied_decode != "none" and not checked_readable:
                readable_text_cache = is_readable_utf8_text(work_bytes)
                checked_readable = True
            decoded_is_readable_text = (
                readable_text_cache is not None if applied_decode != "none" else (not is_binary)
            )
            if view == "hex":
                effective_view = "hex"
            elif view == "text":
                effective_view = "text"
            else:
                effective_view = "text" if decoded_is_readable_text else "hex"

            effective_limit = min(limit, MAX_HEX_VIEW_BYTES) if effective_view == "hex" else limit
            chunk = work_bytes[offset : offset + effective_limit]
            if effective_view == "text" and (offset + len(chunk)) < total:
                chunk = _trim_incomplete_utf8_tail(chunk)

            content = (
                _format_hexdump(chunk, offset)
                if effective_view == "hex"
                else chunk.decode("utf-8", errors="replace")
            )
            return {
                "id": row["id"],
                "flow_id": row["flow_id"],
                "seq": row["seq"],
                "offset": offset,
                "returned_bytes": len(chunk),
                "total_bytes": total,
                "raw_size_bytes": raw_total,
                "has_more": (offset + len(chunk)) < total,
                "is_binary": is_binary,
                "is_readable_text": decoded_is_readable_text,
                "detected_encoding": detected_encoding,
                "applied_decode": applied_decode,
                "decode_ok": decode_ok,
                "decode_error": decode_error,
                "view": effective_view,
                "content": content,
                "protobuf": None,
            }
        finally:
            conn.close()

    def get_flow_body_raw(self, *, flow_id: str, side: str, max_bytes: int = 5 * 1024 * 1024) -> dict[str, Any] | None:
        """Read raw decoded body bytes from SQLite/BlobStore for replay, Protobuf, and Decrypt Hooks."""
        if side not in ("request", "response"):
            raise ValueError("side must be 'request' or 'response'")
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT encoding, content_type, size_bytes, decoded_size_bytes,
                       is_binary, is_truncated, sha256, inline_body, blob_rel_path
                FROM flow_bodies
                WHERE flow_id = ? AND side = ?
                """,
                (flow_id, side),
            ).fetchone()
            if not row:
                return None
            data, total = self.blob_store.read_slice(
                row["inline_body"],
                row["blob_rel_path"],
                offset=0,
                limit=max_bytes,
            )
            return {
                "data": data,
                "total_bytes": total,
                "encoding": row["encoding"],
                "content_type": row["content_type"],
                "sha256": row["sha256"],
                "is_binary": bool(row["is_binary"]),
                "is_truncated": bool(row["is_truncated"]) or len(data) < total,
            }
        finally:
            conn.close()

    def get_flow_body_meta(self, *, flow_id: str, side: str) -> dict[str, Any] | None:
        """Read lightweight body metadata without loading payload bytes."""
        if side not in ("request", "response"):
            raise ValueError("side must be 'request' or 'response'")
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT encoding, content_type, size_bytes, decoded_size_bytes,
                       is_binary, is_truncated, sha256,
                       CASE WHEN blob_rel_path IS NOT NULL THEN 1 ELSE 0 END AS is_blob
                FROM flow_bodies
                WHERE flow_id = ? AND side = ?
                """,
                (flow_id, side),
            ).fetchone()
            if not row:
                return None
            return {
                "encoding": row["encoding"],
                "content_type": row["content_type"],
                "size_bytes": int(row["size_bytes"] or 0),
                "decoded_size_bytes": int(row["decoded_size_bytes"] or 0),
                "is_binary": bool(row["is_binary"]),
                "is_truncated": bool(row["is_truncated"]),
                "is_blob": bool(row["is_blob"]),
                "sha256": row["sha256"],
            }
        finally:
            conn.close()

    def read_flow_body_slice(
        self,
        *,
        flow_id: str,
        side: str,
        offset: int,
        limit: int,
    ) -> dict[str, Any] | None:
        """Read a targeted byte range directly from inline SQLite body or disk BlobStore."""
        if side not in ("request", "response"):
            raise ValueError("side must be 'request' or 'response'")
        conn = self._connect()
        try:
            row = conn.execute(
                """
                SELECT content_type, is_binary, is_truncated, sha256, inline_body, blob_rel_path
                FROM flow_bodies
                WHERE flow_id = ? AND side = ?
                """,
                (flow_id, side),
            ).fetchone()
            if not row:
                return None
            chunk, total = self.blob_store.read_slice(
                row["inline_body"],
                row["blob_rel_path"],
                offset=offset,
                limit=limit,
            )
            return {
                "data": chunk,
                "total_bytes": total,
                "content_type": row["content_type"],
                "sha256": row["sha256"],
                "is_binary": bool(row["is_binary"]),
                "is_truncated": bool(row["is_truncated"]),
            }
        finally:
            conn.close()

    def export_curl(
        self,
        flow_id: str,
        *,
        sanitize: bool = False,
        reveal_headers: set[str] | None = None,
    ) -> str | None:
        detail = self.get_flow_detail(flow_id)
        if not detail:
            return None

        url_out = redact_url(detail["url"]) if sanitize else detail["url"]
        parts = ["curl", "-X", shlex.quote(detail["method"]), shlex.quote(url_out)]
        skip_headers = {
            "host",
            "content-length",
            "content-encoding",
            "transfer-encoding",
            "proxy-authorization",
            "proxy-authenticate",
            ":authority",
            ":method",
            ":path",
            ":scheme",
        }
        revealed = {h.strip().lower() for h in reveal_headers} if reveal_headers else None
        for k, v in detail["req_headers"]:
            if k.lower() in skip_headers:
                continue
            val = redact_header_value(k, v, reveal_headers=revealed) if sanitize else v
            parts.extend(["-H", shlex.quote(f"{k}: {val}")])

        if detail.get("is_req_streamed"):
            raise ValueError("Cannot export complete cURL command for a streamed request (>5 MiB) whose body was not buffered.")

        raw_body = self.get_flow_body_raw(flow_id=flow_id, side="request", max_bytes=10 * 1024 * 1024)
        if raw_body and raw_body.get("is_truncated"):
            raise ValueError("Cannot export complete cURL command because the stored request body is truncated.")
        if raw_body and raw_body["data"]:
            ct = raw_body.get("content_type") or detail.get("req_content_type")
            if (sanitize and is_binary_for_redaction(bool(raw_body["is_binary"]), ct)) or (
                not sanitize and raw_body["is_binary"]
            ):
                if sanitize:
                    placeholder = f"<REDACTED_BINARY len={len(raw_body['data'])} bytes>"
                    parts.extend(["--data-raw", shlex.quote(placeholder)])
                    return " ".join(parts)
                b64_payload = base64.b64encode(raw_body["data"]).decode("ascii")
                return f"printf %s {shlex.quote(b64_payload)} | base64 -d | " + " ".join(
                    [*parts, "--data-binary", "@-"]
                )
            text_body = raw_body["data"].decode("utf-8", errors="replace")
            if sanitize:
                text_body = redact_body_text(text_body, ct)
            parts.extend(["--data-raw", shlex.quote(text_body)])
        return " ".join(parts)

    def list_sessions(self, *, active_session_id: str | None = None) -> list[dict[str, Any]]:
        conn = self._connect()
        try:
            rows = conn.execute(
                """
                SELECT
                    s.id,
                    s.name,
                    s.created_at_ms,
                    s.closed_at_ms,
                    COALESCE(s.source, 'live') AS source,
                    COALESCE(s.pinned, 0) AS pinned,
                    COUNT(f.id) AS flow_count,
                    COALESCE(SUM(f.req_size_bytes + f.res_size_bytes), 0) AS total_bytes
                FROM sessions s
                LEFT JOIN flows f ON f.session_id = s.id
                GROUP BY s.id
                ORDER BY
                    CASE WHEN s.id = ? THEN 0 ELSE 1 END ASC,
                    COALESCE(s.pinned, 0) DESC,
                    s.created_at_ms DESC
                """,
                (active_session_id or "",),
            ).fetchall()
            return [
                {
                    "id": r["id"],
                    "name": r["name"],
                    "created_at_ms": int(r["created_at_ms"]),
                    "closed_at_ms": int(r["closed_at_ms"]) if r["closed_at_ms"] is not None else None,
                    "source": r["source"],
                    "pinned": bool(r["pinned"]),
                    "is_active": r["id"] == active_session_id,
                    "flow_count": int(r["flow_count"] or 0),
                    "total_bytes": int(r["total_bytes"] or 0),
                }
                for r in rows
            ]
        finally:
            conn.close()

    def get_session(self, session_id: str, *, active_session_id: str | None = None) -> dict[str, Any] | None:
        conn = self._connect()
        try:
            r = conn.execute(
                """
                SELECT
                    s.id,
                    s.name,
                    s.created_at_ms,
                    s.closed_at_ms,
                    COALESCE(s.source, 'live') AS source,
                    COALESCE(s.pinned, 0) AS pinned,
                    COUNT(f.id) AS flow_count,
                    COALESCE(SUM(f.req_size_bytes + f.res_size_bytes), 0) AS total_bytes
                FROM sessions s
                LEFT JOIN flows f ON f.session_id = s.id
                WHERE s.id = ?
                GROUP BY s.id
                """,
                (session_id,),
            ).fetchone()
            if not r:
                return None
            return {
                "id": r["id"],
                "name": r["name"],
                "created_at_ms": int(r["created_at_ms"]),
                "closed_at_ms": int(r["closed_at_ms"]) if r["closed_at_ms"] is not None else None,
                "source": r["source"],
                "pinned": bool(r["pinned"]),
                "is_active": r["id"] == active_session_id,
                "flow_count": int(r["flow_count"] or 0),
                "total_bytes": int(r["total_bytes"] or 0),
            }
        finally:
            conn.close()

    def get_storage_stats(self, *, max_sessions: int, max_storage_mb: int) -> dict[str, Any]:
        db_bytes = 0
        for suffix in ("", "-wal", "-shm"):
            fp = Path(f"{self.db_path}{suffix}")
            if fp.exists():
                try:
                    db_bytes += fp.stat().st_size
                except OSError:
                    pass
        blob_bytes = 0
        if self.blob_store.blobs_root.exists():
            for fp in self.blob_store.blobs_root.rglob("*"):
                if fp.is_file():
                    try:
                        blob_bytes += fp.stat().st_size
                    except OSError:
                        pass
        conn = self._connect()
        try:
            sess_row = conn.execute("SELECT COUNT(*) FROM sessions").fetchone()
            flow_row = conn.execute("SELECT COUNT(*) FROM flows").fetchone()
            session_count = int(sess_row[0]) if sess_row else 0
            flow_count = int(flow_row[0]) if flow_row else 0
        finally:
            conn.close()
        return {
            "db_bytes": db_bytes,
            "blob_bytes": blob_bytes,
            "total_bytes": db_bytes + blob_bytes,
            "session_count": session_count,
            "flow_count": flow_count,
            "max_sessions": max_sessions,
            "max_storage_mb": max_storage_mb,
        }
