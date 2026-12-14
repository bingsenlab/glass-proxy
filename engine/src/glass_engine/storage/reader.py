"""Read-only SQLite query layer supporting WAL concurrent reads, facets, FTS5 search, and body slicing."""

from __future__ import annotations

import base64
import json
import re
import shlex
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urlsplit

from ..config import BLOB_THRESHOLD_DEFAULT
from ..redaction import is_binary_for_redaction, redact_body_text, redact_header_value, redact_url
from .blob_store import BlobStore
from .schema import apply_pragmas

_TOKEN_PREFIX_RE = re.compile(r"^(host|method|status|proto|protocol|client):(.+)$", re.IGNORECASE)
_FTS_WORD_RE = re.compile(r"[A-Za-z0-9_\u4e00-\u9fff]+")


@dataclass(slots=True)
class ParsedFilter:
    hosts: list[str]
    methods: list[str]
    status_filters: list[str]
    protocols: list[str]
    clients: list[str]
    free_terms: list[str]


def parse_search_query(q: str | None) -> ParsedFilter:
    parsed = ParsedFilter(hosts=[], methods=[], status_filters=[], protocols=[], clients=[], free_terms=[])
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


def _row_to_summary(row: sqlite3.Row) -> dict[str, Any]:
    tags_raw = row["tags_json"] if "tags_json" in row.keys() else "[]"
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
            where.append("LOWER(f.host) LIKE ?")
            params.append(f"%{h}%")

        if client_ip:
            where.append("LOWER(f.client_ip) = ?")
            params.append(client_ip.lower())
        for c_tok in parsed.clients:
            where.append("LOWER(f.client_ip) LIKE ?")
            params.append(f"%{c_tok}%")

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
                    f.tags_json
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
                is_disk_blob = r["blob_rel_path"] is not None
                inline_len = r["inline_len"] if r["inline_len"] is not None else 0
                is_truncated = (not is_disk_blob) and (r["size_bytes"] > inline_len)
                is_preview = r["inline_payload"] is None and (is_disk_blob or inline_len > 65536)
                if r["inline_payload"] is not None:
                    text = r["inline_payload"].decode("utf-8", errors="replace")
                else:
                    text = r["preview_text"] or ""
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
                        "is_binary": bool(r["is_binary"]),
                        "is_blob": is_disk_blob,
                        "is_preview": is_preview,
                        "is_truncated": is_truncated,
                        "payload_text": text,
                    }
                )
            return out
        finally:
            conn.close()

    def get_event_payload(self, event_id: int, offset: int = 0, limit: int = BLOB_THRESHOLD_DEFAULT) -> dict[str, Any] | None:
        limit = max(1, min(limit, 2 * 1024 * 1024))
        conn = self._connect()
        try:
            row = conn.execute(
                "SELECT id, flow_id, seq, is_binary, inline_payload, blob_rel_path FROM flow_events WHERE id = ?",
                (event_id,),
            ).fetchone()
            if not row:
                return None
            chunk, total = self.blob_store.read_slice(row["inline_payload"], row["blob_rel_path"], offset=offset, limit=limit)
            is_binary = bool(row["is_binary"])
            return {
                "id": row["id"],
                "flow_id": row["flow_id"],
                "seq": row["seq"],
                "offset": offset,
                "returned_bytes": len(chunk),
                "total_bytes": total,
                "has_more": (offset + len(chunk)) < total,
                "is_binary": is_binary,
                "content": _format_hexdump(chunk, offset) if is_binary else chunk.decode("utf-8", errors="replace"),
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
