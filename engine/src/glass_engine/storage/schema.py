"""SQLite schema initialization and WAL/FTS5 PRAGMA configuration."""

from __future__ import annotations

import sqlite3
from pathlib import Path

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS sessions (
    id              TEXT PRIMARY KEY,
    name            TEXT NOT NULL,
    created_at_ms   INTEGER NOT NULL,
    closed_at_ms    INTEGER,
    source          TEXT NOT NULL DEFAULT 'live',
    pinned          INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS flows (
    seq_id              INTEGER PRIMARY KEY AUTOINCREMENT,
    id                  TEXT NOT NULL UNIQUE,
    session_id          TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
    protocol            TEXT NOT NULL,
    http_version        TEXT NOT NULL DEFAULT 'HTTP/1.1',
    method              TEXT NOT NULL,
    scheme              TEXT NOT NULL,
    host                TEXT NOT NULL,
    port                INTEGER NOT NULL,
    path                TEXT NOT NULL,
    url                 TEXT NOT NULL,
    status_code         INTEGER,
    reason              TEXT,
    state               TEXT NOT NULL,
    req_content_type    TEXT,
    res_content_type    TEXT,
    req_size_bytes      INTEGER NOT NULL DEFAULT 0,
    res_size_bytes      INTEGER NOT NULL DEFAULT 0,
    started_at_ms       INTEGER NOT NULL,
    ended_at_ms         INTEGER,
    duration_ms         INTEGER,
    req_headers_json    TEXT NOT NULL DEFAULT '[]',
    res_headers_json    TEXT NOT NULL DEFAULT '[]',
    client_ip           TEXT NOT NULL DEFAULT '127.0.0.1',
    server_ip           TEXT,
    tls_version         TEXT,
    tls_alpn            TEXT,
    tls_error_category  TEXT,
    error_message       TEXT,
    is_req_streamed     INTEGER NOT NULL DEFAULT 0,
    is_res_streamed     INTEGER NOT NULL DEFAULT 0,
    event_count         INTEGER NOT NULL DEFAULT 0,
    app_name            TEXT,
    tags_json           TEXT NOT NULL DEFAULT '[]',
    timings_json        TEXT
);

CREATE INDEX IF NOT EXISTS idx_flows_session_seq    ON flows(session_id, seq_id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_session_host   ON flows(session_id, host, seq_id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_session_proto  ON flows(session_id, protocol, seq_id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_session_status ON flows(session_id, status_code, seq_id DESC);
CREATE INDEX IF NOT EXISTS idx_flows_session_method ON flows(session_id, method, seq_id DESC);

CREATE TABLE IF NOT EXISTS flow_bodies (
    flow_id             TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    side                TEXT NOT NULL CHECK (side IN ('request', 'response')),
    encoding            TEXT,
    content_type        TEXT,
    size_bytes          INTEGER NOT NULL DEFAULT 0,
    decoded_size_bytes  INTEGER NOT NULL DEFAULT 0,
    is_binary           INTEGER NOT NULL DEFAULT 0,
    is_truncated        INTEGER NOT NULL DEFAULT 0,
    sha256              TEXT,
    inline_body         BLOB,
    blob_rel_path       TEXT,
    preview_text        TEXT,
    PRIMARY KEY (flow_id, side)
);

CREATE TABLE IF NOT EXISTS flow_events (
    id                  INTEGER PRIMARY KEY AUTOINCREMENT,
    flow_id             TEXT NOT NULL REFERENCES flows(id) ON DELETE CASCADE,
    seq                 INTEGER NOT NULL,
    kind                TEXT NOT NULL CHECK (kind IN ('sse', 'ws')),
    direction           TEXT NOT NULL CHECK (direction IN ('in', 'out')),
    timestamp_ms        INTEGER NOT NULL,
    sse_event           TEXT,
    sse_id              TEXT,
    sse_retry           INTEGER,
    ws_opcode           TEXT,
    size_bytes          INTEGER NOT NULL DEFAULT 0,
    is_binary           INTEGER NOT NULL DEFAULT 0,
    inline_payload      BLOB,
    blob_rel_path       TEXT,
    preview_text        TEXT,
    UNIQUE (flow_id, seq)
);

CREATE INDEX IF NOT EXISTS idx_flow_events_flow_seq ON flow_events(flow_id, seq ASC);

CREATE VIRTUAL TABLE IF NOT EXISTS flows_fts USING fts5(
    session_id      UNINDEXED,
    flow_id         UNINDEXED,
    url,
    host,
    path,
    req_headers,
    res_headers,
    req_body_text,
    res_body_text,
    tokenize = 'unicode61 remove_diacritics 0'
);
"""


def apply_pragmas(conn: sqlite3.Connection, read_only: bool = False) -> None:
    conn.execute("PRAGMA busy_timeout = 5000;")
    conn.execute("PRAGMA foreign_keys = ON;")
    conn.execute("PRAGMA temp_store = MEMORY;")
    conn.execute("PRAGMA cache_size = -32000;")
    if not read_only:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA synchronous = NORMAL;")
        conn.execute("PRAGMA mmap_size = 268435456;")


def _migrate_db(conn: sqlite3.Connection) -> None:
    cols = {row[1] for row in conn.execute("PRAGMA table_info(flows)").fetchall()}
    if "tags_json" not in cols:
        conn.execute("ALTER TABLE flows ADD COLUMN tags_json TEXT NOT NULL DEFAULT '[]'")
    if "timings_json" not in cols:
        conn.execute("ALTER TABLE flows ADD COLUMN timings_json TEXT")
    session_cols = {row[1] for row in conn.execute("PRAGMA table_info(sessions)").fetchall()}
    if "source" not in session_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN source TEXT NOT NULL DEFAULT 'live'")
    if "pinned" not in session_cols:
        conn.execute("ALTER TABLE sessions ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0")


def init_db(db_path: Path) -> None:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(db_path, timeout=10.0)
    try:
        apply_pragmas(conn, read_only=False)
        conn.executescript(SCHEMA_SQL)
        _migrate_db(conn)
        conn.commit()
    finally:
        conn.close()
