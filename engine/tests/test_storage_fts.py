"""Tests for SQLite WAL + FTS5 storage, 256KB blob spillover, and search queries."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from glass_engine.storage import BlobStore, StorageReader, StorageWriter


@pytest.mark.asyncio
async def test_sqlite_wal_blob_threshold_and_fts5_search(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blobs_dir = tmp_path / "blobs"
    blob_store = BlobStore(blobs_dir, threshold_bytes=262_144)
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    session_id = "sess-001"
    await writer.create_session(session_id, "Test")

    # Verify WAL mode is active
    conn = sqlite3.connect(db_path)
    mode = conn.execute("PRAGMA journal_mode;").fetchone()[0]
    conn.close()
    assert mode.lower() == "wal"

    # 1. Small inline JSON flow (<= 256KB)
    seq1 = writer.alloc_seq_id()
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq1,
            "id": "flow-small",
            "session_id": session_id,
            "protocol": "https",
            "http_version": "HTTP/2.0",
            "method": "POST",
            "scheme": "https",
            "host": "api.example.com",
            "port": 443,
            "path": "/v1/orders?currency=USD",
            "url": "https://api.example.com/v1/orders?currency=USD",
            "status_code": 201,
            "reason": "Created",
            "state": "completed",
            "req_content_type": "application/json",
            "res_content_type": "application/json",
            "req_size_bytes": 40,
            "res_size_bytes": 64,
            "started_at_ms": 1_700_000_000_000,
            "ended_at_ms": 1_700_000_000_085,
            "duration_ms": 85,
            "req_headers": [["Authorization", "Bearer secret"], ["Content-Type", "application/json"]],
            "res_headers": [["X-Trace-Id", "trace-xyz-999"]],
            "client_ip": "127.0.0.1",
        }
    )
    small_body = b'{"orderId":"ORD-8848","customer":"GlassProxy"}'
    writer.enqueue_upsert_body(
        session_id=session_id,
        seq_id=seq1,
        flow_id="flow-small",
        side="response",
        encoding=None,
        content_type="application/json",
        decoded_bytes=small_body,
        raw_size_bytes=len(small_body),
    )

    # 2. Large spillover flow (> 256KB -> stored on disk as blob)
    seq2 = writer.alloc_seq_id()
    large_text = ('{"chunk":"' + ("A" * 300_000) + '","marker":"BIG_BLOB_TOKEN"}').encode("utf-8")
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq2,
            "id": "flow-large",
            "session_id": session_id,
            "protocol": "http",
            "http_version": "HTTP/1.1",
            "method": "GET",
            "scheme": "http",
            "host": "cdn.example.org",
            "port": 80,
            "path": "/assets/bundle.json",
            "url": "http://cdn.example.org/assets/bundle.json",
            "status_code": 404,
            "reason": "Not Found",
            "state": "completed",
            "req_content_type": None,
            "res_content_type": "application/json",
            "req_size_bytes": 0,
            "res_size_bytes": len(large_text),
            "started_at_ms": 1_700_000_001_000,
            "ended_at_ms": 1_700_000_001_120,
            "duration_ms": 120,
            "req_headers": [],
            "res_headers": [["Content-Type", "application/json"]],
            "client_ip": "192.168.1.25",
        }
    )
    writer.enqueue_upsert_body(
        session_id=session_id,
        seq_id=seq2,
        flow_id="flow-large",
        side="response",
        encoding=None,
        content_type="application/json",
        decoded_bytes=large_text,
        raw_size_bytes=len(large_text),
    )

    await writer.flush()

    # Check inline vs blob storage
    small_res = reader.get_flow_body(flow_id="flow-small", side="response", view="text")
    assert small_res is not None
    assert small_res["is_blob"] is False
    assert "ORD-8848" in small_res["content"]

    large_res = reader.get_flow_body(flow_id="flow-large", side="response", view="text", offset=0, limit=1024)
    assert large_res is not None
    assert large_res["is_blob"] is True
    assert large_res["has_more"] is True
    assert large_res["returned_bytes"] == 1024
    assert large_res["decoded_size_bytes"] == len(large_text)
    assert (blobs_dir / session_id / "flow-large_response.bin").exists()

    hex_res = reader.get_flow_body(flow_id="flow-small", side="response", view="hex", offset=0, limit=32)
    assert hex_res is not None
    assert "00000000" in hex_res["content"]

    # FTS5 full-text search on JSON body and headers
    by_body = reader.query_flows(session_id=session_id, q="ORD-8848")
    assert by_body["total_matched"] == 1
    assert by_body["items"][0]["id"] == "flow-small"

    by_header = reader.query_flows(session_id=session_id, q="trace-xyz-999")
    assert by_header["total_matched"] == 1
    assert by_header["items"][0]["id"] == "flow-small"

    # Structured filter syntax
    by_syntax = reader.query_flows(session_id=session_id, q="host:cdn.example status:4xx method:GET")
    assert by_syntax["total_matched"] == 1
    assert by_syntax["items"][0]["id"] == "flow-large"

    # Facets & cURL export
    facets = reader.get_facets(session_id)
    assert facets["total"] == 2
    assert facets["status_groups"]["2xx"] == 1
    assert facets["status_groups"]["4xx"] == 1
    assert len(facets["hosts"]) == 2

    curl = reader.export_curl("flow-small")
    assert curl is not None
    assert "curl -X POST" in curl
    assert "api.example.com/v1/orders?currency=USD" in curl

    # Clear session removes DB rows + blobs
    await writer.clear_session(session_id)
    assert reader.count_flows(session_id) == 0
    assert not (blobs_dir / session_id).exists()

    await writer.close()
