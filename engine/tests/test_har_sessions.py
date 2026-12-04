"""Tests for HAR 1.2 export/import, multi-session history, and storage quota pruning."""

from __future__ import annotations

import asyncio
import base64
import json
import time
from pathlib import Path

import aiohttp
import pytest

from glass_engine.config import EngineConfig
from glass_engine.har import export_session_to_har, parse_har_archive
from glass_engine.runner import EngineRunner
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


def _sample_flow(
    seq_id: int,
    flow_id: str,
    session_id: str,
    *,
    method: str = "POST",
    url: str = "https://api.example.com/v1/items?page=2&sort=asc",
    status_code: int = 200,
    req_headers: list[list[str]] | None = None,
    res_headers: list[list[str]] | None = None,
    req_size: int = 16,
    res_size: int = 24,
) -> dict[str, object]:
    now_ms = int(time.time() * 1000)
    return {
        "seq_id": seq_id,
        "id": flow_id,
        "session_id": session_id,
        "protocol": "https",
        "http_version": "HTTP/2",
        "method": method,
        "scheme": "https",
        "host": "api.example.com",
        "port": 443,
        "path": "/v1/items?page=2&sort=asc",
        "url": url,
        "status_code": status_code,
        "reason": "OK",
        "state": "completed",
        "req_content_type": "application/json",
        "res_content_type": "application/json",
        "req_size_bytes": req_size,
        "res_size_bytes": res_size,
        "started_at_ms": now_ms,
        "ended_at_ms": now_ms + 42,
        "duration_ms": 42,
        "req_headers": req_headers
        or [
            ["Authorization", "Bearer super-secret-jwt"],
            ["Proxy-Authorization", "Basic cHJveHk6cGFzcw=="],
            ["Cookie", "sid=abc123"],
            ["X-Api-Key", "key-999"],
            ["Content-Type", "application/json"],
        ],
        "res_headers": res_headers
        or [
            ["Content-Type", "application/json"],
            ["Set-Cookie", "refresh=xyz; HttpOnly"],
            ["X-Trace-Id", "trace-1"],
        ],
        "client_ip": "127.0.0.1",
        "server_ip": "93.184.216.34",
        "tls_version": "TLSv1.3",
        "tls_alpn": "h2",
        "tls_error_category": None,
        "error_message": None,
        "is_req_streamed": False,
        "is_res_streamed": False,
        "event_count": 0,
        "app_name": None,
        "tags": [],
    }


@pytest.mark.asyncio
async def test_har_export_sanitization_and_roundtrip(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    try:
        await writer.create_session("s1", "Session 1")
        seq1 = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(_sample_flow(seq1, "f1", "s1"))
        writer.enqueue_upsert_body(
            session_id="s1",
            seq_id=seq1,
            flow_id="f1",
            side="request",
            encoding=None,
            content_type="application/json",
            decoded_bytes=b'{"hello":"world"}',
            raw_size_bytes=17,
        )
        writer.enqueue_upsert_body(
            session_id="s1",
            seq_id=seq1,
            flow_id="f1",
            side="response",
            encoding=None,
            content_type="application/octet-stream",
            decoded_bytes=b"\x89PNG\r\n\x1a\n\x00\x01\x02",
            raw_size_bytes=11,
        )
        await writer.flush()

        # Export unsanitized: Proxy-Authorization still stripped, Authorization kept
        har_raw, count = export_session_to_har(reader, "s1", sanitize=False)
        assert count == 1
        entry = har_raw["log"]["entries"][0]
        req_hdrs = {h["name"]: h["value"] for h in entry["request"]["headers"]}
        assert "Proxy-Authorization" not in req_hdrs
        assert req_hdrs["Authorization"] == "Bearer super-secret-jwt"
        assert entry["response"]["content"]["encoding"] == "base64"
        assert base64.b64decode(entry["response"]["content"]["text"]) == b"\x89PNG\r\n\x1a\n\x00\x01\x02"

        # Export sanitized: sensitive headers redacted
        har_sanitized, _ = export_session_to_har(reader, "s1", sanitize=True)
        san_entry = har_sanitized["log"]["entries"][0]
        san_req = {h["name"]: h["value"] for h in san_entry["request"]["headers"]}
        san_res = {h["name"]: h["value"] for h in san_entry["response"]["headers"]}
        assert san_req["Authorization"] == "[REDACTED]"
        assert san_req["Cookie"] == "[REDACTED]"
        assert san_req["X-Api-Key"] == "[REDACTED]"
        assert san_res["Set-Cookie"] == "[REDACTED]"
        assert san_res["X-Trace-Id"] == "trace-1"

        # Round-trip parse & import into a new session
        raw_bytes = json.dumps(har_raw).encode("utf-8")
        name, parsed = parse_har_archive(raw_bytes, default_name="HAR: capture")
        assert name == "HAR: capture"
        assert len(parsed) == 1
        imported_count = await writer.import_har_session("s_har", name, parsed)
        assert imported_count == 1

        res = reader.query_flows(session_id="s_har")
        assert res["total_matched"] == 1
        imported_flow_id = res["items"][0]["id"]
        detail = reader.get_flow_detail(imported_flow_id)
        assert detail is not None
        assert detail["method"] == "POST"
        assert detail["query_params"] == [["page", "2"], ["sort", "asc"]]
        res_body = reader.get_flow_body_raw(flow_id=imported_flow_id, side="response")
        assert res_body is not None
        assert res_body["data"] == b"\x89PNG\r\n\x1a\n\x00\x01\x02"
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_storage_pruning_respects_pinned_and_active_sessions(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    try:
        # Create 4 sessions: s1 (oldest, pinned), s2 (unpinned), s3 (unpinned), s4 (active)
        await writer.create_session("s1", "Pinned Old")
        await writer.update_session("s1", pinned=True)
        await asyncio.sleep(0.01)
        await writer.create_session("s2", "Old Unpinned")
        await asyncio.sleep(0.01)
        await writer.create_session("s3", "Newer Unpinned")
        await asyncio.sleep(0.01)
        await writer.create_session("s4", "Active Live")

        for sid in ("s1", "s2", "s3", "s4"):
            seq = writer.alloc_seq_id()
            writer.enqueue_upsert_flow(_sample_flow(seq, f"f-{sid}", sid))
        await writer.flush()

        # Prune down to max 1 unpinned non-active session -> s2 should be deleted, s1 (pinned), s3, s4 kept
        res = await writer.prune_storage(
            active_session_id="s4",
            max_sessions=1,
            max_total_bytes=512 * 1024 * 1024,
        )
        assert res["pruned_sessions"] == 1
        remaining_ids = {s["id"] for s in reader.list_sessions(active_session_id="s4")}
        assert remaining_ids == {"s1", "s3", "s4"}
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_empty_sessions_skipped_on_archive_pruned_and_cleaned_on_shutdown(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blob_store)
    reader = StorageReader(db_path, blob_store)
    try:
        # 1. archive_and_start_session deletes an empty unpinned old session instead of archiving it
        await writer.create_session("empty_initial", "Default Session")
        await writer.archive_and_start_session("empty_initial", "live_with_flow", "Captured Session")
        ids = {s["id"] for s in reader.list_sessions(active_session_id="live_with_flow")}
        assert ids == {"live_with_flow"}

        # 2. archive_and_start_session preserves a non-empty old session
        seq = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(_sample_flow(seq, "f-live", "live_with_flow"))
        await writer.flush()
        await writer.archive_and_start_session("live_with_flow", "pinned_empty", "Pinned Empty")
        await writer.update_session("pinned_empty", pinned=True)

        # 3. archive_and_start_session preserves a pinned 0-flow session
        await writer.archive_and_start_session("pinned_empty", "active_empty", "Active Empty")
        ids = {s["id"] for s in reader.list_sessions(active_session_id="active_empty")}
        assert ids == {"live_with_flow", "pinned_empty", "active_empty"}

        # 4. prune_storage unconditionally removes non-active unpinned 0-flow sessions even within quota
        await writer.create_session("ghost_1", "Default Session")
        await writer.create_session("ghost_2", "Default Session")
        res = await writer.prune_storage(
            active_session_id="active_empty",
            max_sessions=20,
            max_total_bytes=512 * 1024 * 1024,
        )
        assert res["pruned_sessions"] == 2
        ids = {s["id"] for s in reader.list_sessions(active_session_id="active_empty")}
        assert ids == {"live_with_flow", "pinned_empty", "active_empty"}

        # 5. finalize_session_on_shutdown deletes empty unpinned session, preserves non-empty & pinned
        assert await writer.finalize_session_on_shutdown("active_empty") is True
        assert await writer.finalize_session_on_shutdown("live_with_flow") is False
        assert await writer.finalize_session_on_shutdown("pinned_empty") is False
        remaining = {s["id"] for s in reader.list_sessions()}
        assert remaining == {"live_with_flow", "pinned_empty"}
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_e2e_sessions_and_large_har_streaming_import(tmp_path: Path) -> None:
    token = "session-har-test-token"
    cfg = EngineConfig(
        session_token=token,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        proxy_host="127.0.0.1",
        proxy_port=0,
        control_port=0,
        enable_stdin_watchdog=False,
        max_sessions=5,
        max_storage_mb=200,
    )
    runner = EngineRunner(cfg)
    ready_ev = asyncio.Event()
    ready_payload: dict[str, object] = {}

    def _on_ready(payload: dict[str, object]) -> None:
        ready_payload.update(payload)
        ready_ev.set()

    task = asyncio.create_task(runner.run(on_ready=_on_ready))
    try:
        await asyncio.wait_for(ready_ev.wait(), timeout=15.0)
        base = f"http://127.0.0.1:{ready_payload['control_port']}"
        headers = {"Authorization": f"Bearer {token}"}

        async with aiohttp.ClientSession() as client:
            # 1. Create a new session (initial session has 0 flows, so it is skipped/deleted instead of archived)
            async with client.post(f"{base}/api/v1/sessions", headers=headers, json={"name": "Sprint 42"}) as resp:
                assert resp.status == 200
                created = await resp.json()
                active_sid = created["active_session_id"]
                assert created["session"]["name"] == "Sprint 42"

            # 2. List sessions -> only the new active session remains + storage stats
            async with client.get(f"{base}/api/v1/sessions", headers=headers) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data["active_session_id"] == active_sid
                assert len(data["sessions"]) == 1
                assert data["sessions"][0]["id"] == active_sid
                assert data["storage"]["max_sessions"] == 5

            # 2b. Importing an empty HAR file (0 entries) is rejected instead of creating an empty archive
            empty_har = json.dumps({"log": {"version": "1.2", "entries": []}}).encode("utf-8")
            async with client.post(
                f"{base}/api/v1/sessions/import/har?filename=empty.har",
                headers={**headers, "Content-Type": "application/json"},
                data=empty_har,
            ) as resp:
                assert resp.status == 400

            # 3. Attempting to delete active session -> 400
            async with client.delete(f"{base}/api/v1/sessions/{active_sid}", headers=headers) as resp:
                assert resp.status == 400

            # 4. Import a >1.2 MiB HAR file to verify streaming upload bypasses global 1 MiB client_max_size
            big_text = "A" * (1250 * 1024)
            har_payload = json.dumps(
                {
                    "log": {
                        "version": "1.2",
                        "creator": {"name": "ChromeDevTools", "version": "130"},
                        "entries": [
                            {
                                "startedDateTime": "2026-11-29T00:00:00.000Z",
                                "time": 25,
                                "request": {
                                    "method": "GET",
                                    "url": "https://cdn.example.com/bundle.js",
                                    "httpVersion": "HTTP/2",
                                    "headers": [{"name": "Accept", "value": "*/*"}],
                                    "queryString": [],
                                    "bodySize": 0,
                                },
                                "response": {
                                    "status": 200,
                                    "statusText": "OK",
                                    "httpVersion": "HTTP/2",
                                    "headers": [{"name": "Content-Type", "value": "application/javascript"}],
                                    "content": {
                                        "size": len(big_text),
                                        "mimeType": "application/javascript",
                                        "text": big_text,
                                    },
                                    "bodySize": len(big_text),
                                },
                            }
                        ],
                    }
                }
            ).encode("utf-8")
            assert len(har_payload) > 1024 * 1024

            async with client.post(
                f"{base}/api/v1/sessions/import/har?filename=chrome_trace.har",
                headers={**headers, "Content-Type": "application/json"},
                data=har_payload,
            ) as resp:
                assert resp.status == 200, await resp.text()
                imp = await resp.json()
                assert imp["imported_count"] == 1
                har_sid = imp["session"]["id"]
                assert imp["session"]["source"] == "har_import"

            # 5. Query flows & facets for the imported HAR session via ?session_id=
            async with client.get(f"{base}/api/v1/flows?session_id={har_sid}", headers=headers) as resp:
                assert resp.status == 200
                flows = await resp.json()
                assert flows["total_matched"] == 1
                assert flows["items"][0]["host"] == "cdn.example.com"

            async with client.get(f"{base}/api/v1/flows/facets?session_id={har_sid}", headers=headers) as resp:
                assert resp.status == 200
                facets = await resp.json()
                assert facets["total"] == 1

            # 6. Export that HAR session back
            async with client.get(
                f"{base}/api/v1/sessions/{har_sid}/export/har?sanitize=1",
                headers=headers,
            ) as resp:
                assert resp.status == 200
                assert resp.headers.get("X-Glass-Har-Entries") == "1"
                exported = await resp.json()
                assert exported["log"]["version"] == "1.2"
                assert len(exported["log"]["entries"]) == 1

            # 7. Rename & pin, then unpin & delete
            async with client.patch(
                f"{base}/api/v1/sessions/{har_sid}",
                headers=headers,
                json={"name": "Renamed Trace", "pinned": True},
            ) as resp:
                assert resp.status == 200
                patched = await resp.json()
                assert patched["session"]["name"] == "Renamed Trace"
                assert patched["session"]["pinned"] is True

            async with client.delete(f"{base}/api/v1/sessions/{har_sid}", headers=headers) as resp:
                assert resp.status == 200

            # 8. Update storage quotas & prune
            async with client.put(
                f"{base}/api/v1/storage/quotas",
                headers=headers,
                json={"max_sessions": 10, "max_storage_mb": 512},
            ) as resp:
                assert resp.status == 200
                qres = await resp.json()
                assert qres["storage"]["max_sessions"] == 10
                assert qres["storage"]["max_storage_mb"] == 512
    finally:
        runner.request_shutdown()
        await asyncio.wait_for(task, timeout=10.0)

    # Empty active session ("Sprint 42") should be removed automatically on graceful shutdown
    reader = StorageReader(cfg.db_path, BlobStore(cfg.blobs_dir))
    assert reader.list_sessions() == []
