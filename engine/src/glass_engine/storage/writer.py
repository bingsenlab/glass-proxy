"""Single-writer batched SQLite writer thread to eliminate lock contention."""

from __future__ import annotations

import asyncio
import json
import logging
import queue
import sqlite3
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..config import PREVIEW_CHAR_LIMIT
from ..ws_decode import try_auto_decode_ws_frame
from .blob_store import BlobStore
from .schema import apply_pragmas, init_db

logger = logging.getLogger("glass_engine.storage")

BATCH_MAX_ITEMS = 100
BATCH_MAX_WAIT_S = 0.03
MAX_PENDING_QUEUE_BYTES = 64 * 1024 * 1024  # 64 MiB soft RAM budget for queued async writes


def _sanitize_text(val: Any) -> str:
    if val is None:
        return ""
    s = str(val)
    try:
        s.encode("utf-8")
        return s
    except UnicodeEncodeError:
        return s.encode("utf-8", errors="replace").decode("utf-8")


def _sanitize_opt_text(val: Any) -> str | None:
    if val is None:
        return None
    return _sanitize_text(val)


def _sanitize_headers(headers: list[list[str]]) -> list[list[str]]:
    return [[_sanitize_text(k), _sanitize_text(v)] for k, v in headers]


def _headers_to_text(headers: list[list[str]]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in headers)


@dataclass(slots=True)
class _WriteOp:
    kind: str
    payload: dict[str, Any]
    approx_bytes: int = 0
    loop: asyncio.AbstractEventLoop | None = None
    future: asyncio.Future[Any] | None = None


class StorageWriter:
    """Dedicated SQLite writer thread with batched commits and synchronized FTS5 index."""

    def __init__(self, db_path: Path, blob_store: BlobStore) -> None:
        self.db_path = db_path
        self.blob_store = blob_store
        init_db(db_path)

        self._seq_lock = threading.Lock()
        self._next_seq = self._load_max_seq()
        self._queue: queue.Queue[_WriteOp | None] = queue.Queue()
        self._budget_lock = threading.Lock()
        self._pending_bytes = 0
        self._dropped_async_ops = 0
        self._fatal_error: BaseException | None = None
        self._stopped = threading.Event()
        self._thread = threading.Thread(target=self._run_loop, name="glass-sqlite-writer", daemon=True)
        self._thread.start()

    def _enqueue_async(self, op: _WriteOp) -> None:
        if self._fatal_error is not None or self._stopped.is_set():
            return
        if op.approx_bytes > 0:
            with self._budget_lock:
                if self._pending_bytes + op.approx_bytes > MAX_PENDING_QUEUE_BYTES:
                    self._dropped_async_ops += 1
                    if self._dropped_async_ops in (1, 10, 100) or self._dropped_async_ops % 500 == 0:
                        logger.warning(
                            "Storage writer queue memory budget (%d MiB) exceeded; dropped/truncated %d async payload(s)",
                            MAX_PENDING_QUEUE_BYTES // (1024 * 1024),
                            self._dropped_async_ops,
                        )
                    if op.kind == "upsert_body":
                        op.payload["decoded_bytes"] = b""
                        op.payload["is_truncated"] = True
                        op.approx_bytes = 0
                    elif op.kind == "insert_event":
                        # First shed regenerable preview_text before truncating raw lossless payload bytes.
                        if op.payload.get("preview_text"):
                            preview_len = len(str(op.payload["preview_text"]).encode("utf-8"))
                            op.payload["preview_text"] = None
                            op.approx_bytes = max(0, op.approx_bytes - preview_len)
                        if self._pending_bytes + op.approx_bytes > MAX_PENDING_QUEUE_BYTES:
                            remaining = max(0, MAX_PENDING_QUEUE_BYTES - self._pending_bytes)
                            keep = min(remaining, 4096)
                            op.payload["payload_bytes"] = op.payload["payload_bytes"][:keep]
                            op.payload["is_truncated"] = True
                            op.approx_bytes = len(op.payload["payload_bytes"])
                self._pending_bytes += op.approx_bytes
        self._queue.put(op)

    def _release_budget(self, approx_bytes: int) -> None:
        if approx_bytes <= 0:
            return
        with self._budget_lock:
            self._pending_bytes = max(0, self._pending_bytes - approx_bytes)

    def _load_max_seq(self) -> int:
        conn = sqlite3.connect(self.db_path, timeout=10.0)
        try:
            row = conn.execute("SELECT COALESCE(MAX(seq_id), 0) FROM flows").fetchone()
            return int(row[0]) if row else 0
        finally:
            conn.close()

    def alloc_seq_id(self) -> int:
        with self._seq_lock:
            self._next_seq += 1
            return self._next_seq

    def enqueue_upsert_flow(self, flow_record: dict[str, Any]) -> None:
        self._enqueue_async(_WriteOp(kind="upsert_flow", payload=flow_record))

    def enqueue_upsert_body(
        self,
        *,
        session_id: str,
        seq_id: int,
        flow_id: str,
        side: str,
        encoding: str | None,
        content_type: str | None,
        decoded_bytes: bytes,
        raw_size_bytes: int,
        is_truncated: bool = False,
    ) -> None:
        self._enqueue_async(
            _WriteOp(
                kind="upsert_body",
                approx_bytes=len(decoded_bytes),
                payload={
                    "session_id": session_id,
                    "seq_id": seq_id,
                    "flow_id": flow_id,
                    "side": side,
                    "encoding": encoding,
                    "content_type": content_type,
                    "decoded_bytes": decoded_bytes,
                    "raw_size_bytes": raw_size_bytes,
                    "is_truncated": is_truncated,
                },
            )
        )

    def enqueue_insert_event(
        self,
        *,
        session_id: str,
        flow_id: str,
        seq: int,
        kind: str,
        direction: str,
        timestamp_ms: int,
        payload_bytes: bytes,
        content_type: str | None = "text/plain",
        sse_event: str | None = None,
        sse_id: str | None = None,
        sse_retry: int | None = None,
        ws_opcode: str | None = None,
        preview_text: str | None = None,
        auto_decode_preview: bool = True,
    ) -> None:
        preview_budget = len(preview_text.encode("utf-8")) if preview_text else 0
        self._enqueue_async(
            _WriteOp(
                kind="insert_event",
                approx_bytes=len(payload_bytes) + preview_budget,
                payload={
                    "session_id": session_id,
                    "flow_id": flow_id,
                    "seq": seq,
                    "kind": kind,
                    "direction": direction,
                    "timestamp_ms": timestamp_ms,
                    "payload_bytes": payload_bytes,
                    "raw_size_bytes": len(payload_bytes),
                    "is_truncated": False,
                    "content_type": content_type,
                    "sse_event": sse_event,
                    "sse_id": sse_id,
                    "sse_retry": sse_retry,
                    "ws_opcode": ws_opcode,
                    "preview_text": preview_text,
                    "auto_decode_preview": auto_decode_preview,
                },
            )
        )

    async def create_session(self, session_id: str, name: str, source: str = "live") -> None:
        await self._submit_sync(
            "create_session",
            {"id": session_id, "name": name, "source": source, "created_at_ms": int(time.time() * 1000)},
        )

    async def clear_session(self, session_id: str) -> None:
        await self._submit_sync("clear_session", {"session_id": session_id})

    async def rotate_session(self, old_session_id: str, new_session_id: str, name: str) -> None:
        await self._submit_sync(
            "rotate_session",
            {
                "old_session_id": old_session_id,
                "new_session_id": new_session_id,
                "name": name,
                "created_at_ms": int(time.time() * 1000),
            },
        )

    async def archive_and_start_session(self, old_session_id: str, new_session_id: str, name: str) -> None:
        await self._submit_sync(
            "archive_and_start_session",
            {
                "old_session_id": old_session_id,
                "new_session_id": new_session_id,
                "name": name,
                "now_ms": int(time.time() * 1000),
            },
        )

    async def finalize_session_on_shutdown(self, session_id: str) -> bool:
        """Delete the session if it has 0 requests and is unpinned; otherwise mark it closed."""
        return bool(
            await self._submit_sync(
                "finalize_session_on_shutdown",
                {"session_id": session_id, "now_ms": int(time.time() * 1000)},
            )
        )

    async def update_session(
        self,
        session_id: str,
        *,
        name: str | None = None,
        pinned: bool | None = None,
    ) -> bool:
        return bool(
            await self._submit_sync(
                "update_session",
                {"session_id": session_id, "name": name, "pinned": pinned},
            )
        )

    async def delete_session(self, session_id: str) -> bool:
        return bool(await self._submit_sync("delete_session", {"session_id": session_id}))

    async def import_har_session(self, session_id: str, name: str, entries: list[dict[str, Any]]) -> int:
        # Allocate monotonic seq_ids up front so they stay consistent with the live sequence counter
        prepared: list[dict[str, Any]] = []
        for item in entries:
            seq_id = self.alloc_seq_id()
            flow = dict(item["flow"])
            flow["seq_id"] = seq_id
            flow["session_id"] = session_id
            prepared.append(
                {
                    "flow": flow,
                    "req_bytes": item.get("req_bytes", b""),
                    "res_bytes": item.get("res_bytes", b""),
                }
            )
        return int(
            await self._submit_sync(
                "import_har_session",
                {
                    "session_id": session_id,
                    "name": name,
                    "created_at_ms": int(time.time() * 1000),
                    "entries": prepared,
                },
            )
        )

    async def prune_storage(
        self,
        *,
        active_session_id: str,
        max_sessions: int,
        max_total_bytes: int,
    ) -> dict[str, Any]:
        return dict(
            await self._submit_sync(
                "prune_storage",
                {
                    "active_session_id": active_session_id,
                    "max_sessions": max(1, int(max_sessions)),
                    "max_total_bytes": max(10 * 1024 * 1024, int(max_total_bytes)),
                },
            )
        )

    async def flush(self) -> None:
        await self._submit_sync("flush", {})

    async def close(self) -> None:
        if self._stopped.is_set():
            return
        if self._thread.is_alive() and self._fatal_error is None:
            try:
                await asyncio.wait_for(self.flush(), timeout=5.0)
            except Exception as exc:  # noqa: BLE001
                logger.warning("Storage writer flush failed during shutdown: %s", exc)
            self._queue.put(None)
            await asyncio.to_thread(self._thread.join, 5.0)
        self._stopped.set()

    async def _submit_sync(self, kind: str, payload: dict[str, Any]) -> Any:
        if self._fatal_error is not None:
            raise RuntimeError(f"SQLite writer thread failed: {self._fatal_error}") from self._fatal_error
        if not self._thread.is_alive():
            raise RuntimeError("SQLite writer thread is not running")
        loop = asyncio.get_running_loop()
        fut: asyncio.Future[Any] = loop.create_future()
        self._queue.put(_WriteOp(kind=kind, payload=payload, loop=loop, future=fut))
        return await fut

    def _run_loop(self) -> None:
        conn: sqlite3.Connection | None = None
        try:
            conn = sqlite3.connect(self.db_path, timeout=15.0, isolation_level=None)
            apply_pragmas(conn, read_only=False)
            while True:
                first = self._queue.get()
                if first is None:
                    break
                batch: list[_WriteOp] = [first]
                deadline = time.monotonic() + BATCH_MAX_WAIT_S
                shutdown_requested = False

                while len(batch) < BATCH_MAX_ITEMS:
                    # Flush immediately when a caller awaits a sync barrier
                    if batch[-1].future is not None:
                        break
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        break
                    try:
                        nxt = self._queue.get(timeout=remaining)
                    except queue.Empty:
                        break
                    if nxt is None:
                        shutdown_requested = True
                        break
                    batch.append(nxt)

                try:
                    self._execute_batch(conn, batch)
                finally:
                    for op in batch:
                        self._release_budget(op.approx_bytes)
                if shutdown_requested:
                    break
        except BaseException as exc:  # noqa: BLE001
            self._fatal_error = exc
            logger.exception("SQLite writer thread terminated unexpectedly")
            while True:
                try:
                    pending = self._queue.get_nowait()
                except queue.Empty:
                    break
                if pending is None:
                    continue
                self._release_budget(pending.approx_bytes)
                if pending.future is not None and pending.loop is not None:
                    pending.loop.call_soon_threadsafe(self._resolve_future, pending.future, None, exc)
        finally:
            self._stopped.set()
            if conn is not None:
                try:
                    conn.execute("PRAGMA wal_checkpoint(PASSIVE);")
                except sqlite3.Error:
                    pass
                conn.close()

    def _execute_batch(self, conn: sqlite3.Connection, batch: list[_WriteOp]) -> None:
        began = False
        last_err: BaseException | None = None
        for attempt in range(5):
            try:
                conn.execute("BEGIN IMMEDIATE")
                began = True
                break
            except sqlite3.OperationalError as exc:
                last_err = exc
                msg = str(exc).lower()
                if ("locked" in msg or "busy" in msg) and attempt < 4:
                    time.sleep(0.02 * (attempt + 1))
                    continue
                break
            except BaseException as exc:  # noqa: BLE001
                last_err = exc
                break

        if not began:
            err = last_err or RuntimeError("Failed to begin SQLite write transaction")
            logger.warning("SQLite BEGIN IMMEDIATE failed: %s", err)
            for op in batch:
                if op.future is not None and op.loop is not None:
                    op.loop.call_soon_threadsafe(self._resolve_future, op.future, None, err)
            return

        results: list[tuple[_WriteOp, Any, BaseException | None]] = []
        post_commit_deletes: list[str] = []
        try:
            for op in batch:
                conn.execute("SAVEPOINT op_sp")
                try:
                    res = self._apply_op(conn, op, post_commit_deletes)
                    conn.execute("RELEASE SAVEPOINT op_sp")
                    results.append((op, res, None))
                except BaseException as exc:  # noqa: BLE001
                    # If SQLite auto-rolled back the whole outer transaction, ROLLBACK TO SAVEPOINT
                    # will raise sqlite3.Error; re-raise immediately to abort the batch instead of
                    # letting subsequent ops silently execute in autocommit mode.
                    conn.execute("ROLLBACK TO SAVEPOINT op_sp")
                    conn.execute("RELEASE SAVEPOINT op_sp")
                    if op.future is None:
                        logger.warning("SQLite async write op '%s' failed: %s", op.kind, exc)
                    results.append((op, None, exc))
            conn.execute("COMMIT")
        except BaseException as exc:  # noqa: BLE001
            try:
                conn.execute("ROLLBACK")
            except sqlite3.Error:
                pass
            logger.warning("SQLite batch COMMIT failed: %s", exc)
            for op in batch:
                if op.future is not None and op.loop is not None:
                    op.loop.call_soon_threadsafe(self._resolve_future, op.future, None, exc)
            return

        try:
            for sid in post_commit_deletes:
                try:
                    self.blob_store.delete_session(sid)
                except Exception as exc:  # noqa: BLE001
                    logger.warning("Failed to delete blob directory for session %s: %s", sid, exc)
        finally:
            for op, res, err in results:
                if op.future is not None and op.loop is not None:
                    op.loop.call_soon_threadsafe(self._resolve_future, op.future, res, err)

    @staticmethod
    def _resolve_future(fut: asyncio.Future[Any], res: Any, err: BaseException | None) -> None:
        if fut.done():
            return
        if err is not None:
            fut.set_exception(err)
        else:
            fut.set_result(res)

    @staticmethod
    def _delete_session_rows(conn: sqlite3.Connection, sid: str, post_commit_deletes: list[str]) -> None:
        conn.execute("DELETE FROM flows_fts WHERE session_id = ?", (sid,))
        conn.execute("DELETE FROM flows WHERE session_id = ?", (sid,))
        conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
        post_commit_deletes.append(sid)

    @staticmethod
    def _is_empty_unpinned_session(conn: sqlite3.Connection, sid: str) -> bool:
        row = conn.execute(
            """
            SELECT COALESCE(s.pinned, 0),
                   (SELECT COUNT(*) FROM flows WHERE session_id = s.id)
            FROM sessions s
            WHERE s.id = ?
            """,
            (sid,),
        ).fetchone()
        return row is not None and int(row[0] or 0) == 0 and int(row[1] or 0) == 0

    def _apply_op(self, conn: sqlite3.Connection, op: _WriteOp, post_commit_deletes: list[str]) -> Any:
        p = op.payload
        if op.kind == "flush":
            return True

        if op.kind == "create_session":
            conn.execute(
                "INSERT OR IGNORE INTO sessions (id, name, created_at_ms, source, pinned) VALUES (?, ?, ?, ?, 0)",
                (p["id"], _sanitize_text(p["name"]), p["created_at_ms"], p.get("source", "live")),
            )
            return True

        if op.kind == "clear_session":
            sid = p["session_id"]
            conn.execute("DELETE FROM flows_fts WHERE session_id = ?", (sid,))
            conn.execute("DELETE FROM flows WHERE session_id = ?", (sid,))
            post_commit_deletes.append(sid)
            return True

        if op.kind == "rotate_session":
            old_sid = p["old_session_id"]
            new_sid = p["new_session_id"]
            conn.execute(
                "INSERT OR IGNORE INTO sessions (id, name, created_at_ms, source, pinned) VALUES (?, ?, ?, 'live', 0)",
                (new_sid, _sanitize_text(p["name"]), p["created_at_ms"]),
            )
            conn.execute("DELETE FROM flows_fts WHERE session_id = ?", (old_sid,))
            conn.execute("DELETE FROM flows WHERE session_id = ?", (old_sid,))
            conn.execute("DELETE FROM sessions WHERE id = ?", (old_sid,))
            post_commit_deletes.append(old_sid)
            return True

        if op.kind == "archive_and_start_session":
            old_sid = p["old_session_id"]
            new_sid = p["new_session_id"]
            now_ms = p["now_ms"]
            if self._is_empty_unpinned_session(conn, old_sid):
                self._delete_session_rows(conn, old_sid, post_commit_deletes)
            else:
                conn.execute(
                    "UPDATE sessions SET closed_at_ms = COALESCE(closed_at_ms, ?) WHERE id = ?",
                    (now_ms, old_sid),
                )
            conn.execute(
                "INSERT OR IGNORE INTO sessions (id, name, created_at_ms, source, pinned) VALUES (?, ?, ?, 'live', 0)",
                (new_sid, _sanitize_text(p["name"]), now_ms),
            )
            return True

        if op.kind == "finalize_session_on_shutdown":
            sid = p["session_id"]
            if self._is_empty_unpinned_session(conn, sid):
                self._delete_session_rows(conn, sid, post_commit_deletes)
                return True
            conn.execute(
                "UPDATE sessions SET closed_at_ms = COALESCE(closed_at_ms, ?) WHERE id = ?",
                (p["now_ms"], sid),
            )
            return False

        if op.kind == "update_session":
            sid = p["session_id"]
            exists = conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not exists:
                return False
            if p.get("name") is not None:
                clean_name = _sanitize_text(str(p["name"]).strip())[:120] or "Session"
                conn.execute("UPDATE sessions SET name = ? WHERE id = ?", (clean_name, sid))
            if p.get("pinned") is not None:
                conn.execute("UPDATE sessions SET pinned = ? WHERE id = ?", (1 if p["pinned"] else 0, sid))
            return True

        if op.kind == "delete_session":
            sid = p["session_id"]
            exists = conn.execute("SELECT 1 FROM sessions WHERE id = ?", (sid,)).fetchone()
            if not exists:
                return False
            conn.execute("DELETE FROM flows_fts WHERE session_id = ?", (sid,))
            conn.execute("DELETE FROM flows WHERE session_id = ?", (sid,))
            conn.execute("DELETE FROM sessions WHERE id = ?", (sid,))
            post_commit_deletes.append(sid)
            return True

        if op.kind == "import_har_session":
            sid = p["session_id"]
            now_ms = p["created_at_ms"]
            conn.execute(
                "INSERT INTO sessions (id, name, created_at_ms, closed_at_ms, source, pinned) VALUES (?, ?, ?, ?, 'har_import', 0)",
                (sid, _sanitize_text(p["name"]), now_ms, now_ms),
            )
            count = 0
            for item in p["entries"]:
                flow = item["flow"]
                self._apply_op(conn, _WriteOp(kind="upsert_flow", payload=flow), post_commit_deletes)
                req_b = item.get("req_bytes", b"")
                res_b = item.get("res_bytes", b"")
                if req_b:
                    self._apply_op(
                        conn,
                        _WriteOp(
                            kind="upsert_body",
                            payload={
                                "session_id": sid,
                                "seq_id": flow["seq_id"],
                                "flow_id": flow["id"],
                                "side": "request",
                                "encoding": None,
                                "content_type": flow.get("req_content_type"),
                                "decoded_bytes": req_b,
                                "raw_size_bytes": len(req_b),
                                "is_truncated": False,
                            },
                        ),
                        post_commit_deletes,
                    )
                if res_b:
                    self._apply_op(
                        conn,
                        _WriteOp(
                            kind="upsert_body",
                            payload={
                                "session_id": sid,
                                "seq_id": flow["seq_id"],
                                "flow_id": flow["id"],
                                "side": "response",
                                "encoding": None,
                                "content_type": flow.get("res_content_type"),
                                "decoded_bytes": res_b,
                                "raw_size_bytes": len(res_b),
                                "is_truncated": False,
                            },
                        ),
                        post_commit_deletes,
                    )
                count += 1
            return count

        if op.kind == "prune_storage":
            active_sid = p["active_session_id"]
            max_sessions = p["max_sessions"]
            max_total_bytes = p["max_total_bytes"]
            # Candidate unpinned, non-active sessions oldest first
            rows = conn.execute(
                """
                SELECT s.id,
                       COUNT(f.id) AS flow_count,
                       COALESCE(SUM(f.req_size_bytes + f.res_size_bytes), 0) AS est_bytes
                FROM sessions s
                LEFT JOIN flows f ON f.session_id = s.id
                WHERE s.id != ? AND COALESCE(s.pinned, 0) = 0
                GROUP BY s.id
                ORDER BY s.created_at_ms ASC
                """,
                (active_sid,),
            ).fetchall()

            def _current_disk_bytes() -> int:
                total = 0
                for suffix in ("", "-wal", "-shm"):
                    fp = Path(f"{self.db_path}{suffix}")
                    if fp.exists():
                        try:
                            total += fp.stat().st_size
                        except OSError:
                            pass
                if self.blob_store.blobs_root.exists():
                    for f in self.blob_store.blobs_root.rglob("*"):
                        if f.is_file():
                            try:
                                total += f.stat().st_size
                            except OSError:
                                pass
                return total

            disk_bytes = _current_disk_bytes()
            pruned_count = 0
            freed_est = 0
            non_empty_rows: list[tuple[str, int]] = []
            # Unconditionally drop empty (0-request), unpinned historical sessions so idle sessions never pile up
            for sid, flow_count, est_bytes in rows:
                if int(flow_count or 0) == 0:
                    self._delete_session_rows(conn, sid, post_commit_deletes)
                    pruned_count += 1
                    freed_est += max(int(est_bytes or 0), 4096)
                else:
                    non_empty_rows.append((sid, int(est_bytes or 0)))

            remaining_count = len(non_empty_rows)
            for sid, est_bytes in non_empty_rows:
                need_count_prune = remaining_count > max_sessions
                need_size_prune = (disk_bytes - freed_est) > max_total_bytes
                if not need_count_prune and not need_size_prune:
                    break
                self._delete_session_rows(conn, sid, post_commit_deletes)
                remaining_count -= 1
                pruned_count += 1
                freed_est += max(est_bytes, 4096)
            return {"pruned_sessions": pruned_count, "freed_bytes_estimate": freed_est}

        if op.kind == "upsert_flow":
            req_headers = _sanitize_headers(p.get("req_headers", []))
            res_headers = _sanitize_headers(p.get("res_headers", []))
            tags = p.get("tags") or []
            req_headers_json = json.dumps(req_headers, ensure_ascii=False)
            res_headers_json = json.dumps(res_headers, ensure_ascii=False)
            tags_json = json.dumps(list(dict.fromkeys(_sanitize_text(t) for t in tags if t)), ensure_ascii=False)
            timings_val = p.get("timings")
            timings_json = json.dumps(timings_val, ensure_ascii=False) if isinstance(timings_val, dict) else None
            host_clean = _sanitize_text(p["host"])
            path_clean = _sanitize_text(p["path"])
            url_clean = _sanitize_text(p["url"])

            conn.execute(
                """
                INSERT INTO flows (
                    seq_id, id, session_id, protocol, http_version, method, scheme, host, port,
                    path, url, status_code, reason, state, req_content_type, res_content_type,
                    req_size_bytes, res_size_bytes, started_at_ms, ended_at_ms, duration_ms,
                    req_headers_json, res_headers_json, client_ip, server_ip, tls_version,
                    tls_alpn, tls_error_category, error_message, is_req_streamed, is_res_streamed,
                    event_count, app_name, tags_json, timings_json
                ) VALUES (
                    :seq_id, :id, :session_id, :protocol, :http_version, :method, :scheme, :host, :port,
                    :path, :url, :status_code, :reason, :state, :req_content_type, :res_content_type,
                    :req_size_bytes, :res_size_bytes, :started_at_ms, :ended_at_ms, :duration_ms,
                    :req_headers_json, :res_headers_json, :client_ip, :server_ip, :tls_version,
                    :tls_alpn, :tls_error_category, :error_message, :is_req_streamed, :is_res_streamed,
                    :event_count, :app_name, :tags_json, :timings_json
                )
                ON CONFLICT(id) DO UPDATE SET
                    protocol = excluded.protocol,
                    http_version = excluded.http_version,
                    method = excluded.method,
                    scheme = excluded.scheme,
                    host = excluded.host,
                    port = excluded.port,
                    path = excluded.path,
                    url = excluded.url,
                    status_code = excluded.status_code,
                    reason = excluded.reason,
                    state = excluded.state,
                    req_content_type = COALESCE(excluded.req_content_type, flows.req_content_type),
                    res_content_type = COALESCE(excluded.res_content_type, flows.res_content_type),
                    req_size_bytes = excluded.req_size_bytes,
                    res_size_bytes = excluded.res_size_bytes,
                    ended_at_ms = excluded.ended_at_ms,
                    duration_ms = excluded.duration_ms,
                    req_headers_json = excluded.req_headers_json,
                    res_headers_json = excluded.res_headers_json,
                    server_ip = COALESCE(excluded.server_ip, flows.server_ip),
                    tls_version = COALESCE(excluded.tls_version, flows.tls_version),
                    tls_alpn = COALESCE(excluded.tls_alpn, flows.tls_alpn),
                    tls_error_category = COALESCE(excluded.tls_error_category, flows.tls_error_category),
                    error_message = COALESCE(excluded.error_message, flows.error_message),
                    is_req_streamed = excluded.is_req_streamed,
                    is_res_streamed = excluded.is_res_streamed,
                    event_count = excluded.event_count,
                    app_name = COALESCE(excluded.app_name, flows.app_name),
                    tags_json = excluded.tags_json,
                    timings_json = COALESCE(excluded.timings_json, flows.timings_json)
                """,
                {
                    "seq_id": p["seq_id"],
                    "id": p["id"],
                    "session_id": p["session_id"],
                    "protocol": _sanitize_text(p["protocol"]),
                    "http_version": _sanitize_text(p.get("http_version", "HTTP/1.1")),
                    "method": _sanitize_text(p["method"]),
                    "scheme": _sanitize_text(p["scheme"]),
                    "host": host_clean,
                    "port": p["port"],
                    "path": path_clean,
                    "url": url_clean,
                    "status_code": p.get("status_code"),
                    "reason": _sanitize_opt_text(p.get("reason")),
                    "state": _sanitize_text(p["state"]),
                    "req_content_type": _sanitize_opt_text(p.get("req_content_type")),
                    "res_content_type": _sanitize_opt_text(p.get("res_content_type")),
                    "req_size_bytes": p.get("req_size_bytes", 0),
                    "res_size_bytes": p.get("res_size_bytes", 0),
                    "started_at_ms": p["started_at_ms"],
                    "ended_at_ms": p.get("ended_at_ms"),
                    "duration_ms": p.get("duration_ms"),
                    "req_headers_json": req_headers_json,
                    "res_headers_json": res_headers_json,
                    "client_ip": _sanitize_text(p.get("client_ip", "127.0.0.1")),
                    "server_ip": _sanitize_opt_text(p.get("server_ip")),
                    "tls_version": _sanitize_opt_text(p.get("tls_version")),
                    "tls_alpn": _sanitize_opt_text(p.get("tls_alpn")),
                    "tls_error_category": _sanitize_opt_text(p.get("tls_error_category")),
                    "error_message": _sanitize_opt_text(p.get("error_message")),
                    "is_req_streamed": 1 if p.get("is_req_streamed") else 0,
                    "is_res_streamed": 1 if p.get("is_res_streamed") else 0,
                    "event_count": p.get("event_count", 0),
                    "app_name": _sanitize_opt_text(p.get("app_name")),
                    "tags_json": tags_json,
                    "timings_json": timings_json,
                },
            )
            self._sync_fts_metadata(
                conn,
                seq_id=p["seq_id"],
                session_id=p["session_id"],
                flow_id=p["id"],
                url=url_clean,
                host=host_clean,
                path=path_clean,
                req_headers_text=_headers_to_text(req_headers),
                res_headers_text=_headers_to_text(res_headers),
            )
            return True

        if op.kind == "upsert_body":
            stored = self.blob_store.store(
                session_id=p["session_id"],
                filename_stem=f"{p['flow_id']}_{p['side']}",
                data=p["decoded_bytes"],
                content_type=p["content_type"],
                extract_fts=True,
            )
            conn.execute(
                """
                INSERT INTO flow_bodies (
                    flow_id, side, encoding, content_type, size_bytes, decoded_size_bytes,
                    is_binary, is_truncated, sha256, inline_body, blob_rel_path, preview_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(flow_id, side) DO UPDATE SET
                    encoding = excluded.encoding,
                    content_type = excluded.content_type,
                    size_bytes = excluded.size_bytes,
                    decoded_size_bytes = excluded.decoded_size_bytes,
                    is_binary = excluded.is_binary,
                    is_truncated = excluded.is_truncated,
                    sha256 = excluded.sha256,
                    inline_body = excluded.inline_body,
                    blob_rel_path = excluded.blob_rel_path,
                    preview_text = excluded.preview_text
                """,
                (
                    p["flow_id"],
                    p["side"],
                    _sanitize_opt_text(p["encoding"]),
                    _sanitize_opt_text(p["content_type"]),
                    p["raw_size_bytes"],
                    stored.size_bytes,
                    1 if stored.is_binary else 0,
                    1 if p["is_truncated"] else 0,
                    stored.sha256,
                    stored.inline_body,
                    stored.blob_rel_path,
                    stored.preview_text,
                ),
            )
            # Always sync FTS body (including empty string) to clear stale body tokens on updates
            self._sync_fts_body(conn, seq_id=p["seq_id"], side=p["side"], body_text=stored.fts_text)
            return True

        if op.kind == "insert_event":
            stored = self.blob_store.store(
                session_id=p["session_id"],
                filename_stem=f"{p['flow_id']}_evt_{p['seq']}",
                data=p["payload_bytes"],
                content_type=p["content_type"],
                extract_fts=False,
            )
            reported_size = int(p.get("raw_size_bytes", stored.size_bytes))
            preview_text = p.get("preview_text")
            if preview_text is not None:
                final_preview: str | None = _sanitize_opt_text(preview_text)
            elif (
                p.get("auto_decode_preview", True)
                and p.get("kind") == "ws"
                and stored.is_binary
                and not p.get("is_truncated")
            ):
                auto_decoded = try_auto_decode_ws_frame(p["payload_bytes"])
                final_preview = (
                    _sanitize_opt_text(auto_decoded.text[:PREVIEW_CHAR_LIMIT])
                    if auto_decoded is not None
                    else stored.preview_text
                )
            else:
                final_preview = stored.preview_text
            conn.execute(
                """
                INSERT OR REPLACE INTO flow_events (
                    flow_id, seq, kind, direction, timestamp_ms,
                    sse_event, sse_id, sse_retry, ws_opcode,
                    size_bytes, is_binary, inline_payload, blob_rel_path, preview_text
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    p["flow_id"],
                    p["seq"],
                    p["kind"],
                    p["direction"],
                    p["timestamp_ms"],
                    p["sse_event"],
                    p["sse_id"],
                    p["sse_retry"],
                    p["ws_opcode"],
                    reported_size,
                    1 if (stored.is_binary or p.get("ws_opcode") == "binary") else 0,
                    stored.inline_body,
                    stored.blob_rel_path,
                    final_preview,
                ),
            )
            conn.execute(
                "UPDATE flows SET event_count = MAX(event_count, ?) WHERE id = ?",
                (p["seq"], p["flow_id"]),
            )
            return True

        raise ValueError(f"Unknown write op: {op.kind}")

    def _sync_fts_metadata(
        self,
        conn: sqlite3.Connection,
        *,
        seq_id: int,
        session_id: str,
        flow_id: str,
        url: str,
        host: str,
        path: str,
        req_headers_text: str,
        res_headers_text: str,
    ) -> None:
        existing = conn.execute(
            "SELECT req_body_text, res_body_text FROM flows_fts WHERE rowid = ?",
            (seq_id,),
        ).fetchone()
        req_body_text = existing[0] if existing else ""
        res_body_text = existing[1] if existing else ""
        if existing:
            conn.execute("DELETE FROM flows_fts WHERE rowid = ?", (seq_id,))
        conn.execute(
            """
            INSERT INTO flows_fts (
                rowid, session_id, flow_id, url, host, path,
                req_headers, res_headers, req_body_text, res_body_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq_id, session_id, flow_id, url, host, path, req_headers_text, res_headers_text, req_body_text, res_body_text),
        )

    def _sync_fts_body(self, conn: sqlite3.Connection, *, seq_id: int, side: str, body_text: str) -> None:
        existing = conn.execute(
            """
            SELECT session_id, flow_id, url, host, path, req_headers, res_headers, req_body_text, res_body_text
            FROM flows_fts WHERE rowid = ?
            """,
            (seq_id,),
        ).fetchone()
        if not existing:
            return
        (session_id, flow_id, url, host, path, req_h, res_h, req_b, res_b) = existing
        if side == "request":
            req_b = body_text
        else:
            res_b = body_text
        conn.execute("DELETE FROM flows_fts WHERE rowid = ?", (seq_id,))
        conn.execute(
            """
            INSERT INTO flows_fts (
                rowid, session_id, flow_id, url, host, path,
                req_headers, res_headers, req_body_text, res_body_text
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (seq_id, session_id, flow_id, url, host, path, req_h, res_h, req_b, res_b),
        )
