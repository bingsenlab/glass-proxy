"""Regression tests covering issues confirmed during the full-repo code review."""

from __future__ import annotations

import asyncio
import base64
import gzip
import json
import os
import struct
import sys
from pathlib import Path

import aiohttp
from aiohttp import web
import brotli
from backports import zstd as _zstd
from mitmproxy import http
import pytest

from glass_engine.addon import _decode_single_encoding_bounded, _strip_bodyless_response
from glass_engine.breakpoints import BreakpointManager, PauseIdMismatchError
from glass_engine.composer import execute_composed_request, repeat_existing_flow
from glass_engine.config import normalize_upstream_proxy
from glass_engine.control.ws_hub import WsHub, _safe_json_dumps
from glass_engine.protobuf_codec import (
    _MAX_DECODE_DEPTH,
    _MAX_WIRE_FIELDS,
    ProtoSchemaStore,
    ProtobufWireError,
    parse_proto_source,
    parse_wire_fields,
)
from glass_engine.proxy_recovery import restore_system_proxy_if_dirty
from glass_engine.rewrite_rules import MapRemoteRule, RewriteRuleStore, compute_remote_target_url, url_matches_rule
from glass_engine.script_hooks import DecryptHookStore
from glass_engine import sse_parser as sse_parser_mod
from glass_engine.sse_parser import SSEParser
from glass_engine.ssl_rules import SslRuleStore, wildcard_for_host
from glass_engine.storage import writer as writer_mod
from glass_engine.storage.blob_store import BlobStore
from glass_engine.storage.reader import StorageReader
from glass_engine.storage.writer import StorageWriter


def test_config_ipv6_upstream_proxy_preserves_brackets() -> None:
    assert normalize_upstream_proxy("http://[::1]:6152", local_proxy_port=8888) == "http://[::1]:6152"
    assert normalize_upstream_proxy("http://[fe80::1]:8080", local_proxy_port=8888) == "http://[fe80::1]:8080"
    with pytest.raises(ValueError):
        normalize_upstream_proxy("http://[::1]:8888", local_proxy_port=8888)


def test_blob_store_blocks_sibling_prefix_traversal(tmp_path: Path) -> None:
    blobs_dir = tmp_path / "blobs"
    sibling_dir = tmp_path / "blobs_evil"
    sibling_dir.mkdir(parents=True)
    secret = sibling_dir / "leak.txt"
    secret.write_bytes(b"top-secret")

    store = BlobStore(blobs_dir)
    with pytest.raises(ValueError):
        store._resolve_safe("../blobs_evil/leak.txt")


def test_sse_parser_empty_chunk_noop_and_double_cr() -> None:
    parser = SSEParser()
    # Empty chunk mid-stream (e.g. gzip buffering) must NOT flush prematurely
    assert parser.feed(b"data: part1\n") == []
    assert parser.feed(b"") == []
    events = parser.feed(b"data: part2\n\n")
    assert len(events) == 1
    assert events[0].data == "part1\npart2"

    # Consecutive CRs (`\r\r`) must dispatch the event instead of collapsing into `\r\n` -> `\n`
    parser2 = SSEParser()
    evts2 = parser2.feed(b"data: cr-only\r\r")
    assert len(evts2) == 1
    assert evts2[0].data == "cr-only"


def test_ssl_rules_public_suffix_ips_and_exact_override(tmp_path: Path) -> None:
    assert wildcard_for_host("api.shop.co.uk") == "*.shop.co.uk"
    assert wildcard_for_host("sub.service.com.cn") == "*.service.com.cn"
    assert wildcard_for_host("127.0.0.1") == "127.0.0.1"
    assert wildcard_for_host("localhost") == "localhost"

    store = SslRuleStore(tmp_path / "ssl_rules.json")
    store.replace(
        mode="all",
        include_rules=[],
        exclude_rules=[{"pattern": "*.example.org", "enabled": True}],
    )
    assert not store.should_decrypt("api.example.org")
    assert not store.should_decrypt("cdn.example.org")

    # Enabling a single subdomain must NOT delete the broader wildcard exclude rule
    snap = store.toggle_domain(host="api.example.org", enable=True, wildcard=False)
    assert any(r["pattern"] == "*.example.org" for r in snap["exclude_rules"])
    assert store.should_decrypt("api.example.org")
    assert not store.should_decrypt("cdn.example.org")


@pytest.mark.asyncio
async def test_storage_writer_clears_stale_fts_body_on_empty_update(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    try:
        sid = "sess-fts"
        await writer.create_session(sid, "FTS Test")
        seq = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq,
                "id": "flow-1",
                "session_id": sid,
                "protocol": "https",
                "http_version": "HTTP/1.1",
                "method": "POST",
                "scheme": "https",
                "host": "api.example.com",
                "port": 8443,
                "path": "/v1/items",
                "url": "https://api.example.com:8443/v1/items",
                "status_code": 200,
                "reason": "OK",
                "state": "completed",
                "started_at_ms": 1_000,
                "req_headers": [],
                "res_headers": [],
            }
        )
        writer.enqueue_upsert_body(
            session_id=sid,
            seq_id=seq,
            flow_id="flow-1",
            side="response",
            encoding=None,
            content_type="application/json",
            decoded_bytes=b'{"needle":"unique_token_xyz"}',
            raw_size_bytes=29,
        )
        await writer.flush()

        found = reader.query_flows(session_id=sid, q="unique_token_xyz")
        assert found["total_matched"] == 1
        assert found["items"][0]["port"] == 8443
        assert found["items"][0]["url"] == "https://api.example.com:8443/v1/items"

        # Update body to empty -> stale FTS token must disappear
        writer.enqueue_upsert_body(
            session_id=sid,
            seq_id=seq,
            flow_id="flow-1",
            side="response",
            encoding=None,
            content_type="application/octet-stream",
            decoded_bytes=b"",
            raw_size_bytes=0,
        )
        await writer.flush()
        after = reader.query_flows(session_id=sid, q="unique_token_xyz")
        assert after["total_matched"] == 0
    finally:
        await writer.close()


def test_rewrite_rules_host_boundary_headers_head_and_regex_validation(tmp_path: Path) -> None:
    # Full URL glob must NOT allow host wildcard `*` to cross `/` into path
    assert not url_matches_rule(
        pattern="https://*.trusted.com/api/*",
        is_regex=False,
        methods=[],
        method="GET",
        url="https://evil.com/x.trusted.com/api/secret",
        host="evil.com",
        path="/x.trusted.com/api/secret",
    )
    assert url_matches_rule(
        pattern="https://*.trusted.com/api/*",
        is_regex=False,
        methods=[],
        method="GET",
        url="https://sub.trusted.com/api/users",
        host="sub.trusted.com",
        path="/api/users",
    )

    # preserve_path=False must not leak original query params
    mr = MapRemoteRule(
        id="mr-q",
        name="Exact",
        url_pattern="api.prod.com/*",
        target_url="http://127.0.0.1:9000/fixed",
        preserve_path=False,
    )
    assert compute_remote_target_url(mr, "https://api.prod.com/a?secret=123") == "http://127.0.0.1:9000/fixed"

    store = RewriteRuleStore(tmp_path / "rewrite.json")
    # Invalid regex must fail with ValueError
    with pytest.raises(ValueError):
        store.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[{"url_pattern": "[unclosed", "is_regex": True}],
            map_remote_rules=[],
        )

    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[
            {
                "id": "dup-hdr",
                "name": "Cookies",
                "url_pattern": "example.com/login",
                "status_code": 200,
                "headers": [["Set-Cookie", "a=1"], ["Set-Cookie", "b=2"]],
                "body_text": "hello",
            }
        ],
        map_remote_rules=[],
    )
    rule = store.match_map_local(method="HEAD", url="https://example.com/login", host="example.com", path="/login")
    assert rule is not None
    status, body, hdrs = store.build_map_local_response(rule, request_method="HEAD")
    assert status == 200
    assert body == b""  # HEAD response must carry empty body
    assert [v for k, v in hdrs if k == "Set-Cookie"] == ["a=1", "b=2"]


@pytest.mark.asyncio
async def test_breakpoint_pause_id_and_pre_pop_validation(tmp_path: Path) -> None:
    mgr = BreakpointManager(tmp_path / "bp.json")
    mgr.replace(
        enabled=True,
        rules=[{"id": "bp1", "url_pattern": "example.com/*", "break_request": True, "break_response": True}],
    )
    rule = mgr.match_rule(phase="request", method="GET", url="https://example.com/a", host="example.com", path="/a")
    assert rule is not None

    entry = mgr.register_paused(
        flow_id="flow-bp",
        seq_id=1,
        phase="request",
        rule=rule,
        method="GET",
        url="https://example.com/a",
        host="example.com",
        path="/a",
        status_code=None,
        reason=None,
        headers=[],
        body_text="",
        body_is_binary=False,
        body_base64=None,
        content_type=None,
    )

    # Wrong pause_id must raise PauseIdMismatchError and keep entry paused
    with pytest.raises(PauseIdMismatchError):
        mgr.resolve("flow-bp", action="resume", pause_id="wrong-id")
    assert mgr.get_paused("flow-bp") is not None

    # Invalid URL modification must raise ValueError BEFORE popping
    with pytest.raises(ValueError):
        mgr.resolve("flow-bp", action="resume", modifications={"url": "not-a-valid-url"}, pause_id=entry.pause_id)
    assert mgr.get_paused("flow-bp") is not None

    # Valid resolve succeeds
    resolved = mgr.resolve(
        "flow-bp",
        action="resume",
        modifications={"url": "https://example.com/b"},
        pause_id=entry.pause_id,
    )
    assert resolved is not None and resolved["pause_id"] == entry.pause_id
    assert entry.event.is_set()


def test_protobuf_hardening_varint_oneof_depth_and_grpc_web_text(tmp_path: Path) -> None:
    # 10th varint byte > 0x01 must raise ProtobufWireError
    bad_varint = bytes([0x08] + [0x80] * 9 + [0x02])
    with pytest.raises(ProtobufWireError):
        parse_wire_fields(bad_varint)

    # Malformed .proto must raise ValueError (never IndexError)
    with pytest.raises(ValueError):
        parse_proto_source("message Broken { string")

    store = ProtoSchemaStore(tmp_path / "protos")
    store.add_schema(
        name="oneof_rec.proto",
        content="""
        syntax = "proto3";
        package demo;
        message Node {
          Node child = 1;
          oneof payload {
            string text = 2;
            int32 code = 3;
          }
        }
        """,
    )

    # Oneof exclusivity: setting code (field 3) after text (field 2) clears text
    wire = b"\x12\x02hi\x18\x2a"  # field 2 = "hi", field 3 = 42
    res = store.decode_payload(wire, message_type="demo.Node")
    assert res["ok"]
    assert res["decoded"] == {"code": 42}

    # Deeply nested self-referential message must cap cleanly at _MAX_DECODE_DEPTH instead of hitting RecursionError
    def _enc_varint(v: int) -> bytes:
        out = bytearray()
        while True:
            b = v & 0x7F
            v >>= 7
            if v:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    nested = b"\x18\x01"
    for _ in range(_MAX_DECODE_DEPTH + 4):
        nested = b"\x0a" + _enc_varint(len(nested)) + nested
    res_deep = store.decode_payload(nested, message_type="demo.Node")
    assert res_deep["ok"]
    cur = res_deep["decoded"]
    for _ in range(_MAX_DECODE_DEPTH):
        assert isinstance(cur, dict) and "child" in cur
        cur = cur["child"]
    assert isinstance(cur, dict) and cur.get("_truncated_depth") == _MAX_DECODE_DEPTH

    # Multi-block padded base64 gRPC-Web-Text (frame + trailer)
    frame_bin = b"\x00" + struct.pack(">I", len(wire)) + wire
    trailer_bin = b"\x80" + struct.pack(">I", len(b"grpc-status: 0\r\n")) + b"grpc-status: 0\r\n"
    web_text = base64.b64encode(frame_bin) + base64.b64encode(trailer_bin)
    res_grpc = store.decode_payload(
        web_text,
        content_type="application/grpc-web-text+proto",
        message_type="demo.Node",
    )
    assert res_grpc["ok"] and res_grpc["is_grpc"]
    assert res_grpc["trailers"].get("grpc-status") == "0"


@pytest.mark.asyncio
async def test_decrypt_hook_strict_binary_hex_and_validation(tmp_path: Path) -> None:
    store = DecryptHookStore(tmp_path / "hooks.json")
    with pytest.raises(ValueError):
        store.replace(enabled=True, hooks=[{"url_pattern": "", "code": "def decrypt(ctx): return 1"}])

    # Non-UTF8 bytes without NUL byte must return lossless hex (not corrupted U+FFFD text)
    res = await store.run_code(
        code="def decrypt(ctx):\n    return b'\\xff\\xfe\\x81'",
        ctx_payload={"body_base64": ""},
        timeout_ms=2000,
    )
    assert res["ok"] and res["format"] == "hex" and res["output"] == "fffe81"


def test_proxy_recovery_respects_live_different_owner_pid(tmp_path: Path) -> None:
    state_path = tmp_path / "proxy_guard_state.json"
    state_path.write_text(
        json.dumps(
            {
                "ownerPid": os.getpid(),  # Currently alive PID
                "active": True,
                "proxyHost": "127.0.0.1",
                "proxyPort": 8888,
                "updatedAtMs": 1,
                "backup": {"platform": "macos", "services": []},
            }
        ),
        encoding="utf-8",
    )
    # A stale sidecar expecting a different parent PID must NOT restore or delete our live state file
    assert not restore_system_proxy_if_dirty(state_path, expected_owner_pid=os.getpid() + 99999)
    assert state_path.exists()


# ---------------------------------------------------------------------------
# Round 2 regression tests
# ---------------------------------------------------------------------------


def test_bounded_decompression_multi_member_gzip_brotli_and_zstd() -> None:
    # Multi-member gzip must decode ALL members, not stop after member 1
    multi_gz = gzip.compress(b"first-") + gzip.compress(b"second")
    decoded, truncated = _decode_single_encoding_bounded(multi_gz, "gzip", max_bytes=1024)
    assert decoded == b"first-second"
    assert truncated is False

    # Highly compressible payloads must stay strictly within max_bytes without full allocation
    big_plain = b"A" * 500_000
    cap = 16_384
    for enc, comp in (
        ("gzip", gzip.compress(big_plain)),
        ("br", brotli.compress(big_plain)),
        ("zstd", _zstd.compress(big_plain)),
    ):
        out, is_trunc = _decode_single_encoding_bounded(comp, enc, max_bytes=cap)
        assert is_trunc is True
        assert len(out) <= cap
        assert out == b"A" * len(out)


def test_rewrite_rules_default_port_and_head_204_gzip_stripping(tmp_path: Path) -> None:
    # Full URL rule omitting port must match only default port (443 for https, 80 for http)
    assert url_matches_rule(
        pattern="https://example.com/a",
        is_regex=False,
        methods=[],
        method="GET",
        url="https://example.com/a",
        host="example.com",
        path="/a",
    )
    assert not url_matches_rule(
        pattern="https://example.com/a",
        is_regex=False,
        methods=[],
        method="GET",
        url="https://example.com:8443/a",
        host="example.com",
        path="/a",
    )
    assert url_matches_rule(
        pattern="https://example.com:*/a",
        is_regex=False,
        methods=[],
        method="GET",
        url="https://example.com:8443/a",
        host="example.com",
        path="/a",
    )

    # Map Local HEAD/204 with Content-Encoding: gzip must produce 0 raw_content bytes after Response.make
    store = RewriteRuleStore(tmp_path / "rewrite_r2.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[
            {
                "id": "ml-gz-head",
                "name": "Gzipped Resource",
                "url_pattern": "example.com/res",
                "status_code": 200,
                "headers": [["Content-Encoding", "gzip"]],
                "body_text": "hello",
            },
            {
                "id": "ml-gz-204",
                "name": "Gzipped 204",
                "url_pattern": "example.com/empty",
                "status_code": 204,
                "headers": [["Content-Encoding", "gzip"]],
                "body_text": "ignored",
            },
            {
                "id": "ml-missing-file",
                "name": "Missing File",
                "url_pattern": "example.com/missing",
                "status_code": 200,
                "source_type": "file",
                "file_path": str(tmp_path / "does-not-exist.json"),
            },
        ],
        map_remote_rules=[],
    )

    r_head = store.match_map_local(method="HEAD", url="https://example.com/res", host="example.com", path="/res")
    assert r_head is not None
    status, body, hdrs = store.build_map_local_response(r_head, request_method="HEAD", keep_head_body_for_encoding=True)
    resp = http.Response.make(
        status,
        body,
        http.Headers([(k.encode("latin-1"), v.encode("latin-1")) for k, v in hdrs]),
    )
    _strip_bodyless_response(resp, request_method="HEAD")
    assert resp.raw_content == b""
    # Content-Length reflects the encoded GET length (> 0) for HEAD
    assert int(resp.headers.get("Content-Length", "0")) > 0

    r_204 = store.match_map_local(method="GET", url="https://example.com/empty", host="example.com", path="/empty")
    assert r_204 is not None
    status2, body2, hdrs2 = store.build_map_local_response(r_204, request_method="GET")
    resp2 = http.Response.make(
        status2,
        body2,
        http.Headers([(k.encode("latin-1"), v.encode("latin-1")) for k, v in hdrs2]),
    )
    _strip_bodyless_response(resp2, request_method="GET")
    assert resp2.raw_content == b""
    assert "content-length" not in {k.lower() for k in resp2.headers.keys()}

    r_miss = store.match_map_local(method="HEAD", url="https://example.com/missing", host="example.com", path="/missing")
    assert r_miss is not None
    status3, body3, _ = store.build_map_local_response(r_miss, request_method="HEAD")
    assert status3 == 502
    assert body3 == b""


def test_protobuf_round2_resilient_load_hex_octal_merge_oneof_compressed_trailer_group_and_packed_cap(
    tmp_path: Path,
) -> None:
    protos_dir = tmp_path / "protos"
    protos_dir.mkdir(parents=True)
    # Write a legacy broken schema alongside a valid schema on disk
    (protos_dir / "index.json").write_text(
        json.dumps(
            {
                "schemas": [
                    {
                        "id": "broken-1",
                        "name": "legacy_broken.proto",
                        "filename": "legacy_broken.proto",
                        "content": "syntax = \"proto3\"; message Unclosed { string x = 1;",
                    },
                    {
                        "id": "good-1",
                        "name": "good.proto",
                        "filename": "good.proto",
                        "content": """
                        syntax = "proto3";
                        package r2;
                        message Inner {
                          oneof choice {
                            int32 a = 1;
                            int32 b = 2;
                          }
                          map<string, InnerVal> kv = 3;
                        }
                        message InnerVal {
                          int32 x = 1;
                          int32 y = 2;
                        }
                        message Outer {
                          Inner c = 010;
                          int32 hex_field = 0x10;
                          repeated fixed32 nums = 20;
                        }
                        """,
                    },
                ],
                "mappings": [],
            }
        ),
        encoding="utf-8",
    )

    # Startup MUST succeed despite broken legacy schema
    store = ProtoSchemaStore(protos_dir)
    snap = store.snapshot()
    broken_entry = next(s for s in snap["schemas"] if s["id"] == "broken-1")
    assert broken_entry.get("parse_error")
    assert "r2.Outer" in snap["all_messages"]

    # Hex (0x10 = 16) and octal (010 = 8) field numbers + merged nested message clearing oneof & replacing map key
    def _v(n: int) -> bytes:
        out = bytearray()
        while True:
            b = n & 0x7F
            n >>= 7
            if n:
                out.append(b | 0x80)
            else:
                out.append(b)
                return bytes(out)

    def _ld(fnum: int, payload: bytes) -> bytes:
        return _v((fnum << 3) | 2) + _v(len(payload)) + payload

    # First Inner chunk: a=1, kv["k"]={x: 10}
    kv1 = _ld(1, b"k") + _ld(2, b"\x08\x0a")
    inner1 = b"\x08\x01" + _ld(3, kv1)
    # Second Inner chunk: b=2 (must clear a!), kv["k"]={y: 20} (must replace kv["k"], NOT merge x:10!)
    kv2 = _ld(1, b"k") + _ld(2, b"\x10\x14")
    inner2 = b"\x10\x02" + _ld(3, kv2)
    # Unknown proto2 group on field 99: start-group (99<<3 | 3), varint field 1=7, end-group (99<<3 | 4)
    unk_group = _v((99 << 3) | 3) + b"\x08\x07" + _v((99 << 3) | 4)
    outer_wire = _ld(8, inner1) + _ld(8, inner2) + _v((16 << 3) | 0) + _v(99) + unk_group

    res = store.decode_payload(outer_wire, message_type="r2.Outer")
    assert res["ok"] is True
    assert res["decoded"]["hex_field"] == 99
    assert res["decoded"]["c"] == {"b": 2, "kv": {"k": {"y": 20}}}
    # Must serialize cleanly to JSON without TypeError on unknown group bytes
    assert json.loads(res["formatted_json"])["_unknown_99"]["_group_hex"]

    # Multi-member gzip gRPC frame + compressed gRPC-Web trailer (0x81)
    gz_msg = gzip.compress(outer_wire[: len(outer_wire) // 2]) + gzip.compress(outer_wire[len(outer_wire) // 2 :])
    gz_trailer = gzip.compress(b"grpc-status: 13\r\ngrpc-message: boom\r\n")
    grpc_web_bin = (
        b"\x01" + struct.pack(">I", len(gz_msg)) + gz_msg
        + b"\x81" + struct.pack(">I", len(gz_trailer)) + gz_trailer
    )
    res_web = store.decode_payload(
        grpc_web_bin,
        content_type="application/grpc-web+proto",
        message_type="r2.Outer",
        grpc_encoding="gzip",
    )
    assert res_web["ok"] is True
    assert res_web["trailers"].get("grpc-status") == "13"
    assert res_web["trailers"].get("grpc-message") == "boom"

    # Packed fixed32 element cap across multiple segments (> _MAX_WIRE_FIELDS)
    half_count = (_MAX_WIRE_FIELDS // 2) + 10
    packed_seg = _ld(20, b"\x01\x00\x00\x00" * half_count)
    res_over = store.decode_payload(packed_seg + packed_seg, message_type="r2.Outer")
    assert res_over["ok"] is False
    assert "exceeds limit" in (res_over["error"] or "")


def test_breakpoints_round2_invalid_port_truncated_body_and_resume_all_ids(tmp_path: Path) -> None:
    mgr = BreakpointManager(tmp_path / "bp_r2.json")
    mgr.replace(
        enabled=True,
        rules=[{"id": "bp1", "url_pattern": "example.com/*", "break_request": True, "break_response": True}],
    )
    rule = mgr.match_rule(phase="request", method="POST", url="https://example.com/a", host="example.com", path="/a")
    assert rule is not None

    entry = mgr.register_paused(
        flow_id="flow-r2-bp",
        seq_id=1,
        phase="request",
        rule=rule,
        method="POST",
        url="https://example.com/a",
        host="example.com",
        path="/a",
        status_code=None,
        reason=None,
        headers=[],
        body_text="preview",
        body_is_binary=False,
        body_base64=None,
        content_type="text/plain",
        body_is_truncated=True,
    )

    # Invalid port must be rejected BEFORE popping
    with pytest.raises(ValueError):
        mgr.resolve("flow-r2-bp", action="resume", modifications={"url": "https://example.com:99999/a"}, pause_id=entry.pause_id)
    assert mgr.get_paused("flow-r2-bp") is not None

    # Truncated body must reject body_text modifications BEFORE popping
    with pytest.raises(ValueError):
        mgr.resolve("flow-r2-bp", action="resume", modifications={"body_text": "overwrite"}, pause_id=entry.pause_id)
    assert mgr.get_paused("flow-r2-bp") is not None

    # resume_all returns exact paused summary list containing pause_id
    resumed = mgr.resume_all(action="resume")
    assert [item["pause_id"] for item in resumed] == [entry.pause_id]
    assert entry.event.is_set()


def test_sse_parser_round2_utf8_byte_budget_and_empty_data_lines(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sse_parser_mod, "MAX_SSE_EVENT_BYTES", 8)
    parser = SSEParser()
    # 4 bytes ("1234") + 1 ("\n") + 3 ("567") = 8 bytes exact; subsequent data lines & empty lines must not exceed 8 bytes
    evts = parser.feed(b"data: 1234\ndata: 56789\ndata:\ndata:\n\n")
    assert len(evts) == 1
    assert len(evts[0].data.encode("utf-8")) <= 8
    assert evts[0].data == "1234\n567"

    # Repeated empty data lines must stop at byte budget too
    monkeypatch.setattr(sse_parser_mod, "MAX_SSE_EVENT_BYTES", 4)
    parser2 = SSEParser()
    evts2 = parser2.feed(b"data:\n" * 20 + b"\n")
    assert len(evts2) == 1
    assert len(evts2[0].data.encode("utf-8")) <= 4


def test_ssl_rules_round2_ipv6_exact_and_port_toggle(tmp_path: Path) -> None:
    store = SslRuleStore(tmp_path / "ssl_r2.json")
    store.replace(
        mode="allowlist",
        include_rules=[{"pattern": "::1", "enabled": True}],
        exclude_rules=[{"pattern": "[::1]:8443", "enabled": True}],
    )
    # [::1]:8443 is an exact rule (not a wildcard), so it beats broader ::1 include
    assert store.should_decrypt("::1", 443) is True
    assert store.should_decrypt("::1", 8443) is False

    # all mode with wildcard exclude on port 8443: toggling port=8443 must add exact :8443 include
    store.replace(
        mode="all",
        include_rules=[],
        exclude_rules=[{"pattern": "*.example.org:8443", "enabled": True}],
    )
    assert store.should_decrypt("api.example.org", 8443) is False
    store.toggle_domain(host="api.example.org", enable=True, wildcard=False, port=8443)
    assert store.should_decrypt("api.example.org", 8443) is True
    assert store.should_decrypt("other.example.org", 8443) is False


@pytest.mark.asyncio
async def test_storage_round2_atomic_rotate_blob_cleanup_event_budget_and_curl_guard(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db_path = tmp_path / "glass_r2.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    try:
        sid1 = "sess-1"
        await writer.create_session(sid1, "S1")
        seq = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq,
                "id": "flow-ev",
                "session_id": sid1,
                "protocol": "ws",
                "http_version": "HTTP/1.1",
                "method": "POST",
                "scheme": "https",
                "host": "ws.example.com",
                "port": 443,
                "path": "/stream",
                "url": "https://ws.example.com/stream",
                "status_code": 200,
                "reason": "OK",
                "state": "completed",
                "started_at_ms": 1_000,
                "req_headers": [],
                "res_headers": [],
            }
        )
        # Truncated request body must cause export_curl to raise ValueError
        writer.enqueue_upsert_body(
            session_id=sid1,
            seq_id=seq,
            flow_id="flow-ev",
            side="request",
            encoding=None,
            content_type="text/plain",
            decoded_bytes=b"partial",
            raw_size_bytes=5_000_000,
            is_truncated=True,
        )
        # 20 KiB inline text event (> 4 KiB old preview cutoff, <= 64 KiB new inline cutoff)
        writer_big = StorageWriter(tmp_path / "glass_ev2.db", BlobStore(tmp_path / "blobs2"))
        reader_big = StorageReader(tmp_path / "glass_ev2.db", BlobStore(tmp_path / "blobs2"))
        try:
            await writer_big.create_session("s-big", "Big")
            sbig = writer_big.alloc_seq_id()
            writer_big.enqueue_upsert_flow(
                {
                    "seq_id": sbig,
                    "id": "f-big",
                    "session_id": "s-big",
                    "protocol": "ws",
                    "http_version": "HTTP/1.1",
                    "method": "GET",
                    "scheme": "wss",
                    "host": "ws.example.com",
                    "port": 443,
                    "path": "/ws",
                    "url": "wss://ws.example.com/ws",
                    "status_code": 101,
                    "reason": "Switching Protocols",
                    "state": "completed",
                    "started_at_ms": 1000,
                    "req_headers": [],
                    "res_headers": [],
                }
            )
            payload_20k = ("Z" * 20_000).encode("utf-8")
            writer_big.enqueue_insert_event(
                session_id="s-big",
                flow_id="f-big",
                seq=1,
                kind="ws",
                direction="in",
                timestamp_ms=1001,
                payload_bytes=payload_20k,
            )
            await writer_big.flush()
            evts = reader_big.get_flow_events(flow_id="f-big")
            assert len(evts) == 1
            assert len(evts[0]["payload_text"]) == 20_000
            assert evts[0]["is_blob"] is False
            assert evts[0]["is_preview"] is False
            assert evts[0]["is_truncated"] is False
        finally:
            await writer_big.close()

        # Enqueue an event bigger than writer's tiny 4 KiB queue budget -> preserves size_bytes and sets is_truncated
        monkeypatch.setattr(writer_mod, "MAX_PENDING_QUEUE_BYTES", 4096)
        writer.enqueue_insert_event(
            session_id=sid1,
            flow_id="flow-ev",
            seq=1,
            kind="ws",
            direction="in",
            timestamp_ms=1002,
            payload_bytes=b"X" * 10_000,
        )
        await writer.flush()

        with pytest.raises(ValueError, match="truncated"):
            reader.export_curl("flow-ev")

        evts_capped = reader.get_flow_events(flow_id="flow-ev")
        assert len(evts_capped) == 1
        assert evts_capped[0]["size_bytes"] == 10_000
        assert evts_capped[0]["is_truncated"] is True

        # Post-commit blob delete raising MUST NOT hang rotate_session future
        def _boom_delete(_sid: str) -> None:
            raise OSError("disk busy")

        monkeypatch.setattr(blobs, "delete_session", _boom_delete)
        await asyncio.wait_for(writer.rotate_session(sid1, "sess-2", "S2"), timeout=3.0)
        assert reader.query_flows(session_id=sid1)["total_matched"] == 0
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_ws_hub_surrogate_safe_json_and_composer_redirect_loop_head_303_and_repeat_guards(
    tmp_path: Path,
) -> None:
    # Surrogate characters in flow paths must serialize safely to valid UTF-8 JSON for WebSocket
    dumped = _safe_json_dumps({"path": "/bad/\udcff/seg"})
    dumped.encode("utf-8")  # Must not raise UnicodeEncodeError

    # Local upstream for redirect loop, HEAD -> 303, and gzip echo
    seen_methods: list[str] = []
    seen_ce: list[str | None] = []

    async def handle_loop(request: web.Request) -> web.Response:
        raise web.HTTPSeeOther(location="/loop")

    async def handle_head303(request: web.Request) -> web.Response:
        seen_methods.append(request.method)
        raise web.HTTPSeeOther(location="/final")

    async def handle_final(request: web.Request) -> web.Response:
        seen_methods.append(request.method)
        return web.Response(text="final-ok")

    async def handle_gz_echo(request: web.Request) -> web.Response:
        seen_ce.append(request.headers.get("Content-Encoding"))
        raw = await request.read()
        return web.Response(body=raw)

    app = web.Application()
    app.router.add_get("/loop", handle_loop)
    app.router.add_route("*", "/head303", handle_head303)
    app.router.add_route("*", "/final", handle_final)
    app.router.add_post("/gz", handle_gz_echo)

    runner = web.AppRunner(app)
    await runner.setup()
    site = web.TCPSite(runner, "127.0.0.1", 0)
    await site.start()
    port = int(site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    db_path = tmp_path / "comp.db"
    blobs = BlobStore(tmp_path / "comp_blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    ws_hub = WsHub(session_token="t", get_state=lambda: {})
    try:
        sid = "s-comp"
        await writer.create_session(sid, "Comp")

        # 1. Redirect loop must report an error instead of status_code=303, error=None
        res_loop = await execute_composed_request(
            session_id=sid,
            writer=writer,
            ws_hub=ws_hub,
            method="GET",
            url=f"http://127.0.0.1:{port}/loop",
            headers=[],
            follow_redirects=True,
        )
        assert res_loop["error"] is not None
        assert "redirects" in res_loop["error"].lower()

        # 2. HEAD -> 303 must preserve HEAD method
        res_head = await execute_composed_request(
            session_id=sid,
            writer=writer,
            ws_hub=ws_hub,
            method="HEAD",
            url=f"http://127.0.0.1:{port}/head303",
            headers=[],
            follow_redirects=True,
        )
        assert res_head["error"] is None
        assert res_head["status_code"] == 200
        assert seen_methods == ["HEAD", "HEAD"]

        # 3. Composer verbatim gzip payload -> Repeat must preserve Content-Encoding: gzip
        gz_payload = gzip.compress(b"hello-gz")
        res_gz = await execute_composed_request(
            session_id=sid,
            writer=writer,
            ws_hub=ws_hub,
            method="POST",
            url=f"http://127.0.0.1:{port}/gz",
            headers=[["Content-Encoding", "gzip"]],
            body_base64=base64.b64encode(gz_payload).decode("ascii"),
        )
        assert res_gz["error"] is None
        res_rep = await repeat_existing_flow(
            flow_id=res_gz["flow_id"],
            session_id=sid,
            reader=reader,
            writer=writer,
            ws_hub=ws_hub,
        )
        assert res_rep["error"] is None
        assert seen_ce == ["gzip", "gzip"]

        # 4. Repeat must refuse a flow whose req_size_bytes > 0 has no stored body yet (e.g. paused)
        seq_missing = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq_missing,
                "id": "flow-no-body",
                "session_id": sid,
                "protocol": "http",
                "http_version": "HTTP/1.1",
                "method": "POST",
                "scheme": "http",
                "host": "127.0.0.1",
                "port": port,
                "path": "/gz",
                "url": f"http://127.0.0.1:{port}/gz",
                "status_code": None,
                "reason": None,
                "state": "paused",
                "req_size_bytes": 128,
                "started_at_ms": 1000,
                "req_headers": [],
                "res_headers": [],
            }
        )
        await writer.flush()
        with pytest.raises(ValueError, match="not been captured"):
            await repeat_existing_flow(
                flow_id="flow-no-body",
                session_id=sid,
                reader=reader,
                writer=writer,
                ws_hub=ws_hub,
            )
    finally:
        await writer.close()
        await runner.cleanup()


@pytest.mark.asyncio
async def test_e2e_large_uploads_fixed_and_chunked_zero_bytes_to_original_upstream(tmp_path: Path) -> None:
    """Uploads >5 MiB (both Content-Length and chunked) matching Map Local, Map Remote, or
    Request Breakpoint must NEVER leak any bytes to the original upstream."""
    orig_bytes_received = 0
    alt_bytes_received = 0

    async def handle_orig(request: web.Request) -> web.Response:
        nonlocal orig_bytes_received
        while True:
            chunk = await request.content.read(65536)
            if not chunk:
                break
            orig_bytes_received += len(chunk)
        return web.json_response({"upstream": "original", "received": orig_bytes_received})

    async def handle_alt(request: web.Request) -> web.Response:
        nonlocal alt_bytes_received
        got = 0
        while True:
            chunk = await request.content.read(65536)
            if not chunk:
                break
            got += len(chunk)
        alt_bytes_received += got
        return web.json_response({"upstream": "alt", "received": got})

    orig_app = web.Application(client_max_size=16 * 1024 * 1024)
    orig_app.router.add_post("/{tail:.*}", handle_orig)
    orig_runner = web.AppRunner(orig_app)
    await orig_runner.setup()
    orig_site = web.TCPSite(orig_runner, "127.0.0.1", 0)
    await orig_site.start()
    orig_port = int(orig_site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    alt_app = web.Application(client_max_size=16 * 1024 * 1024)
    alt_app.router.add_post("/{tail:.*}", handle_alt)
    alt_runner = web.AppRunner(alt_app)
    await alt_runner.setup()
    alt_site = web.TCPSite(alt_runner, "127.0.0.1", 0)
    await alt_site.start()
    alt_port = int(alt_site._server.sockets[0].getsockname()[1])  # type: ignore[union-attr]

    token = "r2-large-upload-token-0123456"
    proc = await asyncio.create_subprocess_exec(
        sys.executable,
        "-m",
        "glass_engine",
        stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
    )
    assert proc.stdin is not None and proc.stdout is not None

    payload_6m = b"L" * (6 * 1024 * 1024)

    async def _chunked_6m():
        step = 256 * 1024
        for off in range(0, len(payload_6m), step):
            yield payload_6m[off : off + step]

    try:
        handshake = {
            "protocol_version": 1,
            "session_token": token,
            "data_dir": str(tmp_path / "data"),
            "certs_dir": str(tmp_path / "certs"),
            "proxy_host": "127.0.0.1",
            "proxy_port": 0,
        }
        proc.stdin.write((json.dumps(handshake) + "\n").encode("utf-8"))
        await proc.stdin.drain()
        ready = json.loads((await asyncio.wait_for(proc.stdout.readline(), timeout=15.0)).decode("utf-8"))
        assert ready["event"] == "ready"

        ctrl = f"http://127.0.0.1:{ready['control_port']}/api/v1"
        ws_url = f"ws://127.0.0.1:{ready['control_port']}/api/v1/ws"
        proxy_url = f"http://127.0.0.1:{ready['proxy_port']}"
        headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}

        async with aiohttp.ClientSession() as client:
            # Strict boolean check on /compose
            async with client.post(
                f"{ctrl}/compose",
                headers=headers,
                json={"method": "GET", "url": f"http://127.0.0.1:{alt_port}/x", "insecure_ssl": "false"},
            ) as resp:
                assert resp.status == 400

            # Configure Map Local + Map Remote targeting orig_port paths
            async with client.put(
                f"{ctrl}/rewrite-rules",
                headers=headers,
                json={
                    "map_local_enabled": True,
                    "map_remote_enabled": True,
                    "map_local_rules": [
                        {
                            "id": "ml-big",
                            "name": "Local Big",
                            "url_pattern": f"127.0.0.1/big-local*",
                            "status_code": 200,
                            "content_type": "application/json",
                            "body_text": '{"mapped":"local"}',
                        }
                    ],
                    "map_remote_rules": [
                        {
                            "id": "mr-big",
                            "name": "Remote Big",
                            "url_pattern": f"127.0.0.1/big-remote*",
                            "target_url": f"http://127.0.0.1:{alt_port}/landed",
                            "preserve_path": False,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            # 1. Fixed 6 MiB + Chunked 6 MiB -> Map Local (0 bytes to original upstream)
            async with client.post(
                f"http://127.0.0.1:{orig_port}/big-local-fixed",
                data=payload_6m,
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200
                assert await resp.json() == {"mapped": "local"}

            async with client.post(
                f"http://127.0.0.1:{orig_port}/big-local-chunked",
                data=_chunked_6m(),
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200
                assert await resp.json() == {"mapped": "local"}

            # 2. Fixed 6 MiB + Chunked 6 MiB -> Map Remote (0 bytes to original upstream, 12 MiB to alt)
            async with client.post(
                f"http://127.0.0.1:{orig_port}/big-remote-fixed",
                data=payload_6m,
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data == {"upstream": "alt", "received": len(payload_6m)}

            async with client.post(
                f"http://127.0.0.1:{orig_port}/big-remote-chunked",
                data=_chunked_6m(),
                proxy=proxy_url,
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert data == {"upstream": "alt", "received": len(payload_6m)}

            assert alt_bytes_received == 2 * len(payload_6m)

            # 3. Fixed 6 MiB + Chunked 6 MiB -> Request Breakpoint Abort (0 bytes to original upstream)
            async with client.put(
                f"{ctrl}/breakpoints",
                headers=headers,
                json={
                    "enabled": True,
                    "rules": [
                        {
                            "id": "bp-big",
                            "name": "BP Big",
                            "url_pattern": "127.0.0.1/big-bp*",
                            "break_request": True,
                            "break_response": False,
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            async with client.ws_connect(ws_url, headers={"Origin": "http://localhost:1420"}) as ws:
                await ws.send_json({"type": "auth", "token": token})
                assert (await ws.receive_json())["type"] == "auth_ok"

                async def _next_paused() -> dict:
                    while True:
                        msg = await asyncio.wait_for(ws.receive_json(), timeout=10.0)
                        if msg.get("type") == "breakpoint.paused":
                            return msg["item"]

                for suffix, body_arg in (("fixed", payload_6m), ("chunked", _chunked_6m())):
                    task = asyncio.create_task(
                        client.post(
                            f"http://127.0.0.1:{orig_port}/big-bp-{suffix}",
                            data=body_arg,
                            proxy=proxy_url,
                            timeout=aiohttp.ClientTimeout(total=15),
                        )
                    )
                    paused = await _next_paused()
                    assert paused["phase"] == "request"
                    async with client.post(
                        f"{ctrl}/breakpoints/paused/{paused['flow_id']}/resolve",
                        headers=headers,
                        json={"action": "abort", "pause_id": paused["pause_id"]},
                    ) as r:
                        assert r.status == 200
                    with pytest.raises(aiohttp.ClientError):
                        async with await task:
                            pass

            assert orig_bytes_received == 0

        proc.stdin.close()
        assert await asyncio.wait_for(proc.wait(), timeout=5.0) == 0
    finally:
        await orig_runner.cleanup()
        await alt_runner.cleanup()
        if proc.returncode is None:
            proc.kill()
            await proc.wait()
