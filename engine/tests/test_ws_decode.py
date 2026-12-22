"""Tests for WebSocket binary frame auto-decompression, event payload views, and redaction safety."""

from __future__ import annotations

import gzip
import json
import random
import re
import zlib
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import brotli
import pytest

from glass_engine.addon import GlassAddon
from glass_engine.config import EngineConfig, PREVIEW_CHAR_LIMIT
from glass_engine.control.server import ControlServer
from glass_engine.control.ws_hub import WsHub
from glass_engine.protobuf_codec import ProtoSchemaStore
from glass_engine.redaction import (
    redact_body_text,
    redact_event_record,
    redact_json_value,
    redact_protobuf_decode_result,
)
from glass_engine.storage.blob_store import BlobStore
from glass_engine.storage.reader import MAX_HEX_VIEW_BYTES, StorageReader
from glass_engine.storage.writer import StorageWriter
from glass_engine.ws_decode import (
    MAX_GZIP_MEMBERS,
    DecompressionLimitError,
    WsDecodeError,
    decompress_bytes,
    detect_magic_encoding,
    is_readable_utf8_text,
    try_auto_decode_ws_frame,
)


def _encode_varint(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val:
            out.append(byte | 0x80)
        else:
            out.append(byte)
            break
    return bytes(out)


def _encode_pb_string(field_num: int, text: str) -> bytes:
    raw = text.encode("utf-8")
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(raw)) + raw


def _encode_pb_bytes(field_num: int, raw: bytes) -> bytes:
    return _encode_varint((field_num << 3) | 2) + _encode_varint(len(raw)) + raw


def _encode_pb_varint(field_num: int, value: int) -> bytes:
    return _encode_varint((field_num << 3) | 0) + _encode_varint(value)


def _make_sample_proto_bytes(*, with_unknown: bool = False) -> bytes:
    # message Ticker { string symbol = 1; string api_key = 2; int32 price = 3; }
    out = (
        _encode_pb_string(1, "BTC-USDT")
        + _encode_pb_string(2, "super-secret-proto-key")
        + _encode_pb_varint(3, 98765)
    )
    if with_unknown:
        out += _encode_pb_string(9, "unknown-field-secret-token")
        out += _encode_pb_bytes(10, b"\x00\xde\xad\xbe\xef\x01")
    return out


def _make_gzip_1f8b0800(payload: bytes) -> bytes:
    # Deterministic mtime=0 produces canonical 1F 8B 08 00 magic header
    return gzip.compress(payload, mtime=0)


def _make_raw_deflate(payload: bytes, *, strip_sync_tail: bool = False) -> bytes:
    comp = zlib.compressobj(level=6, wbits=-zlib.MAX_WBITS)
    if strip_sync_tail:
        data = comp.compress(payload) + comp.flush(zlib.Z_SYNC_FLUSH)
        assert data.endswith(b"\x00\x00\xff\xff")
        return data[:-4]
    return comp.compress(payload) + comp.flush()


def _parse_hexdump_bytes(hexdump: str) -> bytes:
    """Reconstruct exact raw bytes from `_format_hexdump` output for lossless roundtrip assertions."""
    out = bytearray()
    for line in hexdump.splitlines():
        m = re.match(r"^[0-9a-f]{8}  (.{48})  \|.*\|$", line)
        assert m, f"Unexpected hexdump line format: {line!r}"
        for tok in m.group(1).split():
            out.append(int(tok, 16))
    return bytes(out)


class _FakeWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.upserts: list[dict[str, Any]] = []

    def publish_flow_event(self, flow_id: str, event_summary: dict[str, Any]) -> None:
        self.events.append((flow_id, event_summary))

    def publish_flow_upsert(self, summary: dict[str, Any]) -> None:
        self.upserts.append(summary)


# ---------------------------------------------------------------------------
# Unit tests for ws_decode.py
# ---------------------------------------------------------------------------


def test_detect_magic_and_decompress_all_codecs() -> None:
    sample = '{"event":"ticker","symbol":"ETH","price":3200.5,"zh":"行情"}'.encode("utf-8")

    # GZIP with canonical 1F8B 0800 prefix
    gz = _make_gzip_1f8b0800(sample)
    assert gz[:4] == b"\x1f\x8b\x08\x00"
    assert detect_magic_encoding(gz) == "gzip"
    auto_gz = try_auto_decode_ws_frame(gz)
    assert auto_gz is not None
    assert auto_gz.encoding == "gzip"
    assert auto_gz.decoded_bytes == sample
    assert "行情" in auto_gz.text

    # Multi-member GZIP
    gz_multi = _make_gzip_1f8b0800(b'{"a":1}') + _make_gzip_1f8b0800(b'{"b":2}')
    assert decompress_bytes(gz_multi, "gzip") == b'{"a":1}{"b":2}'

    # Zlib across all valid compression-level headers (78 01 / 78 5E / 78 9C / 78 DA)
    for level, expected_second in [(0, 0x01), (1, 0x01), (5, 0x5E), (6, 0x9C), (9, 0xDA)]:
        zl = zlib.compress(sample, level=level)
        assert zl[0] == 0x78
        assert zl[1] in (0x01, 0x5E, 0x9C, 0xDA)
        if level in (0, 5, 6, 9):
            assert zl[1] == expected_second
        assert detect_magic_encoding(zl) == "zlib"
        auto_zl = try_auto_decode_ws_frame(zl)
        assert auto_zl is not None
        assert auto_zl.encoding == "zlib"
        assert auto_zl.decoded_bytes == sample

    # Invalid zlib FCHECK header (0x7802 % 31 != 0) must not match
    assert detect_magic_encoding(b"\x78\x02\x00\x00") is None

    # Raw Deflate (standard final block, RFC 7692 sync-flush stripped tail, and empty sync-flush frame)
    raw_def = _make_raw_deflate(sample, strip_sync_tail=False)
    assert decompress_bytes(raw_def, "raw_deflate") == sample
    raw_def_sync = _make_raw_deflate(sample, strip_sync_tail=True)
    assert decompress_bytes(raw_def_sync, "raw_deflate") == sample
    empty_sync = _make_raw_deflate(b"", strip_sync_tail=True)
    assert decompress_bytes(empty_sync, "raw_deflate") == b""

    # Brotli
    br = brotli.compress(sample)
    assert decompress_bytes(br, "brotli") == sample


def test_compression_bomb_member_cap_and_raw_deflate_truncation_guards() -> None:
    cap = 64 * 1024  # 64 KiB cap for fast deterministic test
    exact = b"A" * cap
    bomb = b"A" * (cap + 1)
    huge_bomb = b"\x00" * (4 * 1024 * 1024)

    # Exact limit passes for every codec (including incompressible >64 KiB payload where gzip trailer crosses chunk boundary)
    incompressible = random.Random(42).randbytes(96 * 1024)
    gz_incomp = _make_gzip_1f8b0800(incompressible)
    assert len(gz_incomp) > 65536
    assert decompress_bytes(gz_incomp, "gzip", max_bytes=len(incompressible)) == incompressible
    assert len(decompress_bytes(_make_gzip_1f8b0800(exact), "gzip", max_bytes=cap)) == cap
    assert len(decompress_bytes(zlib.compress(exact), "zlib", max_bytes=cap)) == cap
    assert len(decompress_bytes(_make_raw_deflate(exact), "raw_deflate", max_bytes=cap)) == cap
    assert len(decompress_bytes(brotli.compress(exact), "brotli", max_bytes=cap)) == cap

    # Cap + 1 and multi-MiB bombs are rejected before unbounded allocation
    for codec, payload in [
        ("gzip", _make_gzip_1f8b0800(bomb)),
        ("gzip", _make_gzip_1f8b0800(huge_bomb)),
        ("zlib", zlib.compress(bomb)),
        ("zlib", zlib.compress(huge_bomb)),
        ("raw_deflate", _make_raw_deflate(bomb)),
        ("raw_deflate", _make_raw_deflate(huge_bomb, strip_sync_tail=True)),
        ("brotli", brotli.compress(bomb)),
        ("brotli", brotli.compress(huge_bomb)),
    ]:
        with pytest.raises(DecompressionLimitError):
            decompress_bytes(payload, codec, max_bytes=cap)

    # F-01: Concatenated empty GZIP members capped by MAX_GZIP_MEMBERS (prevents O(N^2) / CPU DoS)
    empty_member = _make_gzip_1f8b0800(b"")
    assert decompress_bytes(empty_member * MAX_GZIP_MEMBERS, "gzip") == b""
    with pytest.raises(DecompressionLimitError, match="member"):
        decompress_bytes(empty_member * (MAX_GZIP_MEMBERS + 1), "gzip")
    assert try_auto_decode_ws_frame(empty_member * (MAX_GZIP_MEMBERS + 5)) is None

    # F-01: Oversized raw input rejected without decompressing
    with pytest.raises(DecompressionLimitError, match="input"):
        decompress_bytes(gz_incomp, "gzip", max_input_bytes=1024)
    assert try_auto_decode_ws_frame(gz_incomp, max_input_bytes=1024) is None

    # F-09: Truncated raw deflate stored blocks must be rejected (never echo synthetic 00 00 ff ff tail!)
    for truncated_raw_deflate in (
        bytes.fromhex("00 08 00 f7 ff 61 62 63"),  # 8-byte stored block with only 3 bytes
        bytes.fromhex("00 07 00 f8 ff 61 62 63"),  # 7-byte stored block missing exact 4 bytes
        bytes.fromhex("00 04 00 fb ff"),           # 4-byte stored block missing all 4 bytes
    ):
        with pytest.raises(WsDecodeError):
            decompress_bytes(truncated_raw_deflate, "raw_deflate")

    # Auto-decode silently rejects compression bombs and returns None
    assert try_auto_decode_ws_frame(_make_gzip_1f8b0800(huge_bomb), max_bytes=cap) is None
    assert try_auto_decode_ws_frame(zlib.compress(huge_bomb), max_bytes=cap) is None


def test_non_text_binary_and_corrupt_magic_fallback() -> None:
    # GZIP wrapping binary bytes with NUL / invalid UTF-8 / control characters
    binary_png_like = b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\xff\xfe\xfd"
    gz_bin = _make_gzip_1f8b0800(binary_png_like)
    assert decompress_bytes(gz_bin, "gzip") == binary_png_like
    assert is_readable_utf8_text(binary_png_like) is None
    assert try_auto_decode_ws_frame(gz_bin) is None

    # GZIP wrapping valid UTF-8 containing C0 control byte (\x07 bell) -> rejected
    gz_ctrl = _make_gzip_1f8b0800(b"hello\x07world")
    assert try_auto_decode_ws_frame(gz_ctrl) is None

    # Corrupt stream with GZIP / Zlib magic header -> silent fallback
    assert try_auto_decode_ws_frame(b"\x1f\x8b\x08\x00not-real-gzip-stream") is None
    assert try_auto_decode_ws_frame(b"\x78\x9cnot-real-zlib-stream") is None
    with pytest.raises(WsDecodeError):
        decompress_bytes(b"\x1f\x8b\x08\x00corrupt", "gzip")
    with pytest.raises(WsDecodeError):
        decompress_bytes(b"\x01\x02\x03", "brotli")


# ---------------------------------------------------------------------------
# Integration tests: StorageWriter, StorageReader, GlassAddon, Protobuf, Blob
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_storage_and_addon_ws_auto_decode_lossless_and_views(tmp_path: Path) -> None:
    db_path = tmp_path / "glass.db"
    blobs = BlobStore(tmp_path / "blobs", threshold_bytes=256)
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    proto_store = ProtoSchemaStore(tmp_path / "proto_schemas")
    proto_store.add_schema(
        name="ticker.proto",
        content="""
        syntax = "proto3";
        package market;
        message Ticker {
          string symbol = 1;
          string api_key = 2;
          int32 price = 3;
        }
        """,
    )
    proto_store.replace_mappings(
        [
            {
                "id": "m1",
                "enabled": True,
                "url_pattern": "stream.example.com/ws*",
                "response_message": "market.Ticker",
            }
        ]
    )

    try:
        sid = "sess-ws"
        fid = "flow-ws-1"
        await writer.create_session(sid, "WS Test")
        writer.enqueue_upsert_flow(
            {
                "seq_id": writer.alloc_seq_id(),
                "id": fid,
                "session_id": sid,
                "protocol": "wss",
                "method": "GET",
                "scheme": "https",
                "host": "stream.example.com",
                "port": 443,
                "path": "/ws/market",
                "url": "wss://stream.example.com/ws/market",
                "status_code": 101,
                "state": "streaming",
                "started_at_ms": 1000,
                "req_headers": [],
                "res_headers": [],
            }
        )

        # Construct lightweight GlassAddon shell to test websocket_message hook directly
        ws_hub = _FakeWsHub()
        addon = GlassAddon.__new__(GlassAddon)
        addon.session_id = sid
        addon.writer = writer
        addon.ws_hub = ws_hub  # type: ignore[assignment]
        addon._flow_event_seq = {}
        addon._active_ws_flows = {}
        addon._build_record = lambda flow, **kw: {"id": flow.id, "seq_id": 1}  # type: ignore[method-assign]
        addon._emit_flow = lambda rec: None  # type: ignore[method-assign]

        def _push_ws_msg(content: bytes, *, is_text: bool, from_client: bool = False) -> None:
            msg = SimpleNamespace(content=content, is_text=is_text, from_client=from_client, timestamp=2.5)
            flow = SimpleNamespace(
                id=fid,
                metadata={"glass_session_id": sid},
                request=SimpleNamespace(scheme="https"),
                websocket=SimpleNamespace(messages=[msg]),
            )
            addon.websocket_message(flow)  # type: ignore[arg-type]

        # 1. GZIP JSON binary frame (1F8B 0800)
        json_payload = '{"channel":"depth","pair":"BTC_USDT","token":"gz-secret-123"}'.encode("utf-8")
        gz_frame = _make_gzip_1f8b0800(json_payload)
        _push_ws_msg(gz_frame, is_text=False)

        # 2. Zlib JSON binary frame (large enough to spill to disk blob > 256 bytes)
        large_json = json.dumps({"items": [{"idx": i, "val": f"item-{i}"} for i in range(60)]}).encode("utf-8")
        zl_frame = zlib.compress(large_json)
        assert len(zl_frame) > 256  # exercises blob spillover
        _push_ws_msg(zl_frame, is_text=False)

        # 3. Non-text binary frame (gzipped opaque binary -> must fall back)
        opaque_bin = _make_gzip_1f8b0800(b"\x00\x01\x02\x03\xff\xfe\xfd" * 8)
        _push_ws_msg(opaque_bin, is_text=False)

        # 4. Raw Protobuf binary frame
        pb_raw = _make_sample_proto_bytes()
        _push_ws_msg(pb_raw, is_text=False)

        # 5. GZIP-compressed Protobuf binary frame (non-text fallback in list, decodes in view=protobuf)
        pb_gz = _make_gzip_1f8b0800(pb_raw)
        _push_ws_msg(pb_gz, is_text=False)

        # 6 & 7. Raw Deflate and Brotli binary frames (manual codec selection)
        deflate_text = b'{"codec":"raw_deflate","ok":true}'
        _push_ws_msg(_make_raw_deflate(deflate_text, strip_sync_tail=True), is_text=False)
        brotli_text = b'{"codec":"brotli","ok":true}'
        _push_ws_msg(brotli.compress(brotli_text), is_text=False)

        # 8, 9, 10. F-10 preview boundary parity: 4095 / 4096 / 4097 chars
        for n_chars in (PREVIEW_CHAR_LIMIT - 1, PREVIEW_CHAR_LIMIT, PREVIEW_CHAR_LIMIT + 1):
            body = ("a" * n_chars).encode("utf-8")
            _push_ws_msg(_make_gzip_1f8b0800(body), is_text=False)

        # 11. F-04: 100 KiB opaque binary frame -> auto Hex fallback must be capped to 64 KiB
        big_opaque = random.Random(99).randbytes(100 * 1024)
        _push_ws_msg(big_opaque, is_text=False)

        # 12. F-03: Embedded compressed gRPC multi-frame bomb (5 x 1 MiB = 5 MiB > 2 MiB budget)
        one_mb_gz = _make_gzip_1f8b0800(b"B" * (1024 * 1024))
        grpc_frame = bytes([1]) + len(one_mb_gz).to_bytes(4, "big") + one_mb_gz
        grpc_bomb = grpc_frame * 5
        _push_ws_msg(grpc_bomb, is_text=False)

        # 13. F-06: Multi-byte UTF-8 text frame sliced across page boundaries without U+FFFD corruption
        cjk_text = "行情更新🚀" * 100
        _push_ws_msg(cjk_text.encode("utf-8"), is_text=True)

        await writer.flush()

        # Verify live WS broadcast included decoded preview and detected_encoding
        assert ws_hub.events[0][1]["detected_encoding"] == "gzip"
        assert "BTC_USDT" in ws_hub.events[0][1]["payload_text"]
        assert ws_hub.events[1][1]["detected_encoding"] == "zlib"
        assert "item-0" in ws_hub.events[1][1]["payload_text"]
        assert ws_hub.events[2][1]["detected_encoding"] is None
        assert "bytes binary" in ws_hub.events[2][1]["payload_text"]

        # Verify SQLite reader returns matching detected_encoding and preview_text (including disk blob!)
        events = reader.get_flow_events(flow_id=fid, limit=20)
        assert len(events) == 13
        (
            ev_gz,
            ev_zl,
            ev_opaque,
            ev_pb,
            ev_pb_gz,
            ev_def,
            ev_br,
            ev_4095,
            ev_4096,
            ev_4097,
            ev_big_opaque,
            ev_grpc_bomb,
            ev_cjk,
        ) = events

        assert ev_gz["is_binary"] is True
        assert ev_gz["detected_encoding"] == "gzip"
        assert "BTC_USDT" in ev_gz["payload_text"]
        assert ev_gz["size_bytes"] == len(gz_frame)

        assert ev_zl["is_blob"] is True
        assert ev_zl["detected_encoding"] == "zlib"
        assert "item-0" in ev_zl["payload_text"]

        assert ev_opaque["detected_encoding"] is None
        assert "bytes binary" in ev_opaque["payload_text"]

        # F-10: Live WS push and SQLite reader agree on is_preview at 4095 / 4096 / 4097 boundaries
        assert ws_hub.events[7][1]["is_preview"] is False and ev_4095["is_preview"] is False
        assert ws_hub.events[8][1]["is_preview"] is True and ev_4096["is_preview"] is True
        assert ws_hub.events[9][1]["is_preview"] is True and ev_4097["is_preview"] is True

        # F-11: Byte-for-byte lossless original bytes hex readback (both default legacy and decode=none&view=hex)
        legacy_gz = reader.get_event_payload(ev_gz["id"])
        assert legacy_gz is not None
        assert legacy_gz["view"] == "hex"
        assert _parse_hexdump_bytes(legacy_gz["content"]) == gz_frame
        assert legacy_gz["total_bytes"] == len(gz_frame)

        raw_hex = reader.get_event_payload(ev_gz["id"], decode="none", view="hex")
        assert raw_hex is not None
        assert raw_hex["applied_decode"] == "none"
        assert raw_hex["view"] == "hex"
        assert _parse_hexdump_bytes(raw_hex["content"]) == gz_frame

        # F-04: Auto Hex fallback on 100 KiB opaque binary enforces MAX_HEX_VIEW_BYTES (64 KiB) even with 2 MiB limit
        auto_big_hex = reader.get_event_payload(
            ev_big_opaque["id"], offset=0, limit=2 * 1024 * 1024, decode="auto", view="auto"
        )
        assert auto_big_hex is not None
        assert auto_big_hex["view"] == "hex"
        assert auto_big_hex["returned_bytes"] == MAX_HEX_VIEW_BYTES
        assert auto_big_hex["total_bytes"] == len(big_opaque)
        assert auto_big_hex["has_more"] is True
        assert _parse_hexdump_bytes(auto_big_hex["content"]) == big_opaque[:MAX_HEX_VIEW_BYTES]

        # F-03: Embedded gRPC multi-frame decompression obeys global 2 MiB budget (rejects 5 MiB total)
        grpc_pb = reader.get_event_payload(
            ev_grpc_bomb["id"], decode="none", view="protobuf", proto_schemas=proto_store
        )
        assert grpc_pb is not None
        assert grpc_pb["protobuf"]["ok"] is False
        assert "safety limit" in (grpc_pb["protobuf"]["error"] or "")

        # F-06: Multi-byte UTF-8 pagination splits on character boundaries without introducing U+FFFD
        rebuilt_cjk: list[str] = []
        off = 0
        while True:
            page = reader.get_event_payload(ev_cjk["id"], offset=off, limit=17, decode="none", view="text")
            assert page is not None
            assert "\ufffd" not in page["content"]
            rebuilt_cjk.append(page["content"])
            if not page["has_more"]:
                break
            assert page["returned_bytes"] > 0
            off += page["returned_bytes"]
        assert "".join(rebuilt_cjk) == cjk_text

        # Auto decode returns readable UTF-8 text and preserves raw_size_bytes
        auto_gz = reader.get_event_payload(ev_gz["id"], decode="auto", view="auto")
        assert auto_gz is not None
        assert auto_gz["applied_decode"] == "gzip"
        assert auto_gz["view"] == "text"
        assert auto_gz["content"] == json_payload.decode("utf-8")
        assert auto_gz["raw_size_bytes"] == len(gz_frame)
        assert auto_gz["total_bytes"] == len(json_payload)

        # Disk-blob Zlib full decompression
        auto_zl = reader.get_event_payload(ev_zl["id"], decode="auto", view="auto")
        assert auto_zl is not None
        assert auto_zl["applied_decode"] == "zlib"
        assert auto_zl["content"] == large_json.decode("utf-8")

        # Non-text gzipped binary falls back to raw hex in auto view
        auto_opaque = reader.get_event_payload(ev_opaque["id"], decode="auto", view="auto")
        assert auto_opaque is not None
        assert auto_opaque["applied_decode"] == "none"
        assert auto_opaque["view"] == "hex"
        assert _parse_hexdump_bytes(auto_opaque["content"]) == opaque_bin

        # Raw Deflate & Brotli explicit decode
        res_def = reader.get_event_payload(ev_def["id"], decode="raw_deflate", view="text")
        assert res_def is not None
        assert res_def["decode_ok"] is True
        assert res_def["applied_decode"] == "raw_deflate"
        assert res_def["content"] == deflate_text.decode("utf-8")

        res_br = reader.get_event_payload(ev_br["id"], decode="brotli", view="text")
        assert res_br is not None
        assert res_br["decode_ok"] is True
        assert res_br["applied_decode"] == "brotli"
        assert res_br["content"] == brotli_text.decode("utf-8")

        # Wrong codec reports decode_ok=False without crashing
        res_wrong = reader.get_event_payload(ev_br["id"], decode="gzip", view="text")
        assert res_wrong is not None
        assert res_wrong["decode_ok"] is False
        assert res_wrong["decode_error"]

        # Protobuf decoding: schema-matched, blind, and GZIP-wrapped Protobuf
        res_pb_schema = reader.get_event_payload(
            ev_pb["id"], decode="none", view="protobuf", proto_schemas=proto_store
        )
        assert res_pb_schema is not None
        assert res_pb_schema["view"] == "protobuf"
        assert res_pb_schema["protobuf"]["ok"] is True
        assert res_pb_schema["protobuf"]["schema_applied"] is True
        assert res_pb_schema["protobuf"]["decoded"]["symbol"] == "BTC-USDT"
        assert res_pb_schema["protobuf"]["decoded"]["price"] == 98765

        res_pb_blind = reader.get_event_payload(
            ev_pb["id"], decode="none", view="protobuf", proto_schemas=proto_store, force_blind=True
        )
        assert res_pb_blind is not None
        assert res_pb_blind["protobuf"]["schema_applied"] is False
        assert res_pb_blind["protobuf"]["decoded"]["1"] == "BTC-USDT"

        res_pb_gz = reader.get_event_payload(
            ev_pb_gz["id"], decode="auto", view="protobuf", proto_schemas=proto_store
        )
        assert res_pb_gz is not None
        assert res_pb_gz["applied_decode"] == "gzip"
        assert res_pb_gz["protobuf"]["ok"] is True
        assert res_pb_gz["protobuf"]["decoded"]["symbol"] == "BTC-USDT"
    finally:
        await writer.close()


# ---------------------------------------------------------------------------
# REST route + redaction security tests (F-02, F-05)
# ---------------------------------------------------------------------------


def test_redaction_deep_json_escaped_key_and_unknown_protobuf_fields() -> None:
    # F-05: Deeply nested (>32 levels) JSON fails closed instead of returning raw secrets
    deep: Any = {"token": "deep-secret-999"}
    for _ in range(40):
        deep = {"nest": deep}
    redacted_deep = redact_json_value(deep)
    dumped = json.dumps(redacted_deep)
    assert "deep-secret-999" not in dumped
    assert "[REDACTED_MAX_DEPTH]" in dumped

    # F-05: Truncated JSON with Unicode-escaped key `to\u006ben` still redacts
    trunc_uni = '{"to\\u006ben": "unicode-key-secret", "partial":'
    redacted_uni = redact_body_text(trunc_uni, "application/json")
    assert "unicode-key-secret" not in redacted_uni
    assert "[REDACTED" in redacted_uni

    # F-02: Schema-applied Protobuf redaction blind-redacts _unknown_* and _hex fields
    pb_redacted = redact_protobuf_decode_result(
        {
            "ok": True,
            "schema_applied": True,
            "decoded": {
                "symbol": "BTC-USDT",
                "api_key": "schema-secret-key",
                "_unknown_9": "unknown-field-secret",
                "_unknown_10": {"_hex": "00deadbeef01", "_len": 6},
            },
            "formatted_json": "",
        }
    )
    serialized = json.dumps(pb_redacted)
    assert "BTC-USDT" in serialized
    assert "schema-secret-key" not in serialized
    assert "unknown-field-secret" not in serialized
    assert "00deadbeef01" not in serialized

    # F-12 (R2-1): Business Protobuf field named "trailers" must NOT bypass sensitive/unknown redaction
    pb_biz_trailers = redact_protobuf_decode_result(
        {
            "ok": True,
            "is_grpc": False,
            "schema_applied": True,
            "decoded": {
                "trailers": {
                    "token": "biz-trailer-secret",
                    "_unknown_9": "biz-unknown-secret",
                    "label": "keep-safe",
                }
            },
            "formatted_json": "",
        }
    )
    biz_dump = json.dumps(pb_biz_trailers)
    assert "biz-trailer-secret" not in biz_dump
    assert "biz-unknown-secret" not in biz_dump
    assert "keep-safe" in biz_dump

    # F-12: Inside gRPC envelope, transport trailers still use header rules while frame business "trailers" redacts strictly
    pb_grpc_envelope = redact_protobuf_decode_result(
        {
            "ok": True,
            "is_grpc": True,
            "schema_applied": True,
            "trailers": {"grpc-status": "0", "authorization": "Bearer grpc-top-secret"},
            "decoded": {
                "frames": [
                    {
                        "trailers": {
                            "token": "grpc-frame-secret",
                            "_unknown_7": "grpc-frame-unknown",
                        }
                    }
                ],
                "trailers": {"grpc-status": "0", "authorization": "Bearer grpc-env-secret"},
            },
            "formatted_json": "",
        }
    )
    grpc_dump = json.dumps(pb_grpc_envelope)
    assert "grpc-frame-secret" not in grpc_dump
    assert "grpc-frame-unknown" not in grpc_dump
    assert "grpc-top-secret" not in grpc_dump
    assert "grpc-env-secret" not in grpc_dump
    assert pb_grpc_envelope["decoded"]["trailers"]["grpc-status"] == "0"

    # F-12: Blind Protobuf mode also redacts strings under any nested "trailers" field
    pb_blind_trailers = redact_protobuf_decode_result(
        {
            "ok": True,
            "is_grpc": False,
            "schema_applied": False,
            "decoded": {"trailers": {"note": "blind-trailer-secret"}},
            "formatted_json": "",
        }
    )
    assert "blind-trailer-secret" not in json.dumps(pb_blind_trailers)


@pytest.mark.asyncio
async def test_event_payload_route_and_cli_redaction_boundaries(tmp_path: Path) -> None:
    db_path = tmp_path / "route.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    proto_store = ProtoSchemaStore(tmp_path / "proto_dir")
    proto_store.add_schema(
        name="ticker.proto",
        content="""
        syntax = "proto3";
        message Ticker {
          string symbol = 1;
          string api_key = 2;
        }
        message Unrelated {
          string note = 1;
        }
        """,
    )
    proto_store.replace_mappings(
        [
            {
                "id": "m-ws-route",
                "enabled": True,
                "url_pattern": "ws.example.com/live*",
                "response_message": "Ticker",
            }
        ]
    )

    session_tok = "session-secret-tok"
    cli_tok = "cli-secret-tok"
    ws_hub = WsHub(
        session_token=session_tok,
        cli_token=cli_tok,
        agent_access_mode="read",
        get_state=lambda: {"session_id": "s1", "recording": True},
    )

    controller = SimpleNamespace(
        session_id="s1",
        recording=True,
        proxy_host="127.0.0.1",
        proxy_port=8080,
        upstream_proxy=None,
        local_capture=False,
        local_capture_filter="",
        wireguard_enabled=False,
        wireguard_port=51820,
        wireguard_restore_state="idle",
        cert_portal_port=0,
        ssl_rules=SimpleNamespace(snapshot=lambda: {}),
        rewrite_rules=SimpleNamespace(snapshot=lambda: {}),
        breakpoints=SimpleNamespace(snapshot=lambda: {}, list_paused=lambda: []),
        proto_schemas=proto_store,
        decrypt_hooks=SimpleNamespace(snapshot=lambda: {}),
        host_mapping=SimpleNamespace(snapshot=lambda: {}),
        network_profile=SimpleNamespace(snapshot=lambda: {}),
        agent_access_mode="read",
        allow_cli_unredacted=False,
        cli_token=cli_tok,
        cli_token_configured=True,
        record_agent_activity=lambda *a, **kw: None,
    )

    cfg = EngineConfig(
        proxy_host="127.0.0.1",
        proxy_port=8080,
        control_port=0,
        session_token=session_tok,
        cli_token=cli_tok,
        agent_access_mode="read",
        allow_cli_unredacted=False,
        data_dir=tmp_path,
        certs_dir=tmp_path / "certs",
    )
    server = ControlServer(
        config=cfg,
        controller=controller,  # type: ignore[arg-type]
        writer=writer,
        reader=reader,
        ws_hub=ws_hub,
    )
    port = await server.start()
    base = f"http://127.0.0.1:{port}"

    try:
        await writer.create_session("s1", "Route Session")
        writer.enqueue_upsert_flow(
            {
                "seq_id": writer.alloc_seq_id(),
                "id": "f-ws",
                "session_id": "s1",
                "protocol": "wss",
                "method": "GET",
                "scheme": "https",
                "host": "ws.example.com",
                "port": 443,
                "path": "/live",
                "url": "wss://ws.example.com/live",
                "status_code": 101,
                "state": "streaming",
                "started_at_ms": 1000,
                "req_headers": [],
                "res_headers": [],
            }
        )

        # seq 1: GZIP structured JSON
        secret_json = '{"symbol":"BTC","password":"ws-gz-password-999","token":"ws-gz-tok-888"}'.encode("utf-8")
        gz_secret = _make_gzip_1f8b0800(secret_json)
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=1,
            kind="ws",
            direction="in",
            timestamp_ms=1010,
            payload_bytes=gz_secret,
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        # seq 2: Protobuf with unknown fields
        pb_raw = _make_sample_proto_bytes(with_unknown=True)
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=2,
            kind="ws",
            direction="in",
            timestamp_ms=1020,
            payload_bytes=pb_raw,
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        # seq 3: Raw opaque binary with embedded ASCII secret
        raw_bin = b"\x00\x01\x02raw-bin-secret\xff\xfe"
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=3,
            kind="ws",
            direction="in",
            timestamp_ms=1030,
            payload_bytes=raw_bin,
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        # seq 4: GZIP non-text binary
        gz_opaque_bin = _make_gzip_1f8b0800(b"\x00\x01\x02gzip-opaque-secret\xff\xfe")
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=4,
            kind="ws",
            direction="in",
            timestamp_ms=1040,
            payload_bytes=gz_opaque_bin,
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        # seq 5: F-05 GZIP non-JSON text (Socket.IO frame with credential)
        sio_payload = b'42["auth",{"token":"socketio-secret-777"}]'
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=5,
            kind="ws",
            direction="in",
            timestamp_ms=1050,
            payload_bytes=_make_gzip_1f8b0800(sio_payload),
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        # seq 6: F-05 GZIP non-JSON text (Bearer header line)
        bearer_payload = b"Authorization: Bearer bearer-secret-555"
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-ws",
            seq=6,
            kind="ws",
            direction="in",
            timestamp_ms=1060,
            payload_bytes=_make_gzip_1f8b0800(bearer_payload),
            content_type="application/octet-stream",
            ws_opcode="binary",
        )
        await writer.flush()

        # Unit check on redact_event_record for decoded binary JSON vs non-JSON
        rec_json = redact_event_record(
            {
                "is_binary": True,
                "size_bytes": len(gz_secret),
                "detected_encoding": "gzip",
                "payload_text": secret_json.decode("utf-8"),
            }
        )
        assert "ws-gz-password-999" not in rec_json["payload_text"]
        assert "ws-gz-tok-888" not in rec_json["payload_text"]
        assert "[REDACTED" in rec_json["payload_text"]

        rec_sio = redact_event_record(
            {
                "is_binary": True,
                "size_bytes": 50,
                "detected_encoding": "gzip",
                "payload_text": sio_payload.decode("utf-8"),
            }
        )
        assert "socketio-secret-777" not in rec_sio["payload_text"]
        assert "REDACTED_DECODED_BINARY" in rec_sio["payload_text"]

        sess_h = {"Authorization": f"Bearer {session_tok}"}
        cli_h = {"Authorization": f"Bearer {cli_tok}"}

        async with aiohttp.ClientSession() as client:
            # CLI list events redacts structured JSON and masks non-JSON decoded binary previews!
            async with client.get(f"{base}/api/v1/flows/f-ws/events", headers=cli_h) as r:
                assert r.status == 200
                data = await r.json()
                ev1, ev2, ev3, ev4, ev5, ev6 = data["events"]
                assert ev1["detected_encoding"] == "gzip"
                assert "ws-gz-password-999" not in ev1["payload_text"]
                assert "ws-gz-tok-888" not in ev1["payload_text"]
                assert "BTC" in ev1["payload_text"]

                assert ev5["detected_encoding"] == "gzip"
                assert "socketio-secret-777" not in ev5["payload_text"]
                assert "REDACTED_DECODED_BINARY" in ev5["payload_text"]

                assert ev6["detected_encoding"] == "gzip"
                assert "bearer-secret-555" not in ev6["payload_text"]
                assert "REDACTED_DECODED_BINARY" in ev6["payload_text"]

            # Session reads full unredacted decoded GZIP text (including Socket.IO) and raw hex
            async with client.get(f"{base}/api/v1/events/{ev1['id']}/payload?decode=auto&view=auto", headers=sess_h) as r:
                assert r.status == 200
                body = await r.json()
                assert body["applied_decode"] == "gzip"
                assert body["view"] == "text"
                assert "ws-gz-password-999" in body["content"]

            async with client.get(f"{base}/api/v1/events/{ev5['id']}/payload?decode=auto&view=auto", headers=sess_h) as r:
                assert r.status == 200
                body = await r.json()
                assert "socketio-secret-777" in body["content"]

            async with client.get(f"{base}/api/v1/events/{ev1['id']}/payload?decode=none&view=hex", headers=sess_h) as r:
                assert r.status == 200
                body = await r.json()
                assert body["view"] == "hex"
                assert _parse_hexdump_bytes(body["content"]) == gz_secret

            # Invalid decode/view parameters -> 400
            async with client.get(f"{base}/api/v1/events/{ev1['id']}/payload?decode=lz4", headers=sess_h) as r:
                assert r.status == 400
            async with client.get(f"{base}/api/v1/events/{ev1['id']}/payload?view=xml", headers=sess_h) as r:
                assert r.status == 400

            # CLI reads GZIP decoded JSON -> redacted, even with ?offset=1
            async with client.get(
                f"{base}/api/v1/events/{ev1['id']}/payload?decode=auto&view=auto&offset=1",
                headers=cli_h,
            ) as r:
                assert r.status == 200
                body = await r.json()
                assert body["redacted"] is True
                assert "ws-gz-password-999" not in body["content"]
                assert "ws-gz-tok-888" not in body["content"]

            # F-05: CLI reads GZIP non-JSON binary frames (Socket.IO / Bearer) -> 403 REDACTION_ENFORCED
            for target_ev in (ev5, ev6):
                for qs in ("decode=auto&view=auto", "decode=auto&view=text", "decode=gzip&view=text"):
                    async with client.get(f"{base}/api/v1/events/{target_ev['id']}/payload?{qs}", headers=cli_h) as r:
                        assert r.status == 403
                        assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # CLI attempting hex or raw text on opaque binary -> 403 REDACTION_ENFORCED
            for qs in ("view=hex", "decode=none&view=text", "decode=auto&view=auto"):
                async with client.get(f"{base}/api/v1/events/{ev3['id']}/payload?{qs}", headers=cli_h) as r:
                    assert r.status == 403
                    assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # CLI attempting explicit decode=gzip&view=text on gzipped non-text binary -> 403 REDACTION_ENFORCED
            async with client.get(
                f"{base}/api/v1/events/{ev4['id']}/payload?decode=gzip&view=text",
                headers=cli_h,
            ) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # F-02: CLI attempting arbitrary message_type override on event Protobuf view -> 403 REDACTION_ENFORCED
            async with client.get(
                f"{base}/api/v1/events/{ev2['id']}/payload?view=protobuf&message_type=Unrelated",
                headers=cli_h,
            ) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # F-02: CLI hitting server-configured mapping redacts api_key AND _unknown_* / _hex fields
            async with client.get(
                f"{base}/api/v1/events/{ev2['id']}/payload?view=protobuf",
                headers=cli_h,
            ) as r:
                assert r.status == 200
                body = await r.json()
                assert body["redacted"] is True
                assert body["protobuf"]["schema_applied"] is True
                assert body["protobuf"]["decoded"]["symbol"] == "BTC-USDT"
                assert "super-secret-proto-key" not in body["content"]
                assert "unknown-field-secret-token" not in body["content"]
                assert "00deadbeef01" not in body["content"]

            # F-03: CLI attempting force_blind=1 to bypass schema redaction (e.g. sensitive numeric fields) -> 403
            async with client.get(
                f"{base}/api/v1/events/{ev2['id']}/payload?view=protobuf&force_blind=1",
                headers=cli_h,
            ) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"

            async with client.get(
                f"{base}/api/v1/flows/f-ws-route/decode/protobuf/response?force_blind=1",
                headers=cli_h,
            ) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"

            # F-03b: Unknown message_type (blind fallback) on HTTP decode/protobuf -> 403 REDACTION_ENFORCED
            async with client.get(
                f"{base}/api/v1/flows/f-ws-route/decode/protobuf/response?message_type=NonExistentSchema",
                headers=cli_h,
            ) as r:
                assert r.status == 403
                assert (await r.json())["code"] == "REDACTION_ENFORCED"
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_missing_event_blob_fails_closed_and_live_sse_sets_is_preview(tmp_path: Path) -> None:
    from glass_engine.addon import GlassAddon

    db_path = tmp_path / "missing_blob.db"
    blobs = BlobStore(tmp_path / "blobs", threshold_bytes=1024)
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    try:
        await writer.create_session("s1", "S1", "live")
        writer.enqueue_upsert_flow(
            {
                "seq_id": writer.alloc_seq_id(),
                "id": "sse-f1",
                "session_id": "s1",
                "protocol": "sse",
                "method": "GET",
                "scheme": "https",
                "host": "api.example.com",
                "port": 443,
                "path": "/stream",
                "url": "https://api.example.com/stream",
                "status_code": 200,
                "state": "streaming",
                "started_at_ms": 1_700_000_000_000,
                "req_headers": [],
                "res_headers": [],
            }
        )
        big_sse = ("A" * 70_000).encode("utf-8")
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="sse-f1",
            seq=1,
            kind="sse",
            direction="in",
            timestamp_ms=1_700_000_000_000,
            payload_bytes=big_sse,
            content_type="text/plain",
            sse_event="delta",
        )
        await writer.flush()
        ev = reader.get_flow_events(flow_id="sse-f1")[0]
        assert ev["is_blob"] is True
        ok_payload = reader.get_event_payload(ev["id"], decode="none", view="text")
        assert ok_payload is not None
        assert ok_payload["returned_bytes"] == 70_000

        # Delete the spilled on-disk blob file -> reader must fail closed (None -> 404), NOT return ""
        blob_files = list((tmp_path / "blobs").rglob("*"))
        blob_files = [p for p in blob_files if p.is_file()]
        assert len(blob_files) == 1
        blob_files[0].unlink()
        assert reader.get_event_payload(ev["id"], decode="none", view="text") is None
        assert reader.get_event_payload(ev["id"], decode="auto", view="auto") is None
    finally:
        await writer.close()

    # Live SSE publish must mark truncated previews with is_preview=True
    published: list[dict[str, Any]] = []
    fake_addon = GlassAddon.__new__(GlassAddon)
    fake_addon.session_id = "s1"
    fake_addon._flow_event_seq = {}
    fake_addon.writer = SimpleNamespace(enqueue_insert_event=lambda **kw: None)
    fake_addon.ws_hub = SimpleNamespace(publish_flow_event=lambda _fid, ev: published.append(ev))
    fake_flow = SimpleNamespace(id="sse-live")
    fake_events = [
        SimpleNamespace(data="short-chunk", event="delta", event_id="1", retry=None),
        SimpleNamespace(data="X" * 5000, event="delta", event_id="2", retry=None),
    ]
    fake_addon._record_sse_events(fake_flow, fake_events)
    assert len(published) == 2
    assert published[0]["is_preview"] is False
    assert published[1]["is_preview"] is True
    assert len(published[1]["payload_text"]) == 4096


def test_r1_review_redaction_compound_grpc_envelope_force_blind_and_writer_budget(tmp_path: Path) -> None:
    """Regression tests for F-01 (compound JSON/Protobuf redaction), F-02 (single-frame gRPC
    business fields named frames/trailers), F-03 (force_blind blocked under redaction), and
    F-08 (writer preview_text memory budget shedding before payload truncation)."""
    from glass_engine.redaction import redact_decoded_binary_json, redact_protobuf_decode_result
    from glass_engine.storage.writer import MAX_PENDING_QUEUE_BYTES, StorageWriter

    # F-01: Sensitive keys holding arrays or nested objects/bytes wrappers must be fully redacted
    redacted_json = redact_decoded_binary_json(
        '{"token":["secret-arr-1"],"cookie":["sid=demo"],"api_key":{"_base64":"ZGVtbw==","_len":4},"ok":"visible"}'
    )
    assert redacted_json is not None
    assert "secret-arr-1" not in redacted_json
    assert "sid=demo" not in redacted_json
    assert "ZGVtbw==" not in redacted_json
    assert "visible" in redacted_json

    pb_schema = redact_protobuf_decode_result(
        {
            "ok": True,
            "is_grpc": False,
            "frame_count": 1,
            "schema_applied": True,
            "trailers": {},
            "decoded": {
                "token": ["pb-arr-secret"],
                "api_key": {"_base64": "c2VjcmV0", "_len": 6},
                "note": "keep-me",
            },
        }
    )
    assert "pb-arr-secret" not in pb_schema["formatted_json"]
    assert "c2VjcmV0" not in pb_schema["formatted_json"]
    assert "keep-me" in pb_schema["formatted_json"]

    # F-01b: Truncated JSON text fallback must also redact sensitive arrays and nested objects
    from glass_engine.redaction import redact_body_text

    trunc_compound = redact_body_text(
        '{"token":["demo-trunc-arr"],"api_key":{"_base64":"ZGVtbw=="},"ok":"keep","pad":"' + ("x" * 50),
        "application/json",
    )
    assert "demo-trunc-arr" not in trunc_compound
    assert "ZGVtbw==" not in trunc_compound
    assert "keep" in trunc_compound

    trunc_open_tail = redact_body_text('{"password":["partial-secret-tail', "application/json")
    assert "partial-secret-tail" not in trunc_open_tail

    # F-02: Single-frame gRPC business message with fields named frames & trailers must NOT be
    # misclassified as a synthetic transport envelope
    grpc_biz = redact_protobuf_decode_result(
        {
            "ok": True,
            "is_grpc": True,
            "frame_count": 1,
            "schema_applied": True,
            "trailers": {},
            "decoded": {
                "frames": ["ok"],
                "trailers": {"token": "biz-trailer-secret", "normal": "hello"},
            },
        }
    )
    assert "biz-trailer-secret" not in grpc_biz["formatted_json"]
    assert "hello" in grpc_biz["formatted_json"]

    # F-08: preview_text counts toward queue budget and is shed before truncating raw payload bytes
    writer = StorageWriter(tmp_path / "budget.db", tmp_path / "blobs")
    try:
        # Hold pending budget just 200 bytes under cap so a 100-byte payload + 5000-byte preview exceeds cap,
        # but shedding preview_text allows the 100-byte raw payload to survive intact without truncation.
        with writer._budget_lock:
            writer._pending_bytes = MAX_PENDING_QUEUE_BYTES - 200
        raw_payload = b"\x1f\x8b" + b"X" * 98
        writer.enqueue_insert_event(
            session_id="s1",
            flow_id="f-budget",
            seq=1,
            kind="ws",
            direction="in",
            timestamp_ms=1_700_000_000_000,
            payload_bytes=raw_payload,
            ws_opcode="binary",
            preview_text="P" * 5000,
        )
        op = writer._queue.get_nowait()
        assert op.payload["preview_text"] is None
        assert op.payload["is_truncated"] is False
        assert op.payload["payload_bytes"] == raw_payload
        assert op.approx_bytes == len(raw_payload)
    finally:
        with writer._budget_lock:
            writer._pending_bytes = 0
        writer._stopped.set()
        writer._queue.put(None)
        writer._thread.join(timeout=2.0)
