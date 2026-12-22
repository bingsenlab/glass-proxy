"""Bounded magic-byte decompression and readability detection for WebSocket binary frames."""

from __future__ import annotations

import re
import zlib
from dataclasses import dataclass

import brotli

DEFAULT_MAX_DECOMPRESSED_BYTES = 2 * 1024 * 1024  # 2 MiB anti-zip-bomb safety cap
MAX_RAW_EVENT_DECODE_BYTES = 4 * 1024 * 1024  # 4 MiB raw input safety cap for on-demand decoding
MAX_AUTO_DECODE_RAW_BYTES = 2 * 1024 * 1024  # 2 MiB raw input cap for synchronous capture auto-preview
MAX_GZIP_MEMBERS = 64  # Cap concatenated GZIP members to prevent empty-member CPU DoS

VALID_DECODE_MODES = frozenset({"auto", "none", "gzip", "zlib", "raw_deflate", "brotli"})
VALID_EVENT_VIEWS = frozenset({"auto", "text", "hex", "protobuf"})

# Disallow C0 controls (except \t, \n, \r), DEL (0x7F), and C1 controls (0x80-0x9F).
_DISALLOWED_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]")
_PRINTABLE_SAMPLE_CHARS = 8192


class WsDecodeError(ValueError):
    """Raised when a WebSocket payload cannot be decompressed with the requested codec."""


class DecompressionLimitError(WsDecodeError):
    """Raised when decompressed output or framing exceeds the configured safety limit."""


@dataclass(slots=True)
class WsAutoDecodeResult:
    encoding: str  # "gzip" | "zlib"
    text: str
    decoded_bytes: bytes


def detect_magic_encoding(raw: bytes) -> str | None:
    """Detect GZIP or Zlib framing from magic header bytes."""
    if len(raw) < 2:
        return None
    b0 = raw[0]
    b1 = raw[1]
    if b0 == 0x1F and b1 == 0x8B:
        return "gzip"
    if b0 == 0x78 and b1 in (0x01, 0x5E, 0x9C, 0xDA) and (((b0 << 8) | b1) % 31 == 0):
        return "zlib"
    return None


def is_readable_utf8_text(data: bytes) -> str | None:
    """Return decoded UTF-8 string iff `data` is valid UTF-8 without binary control garbage."""
    if not data:
        return ""
    if b"\x00" in data:
        return None
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if _DISALLOWED_CTRL_RE.search(text):
        return None
    sample = text[:_PRINTABLE_SAMPLE_CHARS]
    if sample:
        non_printable = 0
        for ch in sample:
            if not ch.isprintable() and ch not in ("\t", "\n", "\r"):
                non_printable += 1
        if (non_printable / len(sample)) > 0.05:
            return None
    return text


def _decompress_zlib_strict(
    raw: bytes,
    *,
    wbits: int,
    max_bytes: int,
    max_input_bytes: int = MAX_RAW_EVENT_DECODE_BYTES,
    multi_member: bool = False,
    max_members: int = MAX_GZIP_MEMBERS,
    allow_sync_flush_tail: bool = False,
) -> bytes:
    if not raw:
        raise WsDecodeError("Empty compressed payload")
    if max_bytes <= 0:
        raise DecompressionLimitError("Decompression byte limit must be positive")
    if len(raw) > max_input_bytes:
        raise DecompressionLimitError(f"Compressed input exceeds {max_input_bytes} byte safety limit")

    out_chunks: list[bytes] = []
    total = 0
    view = memoryview(raw)
    raw_len = len(raw)
    cursor = 0
    members = 0

    while cursor < raw_len:
        members += 1
        if multi_member and members > max_members:
            raise DecompressionLimitError(f"Compressed stream exceeds {max_members} member safety limit")

        decomp = zlib.decompressobj(wbits)
        member_start = cursor
        reached_eof = False

        while cursor < raw_len:
            budget = (max_bytes - total) + 1
            slice_end = min(cursor + 65536, raw_len)
            try:
                chunk = decomp.decompress(view[cursor:slice_end], budget)
            except zlib.error as exc:
                raise WsDecodeError(f"Decompression failed: {exc}") from exc
            if chunk:
                if total + len(chunk) > max_bytes:
                    raise DecompressionLimitError(f"Decompressed payload exceeds {max_bytes} byte safety limit")
                out_chunks.append(chunk)
                total += len(chunk)
            if decomp.unconsumed_tail:
                raise DecompressionLimitError(f"Decompressed payload exceeds {max_bytes} byte safety limit")
            if decomp.eof:
                unused_len = len(decomp.unused_data)
                next_cursor = slice_end - unused_len
                if next_cursor <= member_start:
                    raise WsDecodeError("Compressed member made no forward progress")
                cursor = next_cursor
                reached_eof = True
                break
            cursor = slice_end

        if not reached_eof:
            if allow_sync_flush_tail:
                # RFC 7692 permessage-deflate frames end on a Z_SYNC_FLUSH boundary with the trailing
                # 4-byte marker (00 00 ff ff) stripped. At a genuine sync-flush boundary, feeding the
                # 4-byte empty-stored-block trailer followed by an empty final block (03 00) produces
                # ZERO extra data bytes and reaches EOF cleanly; truncated stored blocks instead echo
                # the injected bytes into output or fail to reach EOF.
                try:
                    sync_chunk = decomp.decompress(b"\x00\x00\xff\xff", 1)
                except zlib.error as exc:
                    raise WsDecodeError(f"Decompression failed: {exc}") from exc
                if sync_chunk or decomp.unconsumed_tail:
                    raise WsDecodeError("Truncated raw deflate stream (not at sync-flush boundary)")
                try:
                    final_chunk = decomp.decompress(b"\x03\x00", 1)
                except zlib.error as exc:
                    raise WsDecodeError(f"Decompression failed: {exc}") from exc
                if final_chunk or decomp.unconsumed_tail or not decomp.eof or decomp.unused_data:
                    raise WsDecodeError("Truncated raw deflate stream before EOF")
                try:
                    tail = decomp.flush(1)
                except zlib.error as exc:
                    raise WsDecodeError(f"Decompression failed: {exc}") from exc
                if tail:
                    raise WsDecodeError("Truncated raw deflate stream produced trailing bytes")
            else:
                budget = (max_bytes - total) + 1
                try:
                    tail = decomp.flush(budget)
                except zlib.error as exc:
                    raise WsDecodeError(f"Decompression failed: {exc}") from exc
                if tail:
                    if total + len(tail) > max_bytes:
                        raise DecompressionLimitError(f"Decompressed payload exceeds {max_bytes} byte safety limit")
                    out_chunks.append(tail)
                    total += len(tail)
                if not decomp.eof:
                    raise WsDecodeError("Truncated compressed stream before EOF")
            break

        if not multi_member:
            break
        if cursor + 1 >= raw_len or view[cursor] != 0x1F or view[cursor + 1] != 0x8B:
            break

    return b"".join(out_chunks)


def _decompress_brotli_strict(
    raw: bytes,
    *,
    max_bytes: int,
    max_input_bytes: int = MAX_RAW_EVENT_DECODE_BYTES,
) -> bytes:
    if not raw:
        raise WsDecodeError("Empty brotli payload")
    if max_bytes <= 0:
        raise DecompressionLimitError("Decompression byte limit must be positive")
    if len(raw) > max_input_bytes:
        raise DecompressionLimitError(f"Compressed input exceeds {max_input_bytes} byte safety limit")

    decomp = brotli.Decompressor()
    out_chunks: list[bytes] = []
    total = 0
    pos = 0
    step = 65536
    view = memoryview(raw)
    raw_len = len(raw)

    while True:
        limit = min(65536, (max_bytes - total) + 1)
        try:
            if decomp.can_accept_more_data() and pos < raw_len:
                slice_end = min(pos + step, raw_len)
                chunk = decomp.process(view[pos:slice_end], limit)
                pos = slice_end
            else:
                chunk = decomp.process(b"", limit)
        except brotli.error as exc:
            raise WsDecodeError(f"Brotli decompression failed: {exc}") from exc

        if chunk:
            if total + len(chunk) > max_bytes:
                raise DecompressionLimitError(f"Decompressed payload exceeds {max_bytes} byte safety limit")
            out_chunks.append(chunk)
            total += len(chunk)
        if decomp.is_finished():
            break
        if not chunk and pos >= raw_len and decomp.can_accept_more_data():
            raise WsDecodeError("Truncated brotli stream before finish")

    return b"".join(out_chunks)


def decompress_bytes(
    raw: bytes,
    encoding: str,
    *,
    max_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_input_bytes: int = MAX_RAW_EVENT_DECODE_BYTES,
    max_members: int = MAX_GZIP_MEMBERS,
) -> bytes:
    """Strictly bounded decompression for `gzip`, `zlib`, `raw_deflate`, and `brotli`."""
    if encoding == "gzip":
        return _decompress_zlib_strict(
            raw,
            wbits=16 + zlib.MAX_WBITS,
            max_bytes=max_bytes,
            max_input_bytes=max_input_bytes,
            multi_member=True,
            max_members=max_members,
        )
    if encoding == "zlib":
        return _decompress_zlib_strict(
            raw,
            wbits=zlib.MAX_WBITS,
            max_bytes=max_bytes,
            max_input_bytes=max_input_bytes,
            multi_member=False,
        )
    if encoding == "raw_deflate":
        return _decompress_zlib_strict(
            raw,
            wbits=-zlib.MAX_WBITS,
            max_bytes=max_bytes,
            max_input_bytes=max_input_bytes,
            multi_member=False,
            allow_sync_flush_tail=True,
        )
    if encoding == "brotli":
        return _decompress_brotli_strict(raw, max_bytes=max_bytes, max_input_bytes=max_input_bytes)
    raise WsDecodeError(f"Unsupported decode mode: {encoding}")


def try_auto_decode_ws_frame(
    raw: bytes,
    *,
    max_bytes: int = DEFAULT_MAX_DECOMPRESSED_BYTES,
    max_input_bytes: int = MAX_AUTO_DECODE_RAW_BYTES,
    max_members: int = MAX_GZIP_MEMBERS,
) -> WsAutoDecodeResult | None:
    """Attempt bounded GZIP/Zlib magic decompression of a binary WS frame into readable UTF-8 text.

    Returns `None` (silent fallback to raw binary) when magic headers do not match,
    input/member/output limits are exceeded, decompression fails, or output is not readable UTF-8 text.
    """
    if len(raw) > max_input_bytes:
        return None
    encoding = detect_magic_encoding(raw)
    if encoding is None:
        return None
    try:
        decoded_bytes = decompress_bytes(
            raw,
            encoding,
            max_bytes=max_bytes,
            max_input_bytes=max_input_bytes,
            max_members=max_members,
        )
    except WsDecodeError:
        return None
    text = is_readable_utf8_text(decoded_bytes)
    if text is None:
        return None
    return WsAutoDecodeResult(encoding=encoding, text=text, decoded_bytes=decoded_bytes)
