"""Zero-dependency Protobuf / gRPC decoder with blind wire decoding and pure-Python .proto schema parser."""

from __future__ import annotations

import base64
import json
import logging
import math
import os
import re
import struct
import threading
import uuid
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from .rewrite_rules import url_matches_rule

logger = logging.getLogger("glass_engine.protobuf")

_SCALAR_TYPES = frozenset({
    "double",
    "float",
    "int32",
    "int64",
    "uint32",
    "uint64",
    "sint32",
    "sint64",
    "fixed32",
    "fixed64",
    "sfixed32",
    "sfixed64",
    "bool",
    "string",
    "bytes",
})

_PACKABLE_SCALARS = frozenset({
    "double",
    "float",
    "int32",
    "int64",
    "uint32",
    "uint64",
    "sint32",
    "sint64",
    "fixed32",
    "fixed64",
    "sfixed32",
    "sfixed64",
    "bool",
})


_MAX_WIRE_FIELDS = 20_000
_MAX_GRPC_FRAMES = 256
_MAX_GRPC_DECOMPRESSED_BYTES = 8 * 1024 * 1024
_MAX_DECODE_DEPTH = 16
_WIRE_MISMATCH = object()
_BASE64_BLOCK_RE = re.compile(rb"[A-Za-z0-9+/]+={0,2}")


class ProtobufWireError(ValueError):
    """Raised when bytes cannot be decoded as valid Protobuf wire format."""


def is_grpc_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    ct = content_type.split(";", 1)[0].strip().lower()
    return ct.startswith("application/grpc")


def is_protobuf_content_type(content_type: str | None) -> bool:
    if not content_type:
        return False
    ct = content_type.split(";", 1)[0].strip().lower()
    return ct in (
        "application/x-protobuf",
        "application/protobuf",
        "application/vnd.google.protobuf",
        "application/x-google-protobuf",
    ) or ct.startswith("application/grpc")


# ---------------------------------------------------------------------------
# Low-level Protobuf Wire Format Decoder (Blind + Schema-Guided)
# ---------------------------------------------------------------------------


def _read_varint(buf: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    length = len(buf)
    while pos < length:
        b = buf[pos]
        pos += 1
        if shift == 63 and b > 0x01:
            raise ProtobufWireError("Varint overflow (>64-bit)")
        result |= (b & 0x7F) << shift
        if not (b & 0x80):
            return result, pos
        shift += 7
        if shift > 63:
            raise ProtobufWireError("Varint overflow (>10 bytes)")
    raise ProtobufWireError("Truncated varint")


def _zigzag_decode(n: int) -> int:
    return (n >> 1) ^ -(n & 1)


def _to_signed_32(n: int) -> int:
    n &= 0xFFFFFFFF
    return n - 0x100000000 if n >= 0x80000000 else n


def _to_signed_64(n: int) -> int:
    n &= 0xFFFFFFFFFFFFFFFF
    return n - 0x10000000000000000 if n >= 0x8000000000000000 else n


def parse_wire_fields(buf: bytes) -> list[tuple[int, int, Any]]:
    """Decode raw Protobuf wire fields into `(field_number, wire_type, raw_value)` tuples."""
    pos = 0
    end = len(buf)
    fields: list[tuple[int, int, Any]] = []
    while pos < end:
        if len(fields) >= _MAX_WIRE_FIELDS:
            raise ProtobufWireError(f"Wire field count exceeds safety limit ({_MAX_WIRE_FIELDS})")
        tag, pos = _read_varint(buf, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07
        if field_num <= 0 or field_num > 536_870_911:
            raise ProtobufWireError(f"Invalid field number: {field_num}")
        if wire_type == 0:
            val, pos = _read_varint(buf, pos)
            fields.append((field_num, 0, val))
        elif wire_type == 1:
            if pos + 8 > end:
                raise ProtobufWireError("Truncated 64-bit fixed field")
            fields.append((field_num, 1, buf[pos : pos + 8]))
            pos += 8
        elif wire_type == 2:
            size, pos = _read_varint(buf, pos)
            if pos + size > end:
                raise ProtobufWireError("Truncated length-delimited field")
            fields.append((field_num, 2, buf[pos : pos + size]))
            pos += size
        elif wire_type == 5:
            if pos + 4 > end:
                raise ProtobufWireError("Truncated 32-bit fixed field")
            fields.append((field_num, 5, buf[pos : pos + 4]))
            pos += 4
        elif wire_type == 3:
            # Deprecated SGROUP — read until matching EGROUP (wire_type == 4)
            group_start = pos
            depth = 1
            group_steps = 0
            while pos < end and depth > 0:
                group_steps += 1
                if group_steps > _MAX_WIRE_FIELDS:
                    raise ProtobufWireError("Legacy group exceeds field limit")
                gtag, pos = _read_varint(buf, pos)
                gw = gtag & 0x07
                if gw == 0:
                    _, pos = _read_varint(buf, pos)
                elif gw == 1:
                    if pos + 8 > end:
                        raise ProtobufWireError("Truncated 64-bit field inside group")
                    pos += 8
                elif gw == 2:
                    gsz, pos = _read_varint(buf, pos)
                    if pos + gsz > end:
                        raise ProtobufWireError("Truncated length-delimited field inside group")
                    pos += gsz
                elif gw == 5:
                    if pos + 4 > end:
                        raise ProtobufWireError("Truncated 32-bit field inside group")
                    pos += 4
                elif gw == 3:
                    depth += 1
                    if depth > 32:
                        raise ProtobufWireError("Legacy protobuf group nesting too deep")
                elif gw == 4:
                    depth -= 1
                else:
                    raise ProtobufWireError(f"Unsupported wire type {gw} inside group")
            if depth != 0 or pos > end:
                raise ProtobufWireError("Unterminated legacy protobuf group")
            fields.append((field_num, 3, buf[group_start:pos]))
        else:
            raise ProtobufWireError(f"Invalid wire type: {wire_type}")
    return fields


def _looks_like_clean_utf8(raw: bytes) -> str | None:
    if not raw:
        return ""
    if b"\x00" in raw:
        return None
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    # Reject control characters other than tab / newline / CR (protobuf field tags for 1..3 are < 0x20!)
    non_printable = 0
    for ch in text:
        code = ord(ch)
        if code < 0x20 and ch not in ("\t", "\n", "\r"):
            return None
        if code == 0x7F:
            return None
        if not ch.isprintable() and ch not in ("\t", "\n", "\r"):
            non_printable += 1
    if len(text) > 0 and (non_printable / len(text)) > 0.05:
        return None
    return text


def _append_field(target: dict[str, Any], key: str, value: Any) -> None:
    if key not in target:
        target[key] = value
    elif isinstance(target[key], list):
        target[key].append(value)
    else:
        target[key] = [target[key], value]


def decode_blind_message(buf: bytes, *, depth: int = 0) -> dict[str, Any]:
    """Decode raw Protobuf bytes without a .proto schema using wire-format heuristics."""
    fields = parse_wire_fields(buf)
    result: dict[str, Any] = {}
    for field_num, wire_type, val in fields:
        key = str(field_num)
        if wire_type == 0:
            decoded: Any = val if val < (1 << 63) else _to_signed_64(val)
        elif wire_type == 1:
            u64 = struct.unpack("<Q", val)[0]
            dbl = struct.unpack("<d", val)[0]
            if math.isfinite(dbl) and (dbl == 0.0 or 1e-12 <= abs(dbl) <= 1e15):
                decoded = {"fixed64": u64, "double": round(dbl, 10)}
            else:
                decoded = u64
        elif wire_type == 5:
            u32 = struct.unpack("<I", val)[0]
            flt = struct.unpack("<f", val)[0]
            if math.isfinite(flt) and (flt == 0.0 or 1e-12 <= abs(flt) <= 1e12):
                decoded = {"fixed32": u32, "float": round(flt, 6)}
            else:
                decoded = u32
        elif wire_type == 2:
            text = _looks_like_clean_utf8(val)
            if text is not None:
                decoded = text
            elif depth < 12 and len(val) >= 2:
                try:
                    sub_fields = parse_wire_fields(val)
                    if sub_fields and all(1 <= fnum <= 50_000 for fnum, _, _ in sub_fields):
                        decoded = decode_blind_message(val, depth=depth + 1)
                    else:
                        decoded = {"_hex": val.hex(), "_base64": base64.b64encode(val).decode("ascii"), "_len": len(val)}
                except ProtobufWireError:
                    decoded = {"_hex": val.hex(), "_base64": base64.b64encode(val).decode("ascii"), "_len": len(val)}
            else:
                decoded = {"_hex": val.hex(), "_base64": base64.b64encode(val).decode("ascii"), "_len": len(val)}
        else:
            decoded = {"_group_hex": val.hex()}
        _append_field(result, key, decoded)
    return result


# ---------------------------------------------------------------------------
# gRPC 5-byte Framing Unpacker
# ---------------------------------------------------------------------------


def _decompress_bounded(
    payload: bytes,
    *,
    wbits: int,
    max_bytes: int,
    multi_member: bool = False,
    max_members: int = 64,
) -> bytes:
    if max_bytes <= 0:
        raise ValueError("Decompressed gRPC payload exceeds total safety limit")
    out_chunks: list[bytes] = []
    total = 0
    view = memoryview(payload)
    payload_len = len(payload)
    cursor = 0
    members = 0
    while cursor < payload_len:
        members += 1
        if multi_member and members > max_members:
            raise ValueError(f"Compressed gRPC frame exceeds {max_members} GZIP members")
        decomp = zlib.decompressobj(wbits)
        member_start = cursor
        reached_eof = False
        while cursor < payload_len:
            budget = (max_bytes - total) + 1
            slice_end = min(cursor + 65536, payload_len)
            chunk = decomp.decompress(view[cursor:slice_end], budget)
            if chunk:
                total += len(chunk)
                if total > max_bytes:
                    raise ValueError(f"Decompressed gRPC frame exceeds {max_bytes} byte safety limit")
                out_chunks.append(chunk)
            if decomp.unconsumed_tail:
                raise ValueError(f"Decompressed gRPC frame exceeds {max_bytes} byte safety limit")
            if decomp.eof:
                unused_len = len(decomp.unused_data)
                next_cursor = slice_end - unused_len
                if next_cursor <= member_start:
                    raise ValueError("Compressed gRPC member made no forward progress")
                cursor = next_cursor
                reached_eof = True
                break
            cursor = slice_end
        if not reached_eof:
            budget = (max_bytes - total) + 1
            tail = decomp.flush(budget)
            if tail:
                total += len(tail)
                if total > max_bytes:
                    raise ValueError(f"Decompressed gRPC frame exceeds {max_bytes} byte safety limit")
                out_chunks.append(tail)
            if not decomp.eof:
                raise ValueError("Truncated or incomplete compressed gRPC frame")
            break

        if not multi_member:
            break
        if cursor + 1 >= payload_len or view[cursor] != 0x1F or view[cursor + 1] != 0x8B:
            break
    return b"".join(out_chunks)


def _decompress_grpc_frame(
    payload: bytes,
    enc: str,
    warnings: list[str],
    *,
    max_bytes: int = _MAX_GRPC_DECOMPRESSED_BYTES,
) -> tuple[bytes, bool]:
    """Decompress a compressed gRPC/gRPC-Web frame payload. Returns `(bytes, ok)`."""
    try:
        if enc in ("", "gzip"):
            return (
                _decompress_bounded(
                    payload,
                    wbits=16 + zlib.MAX_WBITS,
                    max_bytes=max_bytes,
                    multi_member=True,
                ),
                True,
            )
        if enc == "deflate":
            try:
                return (
                    _decompress_bounded(
                        payload,
                        wbits=zlib.MAX_WBITS,
                        max_bytes=max_bytes,
                    ),
                    True,
                )
            except zlib.error:
                return (
                    _decompress_bounded(
                        payload,
                        wbits=-zlib.MAX_WBITS,
                        max_bytes=max_bytes,
                    ),
                    True,
                )
        warnings.append(f"Unsupported grpc-encoding '{enc}'; leaving frame compressed.")
        return payload, True
    except Exception as exc:  # noqa: BLE001
        warnings.append(f"Failed to decompress gRPC frame ({enc or 'gzip'}): {exc}")
        return payload, False


def _decode_grpc_web_text_base64(data: bytes) -> bytes:
    compact = re.sub(rb"\s+", b"", data)
    if not compact:
        return b""
    # gRPC-Web-Text may concatenate multiple padded base64 blocks (e.g. data frame + trailer frame)
    pos = 0
    chunks: list[bytes] = []
    for m in _BASE64_BLOCK_RE.finditer(compact):
        if m.start() != pos:
            raise ValueError("Invalid characters in grpc-web-text base64 stream")
        chunks.append(base64.b64decode(m.group(0), validate=True))
        pos = m.end()
    if pos != len(compact):
        raise ValueError("Invalid base64 padding/structure in grpc-web-text stream")
    return b"".join(chunks)


def unpack_grpc_frames(
    data: bytes,
    *,
    content_type: str | None = None,
    grpc_encoding: str | None = None,
    max_total_decompressed_bytes: int = _MAX_GRPC_DECOMPRESSED_BYTES,
) -> tuple[bool, list[bytes], dict[str, str], list[str]]:
    """Unpack gRPC / gRPC-Web length-prefixed frames with a shared total decompression budget.

    Returns `(is_grpc_framed, data_frames, trailers, warnings)`.
    """
    warnings: list[str] = []
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    raw = data
    if ct == "application/grpc-web-text" or ct.startswith("application/grpc-web-text+"):
        try:
            raw = _decode_grpc_web_text_base64(data)
        except Exception as exc:  # noqa: BLE001
            warnings.append(f"grpc-web-text base64 decode failed: {exc}")
            return False, [], {}, warnings

    if len(raw) < 5:
        return False, [], {}, warnings

    pos = 0
    frames: list[bytes] = []
    trailers: dict[str, str] = {}
    enc = (grpc_encoding or "").strip().lower()
    remaining_decompressed_budget = max(0, int(max_total_decompressed_bytes))

    while pos + 5 <= len(raw):
        flag = raw[pos]
        frame_len = int.from_bytes(raw[pos + 1 : pos + 5], "big")
        if pos + 5 + frame_len > len(raw):
            return False, [], {}, warnings
        payload = raw[pos + 5 : pos + 5 + frame_len]
        pos += 5 + frame_len

        if flag & 0x80:
            # gRPC-Web trailer frame (may also have compression bit 0x01 set)
            if flag & 0x01:
                payload, ok = _decompress_grpc_frame(
                    payload, enc, warnings, max_bytes=remaining_decompressed_budget
                )
                if not ok:
                    return False, [], trailers, warnings
                remaining_decompressed_budget -= len(payload)
            text = payload.decode("utf-8", errors="replace")
            for line in text.splitlines():
                if ":" in line:
                    k, v = line.split(":", 1)
                    trailers[k.strip()] = v.strip()
        else:
            if len(frames) >= _MAX_GRPC_FRAMES:
                warnings.append(f"gRPC frame count exceeded {_MAX_GRPC_FRAMES}; remaining frames omitted.")
                break
            if flag & 0x01:
                payload, ok = _decompress_grpc_frame(
                    payload, enc, warnings, max_bytes=remaining_decompressed_budget
                )
                if not ok:
                    return False, [], trailers, warnings
                remaining_decompressed_budget -= len(payload)
            frames.append(payload)

    if pos != len(raw) and len(frames) < _MAX_GRPC_FRAMES:
        return False, [], {}, warnings
    return True, frames, trailers, warnings


# ---------------------------------------------------------------------------
# Pure-Python .proto Schema Parser (proto2 / proto3, zero protoc dependency)
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ProtoFieldDef:
    name: str
    number: int
    field_type: str
    repeated: bool = False
    is_map: bool = False
    map_key_type: str | None = None
    map_value_type: str | None = None
    oneof_group: str | None = None


@dataclass
class ProtoMessageDef:
    full_name: str
    name: str
    fields_by_number: dict[int, ProtoFieldDef] = field(default_factory=dict)


@dataclass
class ProtoEnumDef:
    full_name: str
    name: str
    values: dict[int, str] = field(default_factory=dict)


@dataclass(slots=True)
class ProtoRpcDef:
    service: str
    method: str
    grpc_path: str
    request_type: str
    response_type: str

    def to_dict(self) -> dict[str, str]:
        return {
            "service": self.service,
            "method": self.method,
            "grpc_path": self.grpc_path,
            "request_type": self.request_type,
            "response_type": self.response_type,
        }


@dataclass
class ParsedProtoFile:
    package: str
    messages: dict[str, ProtoMessageDef]
    enums: dict[str, ProtoEnumDef]
    rpcs: list[ProtoRpcDef]


_TOKEN_RE = re.compile(
    r"""
    "(?:\\.|[^"\\])*" |
    '(?:\\.|[^'\\])*' |
    -?(?:0[xX][0-9A-Fa-f]+|0[0-7]+|\d+) |
    \.?[A-Za-z_][A-Za-z0-9_.]* |
    [{};=<>(),\[\]]
    """,
    re.VERBOSE,
)


def _parse_proto_int(tok: str) -> int:
    """Parse a Protobuf integer literal (decimal, 0x hex, or leading-0 octal per Proto3 spec)."""
    s = tok.strip()
    if not s:
        raise ValueError("Empty integer literal")
    sign = -1 if s.startswith("-") else 1
    body = s[1:] if s.startswith("-") else s
    if body.startswith(("0x", "0X")):
        return sign * int(body, 16)
    if len(body) > 1 and body.startswith("0"):
        return sign * int(body, 8)
    return sign * int(body, 10)


def _strip_proto_comments(source: str) -> str:
    # Preserve strings while stripping /* ... */ and // ...
    out: list[str] = []
    i = 0
    n = len(source)
    while i < n:
        ch = source[i]
        if ch in ('"', "'"):
            quote = ch
            out.append(ch)
            i += 1
            while i < n:
                c = source[i]
                out.append(c)
                i += 1
                if c == "\\" and i < n:
                    out.append(source[i])
                    i += 1
                elif c == quote:
                    break
        elif ch == "/" and i + 1 < n and source[i + 1] == "/":
            i += 2
            while i < n and source[i] != "\n":
                i += 1
        elif ch == "/" and i + 1 < n and source[i + 1] == "*":
            i += 2
            while i + 1 < n and not (source[i] == "*" and source[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class _ProtoParser:
    def __init__(self, source: str) -> None:
        cleaned = _strip_proto_comments(source)
        self.tokens = _TOKEN_RE.findall(cleaned)
        self.pos = 0
        self.package = ""
        self.messages: dict[str, ProtoMessageDef] = {}
        self.enums: dict[str, ProtoEnumDef] = {}
        self.rpcs: list[ProtoRpcDef] = []

    def _peek(self, offset: int = 0) -> str | None:
        idx = self.pos + offset
        return self.tokens[idx] if idx < len(self.tokens) else None

    def _next(self) -> str:
        if self.pos >= len(self.tokens):
            raise ValueError("Unexpected end of .proto definition")
        tok = self.tokens[self.pos]
        self.pos += 1
        return tok

    def _skip_statement(self) -> None:
        depth = 0
        while self.pos < len(self.tokens):
            tok = self._next()
            if tok == "{":
                depth += 1
            elif tok == "}":
                if depth > 0:
                    depth -= 1
                if depth == 0:
                    return
            elif tok == ";" and depth == 0:
                return

    def _skip_brackets(self) -> None:
        if self._peek() != "[":
            return
        depth = 0
        while self.pos < len(self.tokens):
            tok = self._next()
            if tok == "[":
                depth += 1
            elif tok == "]":
                depth -= 1
                if depth == 0:
                    return

    def parse(self) -> ParsedProtoFile:
        while self.pos < len(self.tokens):
            tok = self._peek()
            if tok in ("syntax", "edition", "import", "option"):
                self._skip_statement()
            elif tok == "package":
                self._next()
                pkg_tok = self._next()
                self.package = pkg_tok.strip(".")
                if self._peek() == ";":
                    self._next()
            elif tok == "message":
                self._parse_message(scope=self.package)
            elif tok == "enum":
                self._parse_enum(scope=self.package)
            elif tok == "service":
                self._parse_service(scope=self.package)
            else:
                self._next()
        return ParsedProtoFile(
            package=self.package,
            messages=self.messages,
            enums=self.enums,
            rpcs=self.rpcs,
        )

    def _qualify(self, scope: str, name: str) -> str:
        return f"{scope}.{name}" if scope else name

    def _parse_enum(self, *, scope: str) -> None:
        self._next()  # 'enum'
        name = self._next()
        full_name = self._qualify(scope, name)
        enum_def = ProtoEnumDef(full_name=full_name, name=name)
        if self._peek() != "{":
            self._skip_statement()
            return
        self._next()  # '{'
        while self.pos < len(self.tokens) and self._peek() != "}":
            tok = self._peek()
            if tok in ("option", "reserved"):
                self._skip_statement()
                continue
            val_name = self._next()
            if self._peek() == "=":
                self._next()
                num_str = self._next()
                try:
                    enum_def.values[_parse_proto_int(num_str)] = val_name
                except ValueError:
                    pass
                self._skip_brackets()
            if self._peek() == ";":
                self._next()
        if self._peek() != "}":
            raise ValueError(f"Unterminated enum '{name}': expected '}}'")
        self._next()
        self.enums[full_name] = enum_def

    def _parse_message(self, *, scope: str) -> None:
        self._next()  # 'message'
        name = self._next()
        full_name = self._qualify(scope, name)
        msg_def = ProtoMessageDef(full_name=full_name, name=name)
        if self._peek() != "{":
            self._skip_statement()
            return
        self._next()  # '{'
        while self.pos < len(self.tokens) and self._peek() != "}":
            tok = self._peek()
            if tok == ";":
                self._next()
                continue
            if tok in ("option", "reserved", "extensions", "extend"):
                self._skip_statement()
                continue
            if tok == "message":
                self._parse_message(scope=full_name)
                continue
            if tok == "enum":
                self._parse_enum(scope=full_name)
                continue
            if tok == "oneof":
                self._parse_oneof(msg_def)
                continue
            self._parse_field(msg_def)
        if self._peek() != "}":
            raise ValueError(f"Unterminated message '{name}': expected '}}'")
        self._next()
        self.messages[full_name] = msg_def

    def _parse_oneof(self, msg_def: ProtoMessageDef) -> None:
        self._next()  # 'oneof'
        oneof_name = self._next()
        if self._peek() != "{":
            self._skip_statement()
            return
        self._next()  # '{'
        while self.pos < len(self.tokens) and self._peek() != "}":
            if self._peek() == "option":
                self._skip_statement()
                continue
            if self._peek() == ";":
                self._next()
                continue
            self._parse_field(msg_def, oneof_group=oneof_name)
        if self._peek() != "}":
            raise ValueError(f"Unterminated oneof '{oneof_name}': expected '}}'")
        self._next()

    def _parse_field(self, msg_def: ProtoMessageDef, *, oneof_group: str | None = None) -> None:
        repeated = False
        tok = self._peek()
        if tok in ("repeated", "optional", "required"):
            repeated = tok == "repeated"
            self._next()

        if self._peek() == "map":
            self._next()  # 'map'
            if self._peek() != "<":
                raise ValueError("Expected '<' in protobuf map field")
            self._next()
            key_type = self._next()
            if self._peek() != ",":
                raise ValueError("Expected ',' in protobuf map field")
            self._next()
            val_type = self._next()
            if self._peek() != ">":
                raise ValueError("Expected '>' in protobuf map field")
            self._next()
            field_name = self._next()
            if self._peek() == "=":
                self._next()
                try:
                    num = _parse_proto_int(self._next())
                except ValueError as exc:
                    raise ValueError(f"Invalid map field number for '{field_name}'") from exc
                if not (1 <= num <= 536_870_911):
                    raise ValueError(f"Map field number out of range: {num}")
                self._skip_brackets()
                if self._peek() == ";":
                    self._next()
                msg_def.fields_by_number[num] = ProtoFieldDef(
                    name=field_name,
                    number=num,
                    field_type=f"map<{key_type},{val_type}>",
                    repeated=False,
                    is_map=True,
                    map_key_type=key_type,
                    map_value_type=val_type,
                )
            else:
                self._skip_statement()
            return

        field_type = self._next()
        if self._peek() in ("=", ";", "}", None):
            self._skip_statement()
            return
        field_name = self._next()
        if self._peek() != "=":
            self._skip_statement()
            return
        self._next()  # '='
        num_tok = self._next()
        try:
            field_num = _parse_proto_int(num_tok)
        except ValueError as exc:
            raise ValueError(f"Invalid field number '{num_tok}' for field '{field_name}'") from exc
        if not (1 <= field_num <= 536_870_911):
            raise ValueError(f"Field number out of range: {field_num}")
        self._skip_brackets()
        if self._peek() == ";":
            self._next()
        msg_def.fields_by_number[field_num] = ProtoFieldDef(
            name=field_name,
            number=field_num,
            field_type=field_type,
            repeated=repeated,
            oneof_group=oneof_group,
        )

    def _parse_service(self, *, scope: str) -> None:
        self._next()  # 'service'
        svc_name = self._next()
        full_svc = self._qualify(scope, svc_name)
        if self._peek() != "{":
            self._skip_statement()
            return
        self._next()  # '{'
        while self.pos < len(self.tokens) and self._peek() != "}":
            tok = self._peek()
            if tok == "rpc":
                self._next()
                method_name = self._next()
                req_type = self._parse_rpc_type_parens()
                if self._peek() == "returns":
                    self._next()
                res_type = self._parse_rpc_type_parens()
                if self._peek() == "{":
                    self._skip_statement()
                elif self._peek() == ";":
                    self._next()
                if req_type and res_type:
                    self.rpcs.append(
                        ProtoRpcDef(
                            service=full_svc,
                            method=method_name,
                            grpc_path=f"/{full_svc}/{method_name}",
                            request_type=req_type,
                            response_type=res_type,
                        )
                    )
            else:
                self._skip_statement()
        if self._peek() != "}":
            raise ValueError(f"Unterminated service '{svc_name}': expected '}}'")
        self._next()

    def _parse_rpc_type_parens(self) -> str:
        if self._peek() != "(":
            return ""
        self._next()
        if self._peek() == "stream":
            self._next()
        tname = self._next()
        while self.pos < len(self.tokens) and self._peek() != ")":
            self._next()
        if self._peek() == ")":
            self._next()
        return tname


def parse_proto_source(source: str) -> ParsedProtoFile:
    return _ProtoParser(source).parse()


# ---------------------------------------------------------------------------
# Schema-Guided Decoder & Persistent ProtoSchemaStore
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class ProtoMappingRule:
    id: str
    url_pattern: str
    request_message: str = ""
    response_message: str = ""
    enabled: bool = True
    is_regex: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "url_pattern": self.url_pattern,
            "request_message": self.request_message,
            "response_message": self.response_message,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> ProtoMappingRule | None:
        if not isinstance(raw, dict):
            return None
        pat = str(raw.get("url_pattern", "")).strip()
        if not pat:
            return None
        return cls(
            id=str(raw.get("id") or f"pm-{uuid.uuid4().hex[:10]}"),
            url_pattern=pat,
            request_message=str(raw.get("request_message") or "").strip(),
            response_message=str(raw.get("response_message") or "").strip(),
            enabled=bool(raw.get("enabled", True)),
            is_regex=bool(raw.get("is_regex", False)),
        )


class ProtoSchemaStore:
    """Persists imported .proto schemas and URL-to-message mappings, and decodes Protobuf/gRPC payloads."""

    def __init__(self, base_dir: Path) -> None:
        self._dir = base_dir
        self._index_path = base_dir / "index.json"
        self._lock = threading.RLock()
        self._schemas: list[dict[str, Any]] = []
        self._mappings: list[ProtoMappingRule] = []
        self._messages: dict[str, ProtoMessageDef] = {}
        self._enums: dict[str, ProtoEnumDef] = {}
        self._rpcs_by_path: dict[str, ProtoRpcDef] = {}
        self._load()

    def _load(self) -> None:
        if not self._index_path.exists():
            return
        try:
            data = json.loads(self._index_path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        if not isinstance(data, dict):
            return
        self._schemas = [s for s in data.get("schemas", []) if isinstance(s, dict) and s.get("id") and s.get("content")]
        self._mappings = [
            m for item in data.get("mappings", []) if (m := ProtoMappingRule.from_dict(item)) is not None
        ]
        self._rebuild_registry_locked()

    def _save_locked(self) -> None:
        self._dir.mkdir(parents=True, exist_ok=True)
        payload = {
            "schemas": self._schemas,
            "mappings": [m.to_dict() for m in self._mappings],
        }
        tmp = self._index_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._index_path)

    def _rebuild_registry_locked(self) -> None:
        self._messages.clear()
        self._enums.clear()
        self._rpcs_by_path.clear()
        for entry in self._schemas:
            try:
                parsed = parse_proto_source(str(entry.get("content", "")))
            except ValueError as exc:
                logger.warning("Skipping invalid persisted .proto schema '%s': %s", entry.get("name"), exc)
                entry["parse_error"] = str(exc)
                entry["package"] = ""
                entry["messages"] = []
                entry["enums"] = []
                entry["rpcs"] = []
                continue
            entry.pop("parse_error", None)
            entry["package"] = parsed.package
            entry["messages"] = sorted(parsed.messages.keys())
            entry["enums"] = sorted(parsed.enums.keys())
            entry["rpcs"] = [r.to_dict() for r in parsed.rpcs]
            self._messages.update(parsed.messages)
            self._enums.update(parsed.enums)
            for rpc in parsed.rpcs:
                self._rpcs_by_path[rpc.grpc_path] = rpc

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "schemas": [dict(s) for s in self._schemas],
                "mappings": [m.to_dict() for m in self._mappings],
                "all_messages": sorted(self._messages.keys()),
            }

    def add_schema(self, *, name: str, content: str, filename: str | None = None) -> dict[str, Any]:
        text = content.strip()
        if not text:
            raise ValueError("Proto schema content cannot be empty")
        parsed = parse_proto_source(text)
        if not parsed.messages and not parsed.enums:
            raise ValueError("No valid 'message' or 'enum' definitions found in .proto source")

        clean_name = name.strip() or (filename or "schema.proto")
        schema_id = f"proto-{uuid.uuid4().hex[:10]}"
        entry = {
            "id": schema_id,
            "name": clean_name,
            "filename": (filename or f"{clean_name}.proto").strip(),
            "content": text,
            "package": parsed.package,
            "messages": sorted(parsed.messages.keys()),
            "enums": sorted(parsed.enums.keys()),
            "rpcs": [r.to_dict() for r in parsed.rpcs],
        }
        with self._lock:
            self._schemas.append(entry)
            self._rebuild_registry_locked()
            self._save_locked()
            return self.snapshot()

    def delete_schema(self, schema_id: str) -> dict[str, Any]:
        with self._lock:
            self._schemas = [s for s in self._schemas if s.get("id") != schema_id]
            self._rebuild_registry_locked()
            self._save_locked()
            return self.snapshot()

    def replace_mappings(self, mappings: list[Any]) -> dict[str, Any]:
        parsed: list[ProtoMappingRule] = []
        for idx, item in enumerate(mappings):
            rule = ProtoMappingRule.from_dict(item)
            if rule is None:
                raise ValueError(f"Proto mapping #{idx + 1} requires a non-empty url_pattern")
            if rule.is_regex:
                try:
                    re.compile(rule.url_pattern)
                except re.error as exc:
                    raise ValueError(f"Proto mapping '{rule.url_pattern}' has invalid regex: {exc}") from exc
            parsed.append(rule)
        with self._lock:
            self._mappings = parsed
            self._save_locked()
            return self.snapshot()

    def _resolve_type(self, type_name: str, enclosing_msg: str) -> str:
        """Resolve a Protobuf type name honoring absolute `.pkg.Type` and lexical enclosing scopes."""
        if type_name.startswith("."):
            return type_name.lstrip(".")
        # Walk up enclosing scopes FIRST (innermost lexical scope shadows outer/global names)
        parts = enclosing_msg.split(".") if enclosing_msg else []
        for i in range(len(parts), 0, -1):
            candidate = ".".join(parts[:i]) + "." + type_name
            if candidate in self._messages or candidate in self._enums:
                return candidate
        # Then check global root
        if type_name in self._messages or type_name in self._enums:
            return type_name
        # Fallback: suffix match
        suffix = "." + type_name
        for full in self._messages:
            if full.endswith(suffix):
                return full
        for full in self._enums:
            if full.endswith(suffix):
                return full
        return type_name

    def resolve_message_for_flow(
        self,
        *,
        side: str,
        method: str,
        url: str,
        host: str,
        path: str,
    ) -> str | None:
        with self._lock:
            # 1. Explicit URL mapping rules take precedence
            for m in self._mappings:
                if not m.enabled:
                    continue
                if url_matches_rule(
                    pattern=m.url_pattern,
                    is_regex=m.is_regex,
                    methods=[],
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    chosen = m.request_message if side == "request" else m.response_message
                    if chosen:
                        resolved = self._resolve_type(chosen, "")
                        if resolved in self._messages:
                            return resolved

            # 2. Automatic gRPC /<pkg>.<Service>/<Method> match (case-sensitive per gRPC spec)
            clean_path = path.split("?", 1)[0]
            rpc = self._rpcs_by_path.get(clean_path)
            if rpc is not None:
                raw_type = rpc.request_type if side == "request" else rpc.response_type
                pkg_scope = rpc.service.rsplit(".", 1)[0] if "." in rpc.service else ""
                resolved = self._resolve_type(raw_type, pkg_scope)
                if resolved in self._messages:
                    return resolved
            return None

    def _default_for_type(self, ftype: str, enclosing: str) -> Any:
        if ftype == "bool":
            return False
        if ftype in ("int32", "int64", "uint32", "uint64", "sint32", "sint64", "fixed32", "sfixed32", "fixed64", "sfixed64"):
            return 0
        if ftype in ("float", "double"):
            return 0.0
        if ftype == "string":
            return ""
        if ftype == "bytes":
            return {"_base64": "", "_len": 0}
        resolved = self._resolve_type(ftype, enclosing)
        if resolved in self._enums:
            ename = self._enums[resolved].values.get(0)
            return f"{ename} (0)" if ename else 0
        if resolved in self._messages:
            return {}
        return None

    def _decode_scalar(self, ftype: str, wire_type: int, raw: Any, enclosing: str, *, depth: int = 0) -> Any:
        if ftype == "bool":
            return bool(raw) if wire_type == 0 and isinstance(raw, int) else _WIRE_MISMATCH
        if ftype == "int32":
            return _to_signed_32(int(raw)) if wire_type == 0 and isinstance(raw, int) else _WIRE_MISMATCH
        if ftype == "int64":
            return _to_signed_64(int(raw)) if wire_type == 0 and isinstance(raw, int) else _WIRE_MISMATCH
        if ftype in ("uint32", "uint64"):
            return int(raw) if wire_type == 0 and isinstance(raw, int) else _WIRE_MISMATCH
        if ftype in ("sint32", "sint64"):
            return _zigzag_decode(int(raw)) if wire_type == 0 and isinstance(raw, int) else _WIRE_MISMATCH
        if ftype == "fixed32":
            return struct.unpack("<I", raw)[0] if wire_type == 5 and isinstance(raw, bytes) and len(raw) == 4 else _WIRE_MISMATCH
        if ftype == "sfixed32":
            return struct.unpack("<i", raw)[0] if wire_type == 5 and isinstance(raw, bytes) and len(raw) == 4 else _WIRE_MISMATCH
        if ftype == "float":
            if wire_type != 5 or not isinstance(raw, bytes) or len(raw) != 4:
                return _WIRE_MISMATCH
            val = struct.unpack("<f", raw)[0]
            return val if math.isfinite(val) else str(val)
        if ftype == "fixed64":
            return struct.unpack("<Q", raw)[0] if wire_type == 1 and isinstance(raw, bytes) and len(raw) == 8 else _WIRE_MISMATCH
        if ftype == "sfixed64":
            return struct.unpack("<q", raw)[0] if wire_type == 1 and isinstance(raw, bytes) and len(raw) == 8 else _WIRE_MISMATCH
        if ftype == "double":
            if wire_type != 1 or not isinstance(raw, bytes) or len(raw) != 8:
                return _WIRE_MISMATCH
            val = struct.unpack("<d", raw)[0]
            return val if math.isfinite(val) else str(val)
        if ftype == "string":
            return raw.decode("utf-8", errors="replace") if wire_type == 2 and isinstance(raw, bytes) else _WIRE_MISMATCH
        if ftype == "bytes":
            return {"_base64": base64.b64encode(raw).decode("ascii"), "_len": len(raw)} if wire_type == 2 and isinstance(raw, bytes) else _WIRE_MISMATCH

        resolved = self._resolve_type(ftype, enclosing)
        if resolved in self._enums:
            if wire_type != 0 or not isinstance(raw, int):
                return _WIRE_MISMATCH
            ival = _to_signed_32(int(raw))
            ename = self._enums[resolved].values.get(ival)
            return f"{ename} ({ival})" if ename else ival
        if resolved in self._messages:
            if wire_type != 2 or not isinstance(raw, bytes):
                return _WIRE_MISMATCH
            return self._decode_message_locked(raw, resolved, depth=depth + 1)

        return _WIRE_MISMATCH

    def _decode_packed(self, ftype: str, raw: bytes, enclosing: str, *, max_items: int = _MAX_WIRE_FIELDS) -> list[Any]:
        items: list[Any] = []
        pos = 0
        end = len(raw)
        if ftype in ("fixed32", "sfixed32", "float"):
            if end % 4 != 0:
                raise ProtobufWireError(f"Truncated packed {ftype} field ({end} bytes)")
            if (end // 4) > max_items:
                raise ProtobufWireError(f"Packed field count exceeds limit ({_MAX_WIRE_FIELDS})")
            while pos < end:
                items.append(self._decode_scalar(ftype, 5, raw[pos : pos + 4], enclosing))
                pos += 4
        elif ftype in ("fixed64", "sfixed64", "double"):
            if end % 8 != 0:
                raise ProtobufWireError(f"Truncated packed {ftype} field ({end} bytes)")
            if (end // 8) > max_items:
                raise ProtobufWireError(f"Packed field count exceeds limit ({_MAX_WIRE_FIELDS})")
            while pos < end:
                items.append(self._decode_scalar(ftype, 1, raw[pos : pos + 8], enclosing))
                pos += 8
        else:
            while pos < end:
                if len(items) >= max_items:
                    raise ProtobufWireError(f"Packed field count exceeds limit ({_MAX_WIRE_FIELDS})")
                val, pos = _read_varint(raw, pos)
                items.append(self._decode_scalar(ftype, 0, val, enclosing))
        return items

    @staticmethod
    def _format_unknown(wtype: int, raw: Any) -> Any:
        if wtype == 2 and isinstance(raw, bytes):
            txt = _looks_like_clean_utf8(raw)
            return txt if txt is not None else {"_hex": raw.hex(), "_len": len(raw)}
        if wtype == 3 and isinstance(raw, bytes):
            return {"_group_hex": raw.hex(), "_len": len(raw)}
        if wtype in (1, 5) and isinstance(raw, bytes):
            return raw.hex()
        if isinstance(raw, bytes):
            return {"_hex": raw.hex(), "_len": len(raw)}
        return raw

    def _decode_message_locked(
        self,
        buf: bytes,
        message_name: str,
        *,
        depth: int = 0,
        target: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        msg_def = self._messages.get(message_name)
        if msg_def is None or depth >= _MAX_DECODE_DEPTH:
            if depth >= _MAX_DECODE_DEPTH:
                return {"_truncated_depth": depth, "_hex": buf[:64].hex(), "_len": len(buf)}
            return decode_blind_message(buf, depth=depth)

        fields = parse_wire_fields(buf)
        result: dict[str, Any] = target if target is not None else {}
        for fnum, wtype, raw in fields:
            fdef = msg_def.fields_by_number.get(fnum)
            if fdef is None:
                _append_field(result, f"_unknown_{fnum}", self._format_unknown(wtype, raw))
                continue

            if fdef.is_map and wtype == 2 and isinstance(raw, bytes):
                entry_fields = parse_wire_fields(raw)
                k_val: Any = self._default_for_type(fdef.map_key_type or "string", message_name)
                v_val: Any = self._default_for_type(fdef.map_value_type or "string", message_name)
                for efnum, ewtype, eraw in entry_fields:
                    if efnum == 1 and fdef.map_key_type:
                        dec_k = self._decode_scalar(fdef.map_key_type, ewtype, eraw, message_name, depth=depth)
                        if dec_k is not _WIRE_MISMATCH:
                            k_val = dec_k
                    elif efnum == 2 and fdef.map_value_type:
                        dec_v = self._decode_scalar(fdef.map_value_type, ewtype, eraw, message_name, depth=depth)
                        if dec_v is not _WIRE_MISMATCH:
                            v_val = dec_v
                bucket = result.setdefault(fdef.name, {})
                if isinstance(bucket, dict):
                    key_str = "true" if k_val is True else ("false" if k_val is False else str(k_val))
                    bucket[key_str] = v_val
                continue

            resolved_type = self._resolve_type(fdef.field_type, message_name)
            is_packable = fdef.field_type in _PACKABLE_SCALARS or resolved_type in self._enums
            if fdef.repeated and wtype == 2 and is_packable and isinstance(raw, bytes):
                bucket = result.setdefault(fdef.name, [])
                existing_len = len(bucket) if isinstance(bucket, list) else 0
                remaining_budget = max(0, _MAX_WIRE_FIELDS - existing_len)
                packed_vals = self._decode_packed(fdef.field_type, raw, message_name, max_items=remaining_budget)
                if isinstance(bucket, list):
                    bucket.extend(packed_vals)
                continue

            # For singular embedded messages appearing multiple times on the wire, decode directly
            # into the existing target dict in wire order so oneof exclusion and map key replacement
            # follow Protobuf's official merge semantics.
            if (
                not fdef.repeated
                and resolved_type in self._messages
                and wtype == 2
                and isinstance(raw, bytes)
            ):
                if fdef.oneof_group:
                    for sibling in msg_def.fields_by_number.values():
                        if sibling.oneof_group == fdef.oneof_group and sibling.name != fdef.name:
                            result.pop(sibling.name, None)
                existing_sub = result.get(fdef.name)
                if isinstance(existing_sub, dict) and "_truncated_depth" not in existing_sub:
                    result[fdef.name] = self._decode_message_locked(
                        raw, resolved_type, depth=depth + 1, target=existing_sub
                    )
                else:
                    result[fdef.name] = self._decode_message_locked(raw, resolved_type, depth=depth + 1)
                continue

            decoded_val = self._decode_scalar(fdef.field_type, wtype, raw, message_name, depth=depth)
            if decoded_val is _WIRE_MISMATCH:
                _append_field(result, f"_unknown_{fnum}", self._format_unknown(wtype, raw))
                continue

            if fdef.oneof_group:
                for sibling in msg_def.fields_by_number.values():
                    if sibling.oneof_group == fdef.oneof_group and sibling.name != fdef.name:
                        result.pop(sibling.name, None)

            if fdef.repeated:
                bucket = result.setdefault(fdef.name, [])
                if isinstance(bucket, list):
                    if len(bucket) >= _MAX_WIRE_FIELDS:
                        raise ProtobufWireError(f"Repeated field count exceeds limit ({_MAX_WIRE_FIELDS})")
                    bucket.append(decoded_val)
            else:
                result[fdef.name] = decoded_val
        return result

    def decode_payload(
        self,
        data: bytes,
        *,
        content_type: str | None = None,
        grpc_encoding: str | None = None,
        message_type: str | None = None,
        force_blind: bool = False,
        flow_context: dict[str, str] | None = None,
        max_total_decompressed_bytes: int = _MAX_GRPC_DECOMPRESSED_BYTES,
    ) -> dict[str, Any]:
        """Decode HTTP/gRPC body bytes using schema (if matched/selected) or blind wire decoding."""
        if not data:
            return {
                "ok": True,
                "is_grpc": is_grpc_content_type(content_type),
                "frame_count": 0,
                "schema_applied": False,
                "message_type": None,
                "trailers": {},
                "warnings": [],
                "decoded": {},
                "formatted_json": "{}",
                "error": None,
            }

        is_grpc = False
        frames: list[bytes] = []
        trailers: dict[str, str] = {}
        warnings: list[str] = []

        # Attempt gRPC frame unpacking if content-type indicates gRPC or payload starts with valid 5-byte frame
        explicit_grpc = is_grpc_content_type(content_type)
        if explicit_grpc or (len(data) >= 5 and data[0] in (0, 1, 0x80)):
            framed_ok, unpacked, tr, warns = unpack_grpc_frames(
                data,
                content_type=content_type,
                grpc_encoding=grpc_encoding,
                max_total_decompressed_bytes=max_total_decompressed_bytes,
            )
            if framed_ok and (explicit_grpc or unpacked):
                is_grpc = True
                frames = unpacked
                trailers = tr
                warnings.extend(warns)
            elif explicit_grpc or any("safety limit" in w or "GZIP members" in w for w in warns):
                err_detail = warns[-1] if warns else "Invalid or truncated gRPC 5-byte length-prefixed frame"
                return {
                    "ok": False,
                    "is_grpc": explicit_grpc or True,
                    "frame_count": 0,
                    "schema_applied": False,
                    "message_type": None,
                    "trailers": tr,
                    "warnings": warns,
                    "decoded": None,
                    "formatted_json": "",
                    "error": err_detail,
                }

        if not is_grpc:
            frames = [data]

        with self._lock:
            resolved_msg: str | None = None
            if not force_blind:
                if message_type:
                    cand = self._resolve_type(message_type.strip(), "")
                    if cand in self._messages:
                        resolved_msg = cand
                    else:
                        warnings.append(f"Message type '{message_type}' not found in loaded .proto schemas; falling back to blind decode.")
                elif flow_context:
                    resolved_msg = self.resolve_message_for_flow(
                        side=flow_context.get("side", "response"),
                        method=flow_context.get("method", "POST"),
                        url=flow_context.get("url", ""),
                        host=flow_context.get("host", ""),
                        path=flow_context.get("path", "/"),
                    )

            decoded_frames: list[Any] = []
            try:
                for frame_bytes in frames:
                    if not frame_bytes:
                        decoded_frames.append({})
                        continue
                    if resolved_msg is not None:
                        decoded_frames.append(self._decode_message_locked(frame_bytes, resolved_msg))
                    else:
                        decoded_frames.append(decode_blind_message(frame_bytes))
            except ProtobufWireError as exc:
                return {
                    "ok": False,
                    "is_grpc": is_grpc,
                    "frame_count": len(frames),
                    "schema_applied": resolved_msg is not None,
                    "message_type": resolved_msg,
                    "trailers": trailers,
                    "warnings": warnings,
                    "decoded": None,
                    "formatted_json": "",
                    "error": f"Not valid Protobuf wire format: {exc}",
                }

        output_obj: Any
        if is_grpc and (len(decoded_frames) > 1 or trailers):
            output_obj = {
                "frames": decoded_frames,
                **({"trailers": trailers} if trailers else {}),
            }
        elif len(decoded_frames) == 1:
            output_obj = decoded_frames[0]
        else:
            output_obj = decoded_frames

        return {
            "ok": True,
            "is_grpc": is_grpc,
            "frame_count": len(frames),
            "schema_applied": resolved_msg is not None,
            "message_type": resolved_msg,
            "trailers": trailers,
            "warnings": warnings,
            "decoded": output_obj,
            "formatted_json": json.dumps(output_obj, indent=2, ensure_ascii=False),
            "error": None,
        }
