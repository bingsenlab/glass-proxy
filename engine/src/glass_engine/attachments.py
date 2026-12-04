"""Multipart form-data and media/file attachment inspection and extraction."""

from __future__ import annotations

import base64
import codecs
from collections import OrderedDict
import hashlib
import mimetypes
import re
import struct
import threading
from dataclasses import dataclass
from typing import Any
from urllib.parse import quote, unquote, urlsplit

MAX_ATTACHMENT_BODY_BYTES = 64 * 1024 * 1024  # 64 MiB upper cap matching HAR import limit
MAX_TEXT_FIELD_PREVIEW_CHARS = 16_384
MAX_TEXT_ATTACHMENT_PREVIEW_BYTES = 262_144

_MIME_ALIASES: dict[str, str] = {
    "image/jpg": "image/jpeg",
    "image/pjpeg": "image/jpeg",
    "image/x-png": "image/png",
    "image/x-ms-bmp": "image/bmp",
    "image/vnd.microsoft.icon": "image/x-icon",
    "image/ico": "image/x-icon",
    "audio/x-wav": "audio/wav",
    "audio/wave": "audio/wav",
    "audio/mp3": "audio/mpeg",
    "audio/x-m4a": "audio/mp4",
    "application/x-pdf": "application/pdf",
    "application/x-zip-compressed": "application/zip",
    "application/x-gzip": "application/gzip",
}

_MIME_TO_EXT: dict[str, str] = {
    "image/jpeg": ".jpg",
    "image/png": ".png",
    "image/gif": ".gif",
    "image/webp": ".webp",
    "image/bmp": ".bmp",
    "image/x-icon": ".ico",
    "image/svg+xml": ".svg",
    "image/avif": ".avif",
    "image/heic": ".heic",
    "image/heif": ".heif",
    "image/tiff": ".tiff",
    "video/mp4": ".mp4",
    "video/quicktime": ".mov",
    "video/webm": ".webm",
    "video/x-matroska": ".mkv",
    "video/x-msvideo": ".avi",
    "audio/mpeg": ".mp3",
    "audio/wav": ".wav",
    "audio/ogg": ".ogg",
    "audio/flac": ".flac",
    "audio/mp4": ".m4a",
    "audio/webm": ".weba",
    "application/pdf": ".pdf",
    "application/zip": ".zip",
    "application/gzip": ".gz",
    "application/x-7z-compressed": ".7z",
    "application/vnd.rar": ".rar",
    "application/wasm": ".wasm",
    "application/json": ".json",
    "application/xml": ".xml",
    "text/plain": ".txt",
    "text/html": ".html",
    "text/csv": ".csv",
    "application/octet-stream": ".bin",
}

_ZIP_DERIVED_EXTS = {
    ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
    ".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
    ".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
    ".apk": "application/vnd.android.package-archive",
    ".ipa": "application/octet-stream",
    ".jar": "application/java-archive",
    ".epub": "application/epub+zip",
}

_EXPLICIT_FILE_MIMES = (
    "application/pdf",
    "application/octet-stream",
    "binary/octet-stream",
    "application/zip",
    "application/gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/vnd.rar",
    "application/wasm",
    "application/msword",
    "application/vnd.ms-",
    "application/vnd.openxmlformats-",
    "application/vnd.android.package-archive",
    "font/",
)

_TEXT_MIME_PREFIXES = (
    "text/",
    "application/json",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/ecmascript",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "application/x-www-form-urlencoded",
    "application/graphql",
)

_SHARED_CONTAINER_COMPAT: dict[str, frozenset[str]] = {
    "audio/ogg": frozenset({"audio/ogg", "video/ogg", "application/ogg"}),
    "video/webm": frozenset({"video/webm", "audio/webm"}),
    "video/mp4": frozenset({"video/mp4", "audio/mp4"}),
    "video/x-matroska": frozenset({"video/x-matroska", "audio/x-matroska"}),
}

_PARAM_RE = re.compile(r';\s*([A-Za-z0-9!#$%&\'*+.^_`|~-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^;\s]+))')
_SVG_TAG_RE = re.compile(r"<svg\b([^>]*)>", re.IGNORECASE | re.DOTALL)
_SVG_ATTR_RE = re.compile(r'\b(width|height|viewBox)\s*=\s*["\']([^"\']+)["\']', re.IGNORECASE)
_NUM_PX_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*(?:px)?\s*$", re.IGNORECASE)
_BOUNDARY_LINE_RE = re.compile(rb"^--([A-Za-z0-9'()+_,\-./:=?]{4,128})[ \t]*\r?\n")


def normalize_mime(content_type: str | None) -> str:
    if not content_type:
        return ""
    base = content_type.split(";", 1)[0].strip().lower()
    return _MIME_ALIASES.get(base, base)


def is_proto_mime(content_type: str | None) -> bool:
    mime = normalize_mime(content_type)
    return mime.startswith("application/grpc") or "protobuf" in mime


def is_text_mime(mime: str) -> bool:
    if not mime:
        return False
    if mime == "image/svg+xml":
        return False
    return any(mime == p or mime.startswith(p) for p in _TEXT_MIME_PREFIXES) or mime.endswith("+json") or mime.endswith("+xml")


def _is_utf8_text(data: bytes) -> bool:
    if not data:
        return True
    sample = data[:4096]
    if b"\x00" in sample:
        return False
    decoder = codecs.getincrementaldecoder("utf-8")("strict")
    try:
        decoder.decode(sample, final=len(data) <= 4096)
        return True
    except UnicodeDecodeError:
        return False


def sniff_mime(data: bytes) -> str | None:
    """Detect common image, media, document, and archive MIME types from magic bytes."""
    if not data:
        return None
    n = len(data)

    if data.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    if data.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if data.startswith((b"GIF87a", b"GIF89a")):
        return "image/gif"
    if n >= 12 and data[:4] == b"RIFF":
        tag = data[8:12]
        if tag == b"WEBP":
            return "image/webp"
        if tag == b"WAVE":
            return "audio/wav"
        if tag == b"AVI ":
            return "video/x-msvideo"
    if n >= 26 and data[:2] == b"BM":
        # Validate dib header size to avoid false positives on short text starting with "BM"
        dib_size = struct.unpack("<I", data[14:18])[0]
        if dib_size in (12, 40, 52, 56, 108, 124):
            return "image/bmp"
    if n >= 22 and data[:4] == b"\x00\x00\x01\x00":
        count = struct.unpack("<H", data[4:6])[0]
        if 1 <= count <= 256:
            return "image/x-icon"
    if n >= 12 and data[4:8] == b"ftyp":
        box_size = struct.unpack(">I", data[0:4])[0]
        end = min(n, box_size if 12 <= box_size <= 128 else 32)
        brands = [data[8:12]]
        for pos in range(16, end - 3, 4):
            brands.append(data[pos : pos + 4])
        brand_set = set(brands)
        if brand_set & {b"avif", b"avis"}:
            return "image/avif"
        if brand_set & {b"heic", b"heix", b"hevc", b"hevx", b"mif1", b"msf1"}:
            return "image/heic"
        if b"M4A " in brand_set:
            return "audio/mp4"
        if b"qt  " in brand_set:
            return "video/quicktime"
        if brand_set & {b"isom", b"iso2", b"mp41", b"mp42", b"M4V ", b"mp71"}:
            return "video/mp4"
    if data.startswith((b"II*\x00", b"MM\x00*")):
        return "image/tiff"
    if data.startswith(b"%PDF-"):
        return "application/pdf"
    if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
        return "application/zip"
    if data.startswith(b"\x1f\x8b\x08"):
        return "application/gzip"
    if data.startswith(b"7z\xbc\xaf'\x1c"):
        return "application/x-7z-compressed"
    if data.startswith((b"Rar!\x1a\x07\x00", b"Rar!\x1a\x07\x01\x00")):
        return "application/vnd.rar"
    if data.startswith(b"\x1a\x45\xdf\xa3"):
        return "video/webm" if b"webm" in data[:64].lower() else "video/x-matroska"
    if data.startswith(b"OggS"):
        return "audio/ogg"
    if data.startswith(b"fLaC"):
        return "audio/flac"
    if data.startswith(b"ID3"):
        return "audio/mpeg"
    if data.startswith(b"\x00asm"):
        return "application/wasm"

    # Text-based SVG sniff
    head = data[:1024].lstrip(b"\xef\xbb\xbf \t\r\n")
    head_low = head.lower()
    if head_low.startswith(b"<svg") or (
        head_low.startswith((b"<?xml", b"<!doctype svg", b"<!--")) and b"<svg" in head_low
    ):
        return "image/svg+xml"

    return None


def extract_image_dimensions(data: bytes, mime: str) -> tuple[int | None, int | None]:
    """Extract (width, height) from common image headers without external dependencies."""
    if not data:
        return None, None
    n = len(data)

    # PNG
    if n >= 24 and data[:8] == b"\x89PNG\r\n\x1a\n" and data[12:16] == b"IHDR":
        w, h = struct.unpack(">II", data[16:24])
        if 0 < w <= 100_000 and 0 < h <= 100_000:
            return w, h

    # GIF
    if n >= 10 and data[:6] in (b"GIF87a", b"GIF89a"):
        w, h = struct.unpack("<HH", data[6:10])
        if 0 < w <= 100_000 and 0 < h <= 100_000:
            return w, h

    # BMP
    if n >= 26 and data[:2] == b"BM":
        w, h = struct.unpack("<ii", data[18:26])
        w, h = abs(w), abs(h)
        if 0 < w <= 100_000 and 0 < h <= 100_000:
            return w, h

    # JPEG
    if n >= 4 and data[:2] == b"\xff\xd8":
        pos = 2
        while pos + 1 < n:
            if data[pos] != 0xFF:
                pos += 1
                continue
            while pos < n and data[pos] == 0xFF:
                pos += 1
            if pos >= n:
                break
            marker = data[pos]
            pos += 1
            # Standalone markers without length
            if marker == 0xD9 or marker == 0xDA:  # EOI or SOS
                break
            if marker == 0x01 or (0xD0 <= marker <= 0xD8):
                continue
            if pos + 2 > n:
                break
            seg_len = struct.unpack(">H", data[pos : pos + 2])[0]
            if seg_len < 2 or pos + seg_len > n:
                break
            if marker in (0xC0, 0xC1, 0xC2, 0xC3, 0xC5, 0xC6, 0xC7, 0xC9, 0xCA, 0xCB, 0xCD, 0xCE, 0xCF):
                if seg_len >= 7:
                    h, w = struct.unpack(">HH", data[pos + 3 : pos + 7])
                    if 0 < w <= 100_000 and 0 < h <= 100_000:
                        return w, h
                break
            pos += seg_len

    # WebP
    if n >= 30 and data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        chunk = data[12:16]
        if chunk == b"VP8X" and n >= 30:
            w = 1 + int.from_bytes(data[24:27], "little")
            h = 1 + int.from_bytes(data[27:30], "little")
            if 0 < w <= 100_000 and 0 < h <= 100_000:
                return w, h
        elif chunk == b"VP8 " and n >= 30 and data[23:26] == b"\x9d\x01\x2a":
            w = struct.unpack("<H", data[26:28])[0] & 0x3FFF
            h = struct.unpack("<H", data[28:30])[0] & 0x3FFF
            if 0 < w <= 100_000 and 0 < h <= 100_000:
                return w, h
        elif chunk == b"VP8L" and n >= 25 and data[20] == 0x2F:
            bits = struct.unpack("<I", data[21:25])[0]
            w = (bits & 0x3FFF) + 1
            h = ((bits >> 14) & 0x3FFF) + 1
            if 0 < w <= 100_000 and 0 < h <= 100_000:
                return w, h

    # SVG
    if mime == "image/svg+xml":
        try:
            head_text = data[:4096].decode("utf-8", errors="ignore")
            m = _SVG_TAG_RE.search(head_text)
            if m:
                attrs = {k.lower(): v for k, v in _SVG_ATTR_RE.findall(m.group(1))}
                w_match = _NUM_PX_RE.match(attrs.get("width", ""))
                h_match = _NUM_PX_RE.match(attrs.get("height", ""))
                if w_match and h_match:
                    w = int(round(float(w_match.group(1))))
                    h = int(round(float(h_match.group(1))))
                    if 0 < w <= 100_000 and 0 < h <= 100_000:
                        return w, h
                vb = attrs.get("viewbox", "").replace(",", " ").split()
                if len(vb) == 4:
                    w = int(round(float(vb[2])))
                    h = int(round(float(vb[3])))
                    if 0 < w <= 100_000 and 0 < h <= 100_000:
                        return w, h
        except Exception:  # noqa: BLE001
            pass

    return None, None


def _parse_header_params(header_value: str) -> tuple[str, dict[str, str]]:
    """Parse RFC 6266 / RFC 5987 header parameters (e.g. Content-Disposition, Content-Type)."""
    main = header_value.split(";", 1)[0].strip().lower()
    params: dict[str, str] = {}
    for m in _PARAM_RE.finditer(header_value):
        key = m.group(1).lower()
        if m.group(2) is not None:
            # Unescape quoted-string backslash escapes
            val = re.sub(r"\\(.)", r"\1", m.group(2))
        else:
            val = m.group(3) or ""
        params[key] = val

    # Decode RFC 5987 ext-value parameters (e.g. filename*=UTF-8''%E5%A4%B4%E5%83%8F.png)
    for key, val in list(params.items()):
        if key.endswith("*"):
            base_key = key[:-1]
            decoded = _decode_rfc5987(val)
            if decoded is not None:
                params[base_key] = decoded
    return main, params


def _decode_rfc5987(raw: str) -> str | None:
    parts = raw.split("'", 2)
    if len(parts) == 3:
        charset = parts[0].strip() or "utf-8"
        encoded_val = parts[2]
        try:
            return unquote(encoded_val, encoding=charset, errors="replace")
        except LookupError:
            return unquote(encoded_val, encoding="utf-8", errors="replace")
    return unquote(raw, encoding="utf-8", errors="replace")


def _extract_boundary(content_type: str | None, data: bytes) -> str | None:
    if content_type:
        main, params = _parse_header_params(content_type)
        if main.startswith("multipart/"):
            b = params.get("boundary", "").strip()
            if b:
                return b

    # Conservative fallback: detect raw multipart body even if Content-Type header lost boundary
    m = _BOUNDARY_LINE_RE.match(data[:200])
    if m:
        candidate = m.group(1).decode("latin-1")
        if b"content-disposition:" in data[:1024].lower():
            return candidate
    return None


def _parse_part_headers(header_block: bytes) -> list[list[str]]:
    headers: list[list[str]] = []
    if not header_block:
        return headers
    lines = header_block.replace(b"\r\n", b"\n").split(b"\n")
    for raw_line in lines:
        if not raw_line:
            continue
        if raw_line[:1] in (b" ", b"\t") and headers:
            headers[-1][1] = f"{headers[-1][1]} {raw_line.decode('utf-8', errors='replace').strip()}"
            continue
        sep = raw_line.find(b":")
        if sep <= 0:
            continue
        name = raw_line[:sep].decode("latin-1", errors="replace").strip()
        value = raw_line[sep + 1 :].decode("utf-8", errors="replace").strip()
        if name:
            headers.append([name, value])
    return headers


def _get_header(headers: list[list[str]], name: str) -> str | None:
    target = name.lower()
    for k, v in headers:
        if k.lower() == target:
            return v
    return None


def resolve_effective_content_type(
    content_type: str | None,
    headers: list[list[str]],
) -> str | None:
    """Prefer the full raw Content-Type header when body metadata stripped parameters (e.g. HAR imports)."""
    header_ct = _get_header(headers, "content-type")
    if header_ct:
        if not content_type:
            return header_ct
        if ";" in header_ct and ";" not in content_type:
            return header_ct
        if "boundary=" in header_ct.lower() and "boundary=" not in content_type.lower():
            return header_ct
    return content_type


@dataclass(slots=True)
class ParsedMultipartPart:
    index: int
    headers: list[list[str]]
    field_name: str | None
    filename: str | None
    content_type: str | None
    data: bytes
    payload_start: int
    payload_end: int
    is_base64: bool


@dataclass(slots=True)
class MultipartPartSpan:
    index: int
    payload_start: int
    payload_end: int
    is_base64: bool
    detected_mime: str
    filename: str


class MultipartIndexCache:
    """Bounded thread-safe LRU mapping (flow_id, side, sha256, total_bytes) -> part byte spans."""

    def __init__(self, max_entries: int = 32) -> None:
        self._max_entries = max(1, max_entries)
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str, str | None, int], list[MultipartPartSpan]] = OrderedDict()

    def get(self, key: tuple[str, str, str | None, int]) -> list[MultipartPartSpan] | None:
        with self._lock:
            val = self._entries.get(key)
            if val is not None:
                self._entries.move_to_end(key)
            return val

    def put(self, key: tuple[str, str, str | None, int], spans: list[MultipartPartSpan]) -> None:
        with self._lock:
            self._entries[key] = spans
            self._entries.move_to_end(key)
            while len(self._entries) > self._max_entries:
                self._entries.popitem(last=False)


def decode_part_slice(raw_slice: bytes, span: MultipartPartSpan) -> tuple[bytes, str, str]:
    payload = raw_slice
    if span.is_base64 and payload.strip():
        try:
            payload = base64.b64decode(payload, validate=False)
        except Exception:  # noqa: BLE001
            pass
    return payload, span.detected_mime, span.filename


def parse_multipart_parts(data: bytes, boundary: str) -> list[ParsedMultipartPart]:
    """Binary-safe RFC 2046 multipart splitter tolerant of CRLF/LF line endings."""
    delim = b"--" + boundary.encode("latin-1", errors="ignore")
    if len(delim) <= 2:
        return []

    positions: list[tuple[int, int, bool]] = []
    search_start = 0
    n = len(data)
    delim_len = len(delim)

    while search_start < n:
        idx = data.find(delim, search_start)
        if idx == -1:
            break
        # Delimiter must sit at offset 0 or right after a newline
        at_line_start = idx == 0 or data[idx - 1 : idx] == b"\n"
        if not at_line_start:
            search_start = idx + 1
            continue

        after = idx + delim_len
        is_closing = data[after : after + 2] == b"--"
        if is_closing:
            positions.append((idx, after + 2, True))
            break

        # Skip optional linear whitespace before CRLF/LF
        cursor = after
        while cursor < n and data[cursor : cursor + 1] in (b" ", b"\t"):
            cursor += 1
        if data[cursor : cursor + 2] == b"\r\n":
            positions.append((idx, cursor + 2, False))
            search_start = cursor + 2
        elif data[cursor : cursor + 1] == b"\n":
            positions.append((idx, cursor + 1, False))
            search_start = cursor + 1
        else:
            search_start = idx + 1

    parts: list[ParsedMultipartPart] = []
    for i, (_start, body_start, is_closing) in enumerate(positions):
        if is_closing:
            break
        if i + 1 < len(positions):
            next_delim_start = positions[i + 1][0]
            # Strip the single line break preceding the next boundary delimiter
            if next_delim_start >= 2 and data[next_delim_start - 2 : next_delim_start] == b"\r\n":
                part_end = next_delim_start - 2
            elif next_delim_start >= 1 and data[next_delim_start - 1 : next_delim_start] == b"\n":
                part_end = next_delim_start - 1
            else:
                part_end = next_delim_start
        else:
            # Truncated / missing closing delimiter: keep trailing bytes up to end
            part_end = n

        if part_end < body_start:
            part_end = body_start
        raw_part = data[body_start:part_end]

        # Split part headers and part body while tracking exact byte offsets in `data`
        sep_crlf = raw_part.find(b"\r\n\r\n")
        sep_lf = raw_part.find(b"\n\n")
        if sep_crlf != -1 and (sep_lf == -1 or sep_crlf < sep_lf):
            header_block = raw_part[:sep_crlf]
            payload_rel_start = sep_crlf + 4
        elif sep_lf != -1:
            header_block = raw_part[:sep_lf]
            payload_rel_start = sep_lf + 2
        else:
            header_block = b""
            payload_rel_start = 0

        payload_start = body_start + payload_rel_start
        payload_end = part_end
        payload = data[payload_start:payload_end]

        headers = _parse_part_headers(header_block)
        disp = _get_header(headers, "content-disposition")
        field_name: str | None = None
        filename: str | None = None
        if disp:
            _, disp_params = _parse_header_params(disp)
            field_name = disp_params.get("name") or None
            raw_fn = disp_params.get("filename")
            if raw_fn is not None:
                # Keep only basename for display & export safety
                cleaned_fn = raw_fn.replace("\\", "/").rsplit("/", 1)[-1].strip()
                filename = cleaned_fn or raw_fn.strip() or None

        part_ct = _get_header(headers, "content-type")
        cte = (_get_header(headers, "content-transfer-encoding") or "").strip().lower()
        is_base64 = cte == "base64"
        if is_base64 and payload.strip():
            try:
                payload = base64.b64decode(payload, validate=False)
            except Exception:  # noqa: BLE001
                pass

        parts.append(
            ParsedMultipartPart(
                index=len(parts),
                headers=headers,
                field_name=field_name,
                filename=filename,
                content_type=part_ct,
                data=payload,
                payload_start=payload_start,
                payload_end=payload_end,
                is_base64=is_base64,
            )
        )

    return parts


def _resolve_mime(data: bytes, declared_ct: str | None, filename: str | None) -> str:
    declared = normalize_mime(declared_ct)
    sniffed = sniff_mime(data)

    ext = ""
    if filename and "." in filename:
        ext = "." + filename.rsplit(".", 1)[-1].lower()

    # Preserve specific ZIP-based document/package MIME types when filename/header identifies them
    if sniffed == "application/zip":
        if ext in _ZIP_DERIVED_EXTS:
            return _ZIP_DERIVED_EXTS[ext]
        if declared and declared not in ("application/octet-stream", "binary/octet-stream"):
            return declared
        return sniffed

    # Preserve compatible audio/video declarations for shared container formats (Ogg, WebM, MP4, Matroska)
    if sniffed in _SHARED_CONTAINER_COMPAT and declared in _SHARED_CONTAINER_COMPAT[sniffed]:
        return declared

    if sniffed:
        return sniffed

    if declared and declared not in ("application/octet-stream", "binary/octet-stream"):
        return declared

    if filename:
        guessed, _ = mimetypes.guess_type(filename)
        if guessed:
            return normalize_mime(guessed)

    if declared:
        return declared

    return "text/plain" if _is_utf8_text(data) else "application/octet-stream"


def _classify_attachment_kind(mime: str, data: bytes) -> tuple[str, bool]:
    if mime.startswith("image/"):
        return "image", True
    if mime.startswith("video/"):
        return "video", mime in ("video/mp4", "video/webm", "video/quicktime", "video/ogg")
    if mime.startswith("audio/"):
        return "audio", mime in ("audio/mpeg", "audio/wav", "audio/ogg", "audio/mp4", "audio/webm", "audio/flac", "audio/aac")
    if mime == "application/pdf":
        return "pdf", False
    if is_text_mime(mime) and _is_utf8_text(data):
        return "text", len(data) <= MAX_TEXT_ATTACHMENT_PREVIEW_BYTES
    return "binary", False


def _ensure_extension(filename: str, mime: str) -> str:
    ext = _MIME_TO_EXT.get(mime)
    if not ext:
        guessed = mimetypes.guess_extension(mime)
        ext = guessed or ""
    if "." in filename and not filename.endswith("."):
        return filename
    return f"{filename}{ext}" if ext else filename


def _derive_filename(
    *,
    explicit_filename: str | None,
    field_name: str | None,
    url: str | None,
    side: str,
    mime: str,
) -> str:
    if explicit_filename and explicit_filename.strip():
        return explicit_filename.strip()

    if url:
        path = unquote(urlsplit(url).path or "")
        last_seg = path.rstrip("/").rsplit("/", 1)[-1].strip()
        if last_seg and last_seg not in (".", "..") and len(last_seg) <= 96:
            safe_seg = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", last_seg).strip("._")
            if safe_seg:
                return _ensure_extension(safe_seg, mime)

    stem = field_name or f"{side}-attachment"
    safe_stem = re.sub(r"[^A-Za-z0-9._\-\u4e00-\u9fff]+", "_", stem).strip("._") or "attachment"
    return _ensure_extension(safe_stem, mime)


def _build_attachment_meta(
    *,
    att_id: str,
    part_index: int | None,
    field_name: str | None,
    explicit_filename: str | None,
    declared_ct: str | None,
    data: bytes,
    headers: list[list[str]],
    url: str | None,
    side: str,
) -> dict[str, Any]:
    detected_mime = _resolve_mime(data, declared_ct, explicit_filename)
    kind, previewable = _classify_attachment_kind(detected_mime, data)
    width, height = extract_image_dimensions(data, detected_mime) if kind == "image" else (None, None)
    filename = _derive_filename(
        explicit_filename=explicit_filename,
        field_name=field_name,
        url=url,
        side=side,
        mime=detected_mime,
    )
    text_preview: str | None = None
    if kind == "text" and previewable:
        text_preview = data[:MAX_TEXT_ATTACHMENT_PREVIEW_BYTES].decode("utf-8", errors="replace")

    return {
        "id": att_id,
        "part_index": part_index,
        "field_name": field_name,
        "filename": filename,
        "content_type": declared_ct,
        "detected_mime": detected_mime,
        "kind": kind,
        "size_bytes": len(data),
        "sha256": hashlib.sha256(data).hexdigest() if data else None,
        "width": width,
        "height": height,
        "previewable": previewable,
        "text_preview": text_preview,
        "headers": headers,
    }


def _is_multipart_file_part(part: ParsedMultipartPart) -> bool:
    if part.filename is not None:
        return True
    norm_ct = normalize_mime(part.content_type)
    if norm_ct.startswith(("image/", "video/", "audio/", "font/")):
        return True
    if any(norm_ct == p or norm_ct.startswith(p) for p in _EXPLICIT_FILE_MIMES):
        return True
    if sniff_mime(part.data) is not None:
        return True
    if part.data and not _is_utf8_text(part.data):
        return True
    return False


def _is_direct_attachment_body(
    *,
    data: bytes,
    declared_ct: str | None,
    detected_mime: str,
    is_binary: bool,
    disposition_header: str | None,
) -> str | None:
    """Return 'media', 'file', or None for non-multipart bodies."""
    if not data:
        return None
    if is_proto_mime(declared_ct):
        return None
    if detected_mime.startswith(("image/", "video/", "audio/")):
        return "media"
    if detected_mime == "application/pdf":
        return "file"
    if disposition_header:
        disp_type, disp_params = _parse_header_params(disposition_header)
        if disp_type == "attachment" or "filename" in disp_params:
            return "file"
    if any(detected_mime == p or detected_mime.startswith(p) for p in _EXPLICIT_FILE_MIMES):
        return "file"
    if is_binary:
        return "file"
    return None


def analyze_and_index_body_attachments(
    *,
    flow_id: str,
    side: str,
    data: bytes,
    content_type: str | None,
    is_binary: bool,
    is_truncated: bool,
    headers: list[list[str]],
    url: str | None = None,
    total_bytes: int | None = None,
) -> tuple[dict[str, Any], list[MultipartPartSpan] | None]:
    """Analyze a request/response body and also return lightweight multipart byte-span index."""
    effective_ct = resolve_effective_content_type(content_type, headers)
    reported_total = total_bytes if total_bytes is not None else len(data)
    base_result: dict[str, Any] = {
        "flow_id": flow_id,
        "side": side,
        "kind": "none",
        "content_type": effective_ct,
        "boundary": None,
        "total_bytes": reported_total,
        "is_truncated": is_truncated,
        "fields": [],
        "attachments": [],
    }
    if not data or is_truncated:
        return base_result, None

    boundary = _extract_boundary(effective_ct, data)
    if boundary:
        parts = parse_multipart_parts(data, boundary)
        if parts:
            fields: list[dict[str, Any]] = []
            attachments: list[dict[str, Any]] = []
            spans: list[MultipartPartSpan] = []
            for part in parts:
                detected_mime = _resolve_mime(part.data, part.content_type, part.filename)
                derived_name = _derive_filename(
                    explicit_filename=part.filename,
                    field_name=part.field_name,
                    url=url,
                    side=side,
                    mime=detected_mime,
                )
                spans.append(
                    MultipartPartSpan(
                        index=part.index,
                        payload_start=part.payload_start,
                        payload_end=part.payload_end,
                        is_base64=part.is_base64,
                        detected_mime=detected_mime,
                        filename=derived_name,
                    )
                )
                if _is_multipart_file_part(part):
                    attachments.append(
                        _build_attachment_meta(
                            att_id=f"part-{part.index}",
                            part_index=part.index,
                            field_name=part.field_name,
                            explicit_filename=part.filename,
                            declared_ct=part.content_type,
                            data=part.data,
                            headers=part.headers,
                            url=url,
                            side=side,
                        )
                    )
                else:
                    decoded = part.data.decode("utf-8", errors="replace")
                    truncated = len(decoded) > MAX_TEXT_FIELD_PREVIEW_CHARS
                    fields.append(
                        {
                            "index": part.index,
                            "name": part.field_name or f"field_{part.index}",
                            "value": decoded[:MAX_TEXT_FIELD_PREVIEW_CHARS] if truncated else decoded,
                            "content_type": part.content_type,
                            "size_bytes": len(part.data),
                            "truncated": truncated,
                            "headers": part.headers,
                        }
                    )

            base_result["kind"] = "multipart"
            base_result["boundary"] = boundary
            base_result["fields"] = fields
            base_result["attachments"] = attachments
            return base_result, spans

    disp = _get_header(headers, "content-disposition")
    explicit_filename: str | None = None
    if disp:
        _, disp_params = _parse_header_params(disp)
        raw_fn = disp_params.get("filename")
        if raw_fn:
            explicit_filename = raw_fn.replace("\\", "/").rsplit("/", 1)[-1].strip() or None

    detected_mime = _resolve_mime(data, effective_ct, explicit_filename)
    direct_kind = _is_direct_attachment_body(
        data=data,
        declared_ct=effective_ct,
        detected_mime=detected_mime,
        is_binary=is_binary,
        disposition_header=disp,
    )
    if direct_kind is None:
        return base_result, None

    att = _build_attachment_meta(
        att_id="body",
        part_index=None,
        field_name=None,
        explicit_filename=explicit_filename,
        declared_ct=effective_ct,
        data=data,
        headers=[],
        url=url,
        side=side,
    )
    base_result["kind"] = direct_kind
    base_result["attachments"] = [att]
    return base_result, None


def analyze_body_attachments(
    *,
    flow_id: str,
    side: str,
    data: bytes,
    content_type: str | None,
    is_binary: bool,
    is_truncated: bool,
    headers: list[list[str]],
    url: str | None = None,
    total_bytes: int | None = None,
) -> dict[str, Any]:
    """Analyze a request/response body for multipart form fields, images, media, or file attachments."""
    analysis, _ = analyze_and_index_body_attachments(
        flow_id=flow_id,
        side=side,
        data=data,
        content_type=content_type,
        is_binary=is_binary,
        is_truncated=is_truncated,
        headers=headers,
        url=url,
        total_bytes=total_bytes,
    )
    return analysis


def build_multipart_spans(
    *,
    data: bytes,
    content_type: str | None,
    headers: list[list[str]],
    side: str,
    url: str | None = None,
) -> list[MultipartPartSpan] | None:
    effective_ct = resolve_effective_content_type(content_type, headers)
    boundary = _extract_boundary(effective_ct, data)
    if not boundary:
        return None
    parts = parse_multipart_parts(data, boundary)
    if not parts:
        return None
    spans: list[MultipartPartSpan] = []
    for part in parts:
        detected_mime = _resolve_mime(part.data, part.content_type, part.filename)
        filename = _derive_filename(
            explicit_filename=part.filename,
            field_name=part.field_name,
            url=url,
            side=side,
            mime=detected_mime,
        )
        spans.append(
            MultipartPartSpan(
                index=part.index,
                payload_start=part.payload_start,
                payload_end=part.payload_end,
                is_base64=part.is_base64,
                detected_mime=detected_mime,
                filename=filename,
            )
        )
    return spans


def extract_body_attachment(
    *,
    data: bytes,
    content_type: str | None,
    headers: list[list[str]],
    attachment_id: str,
    side: str,
    url: str | None = None,
) -> tuple[bytes, str, str] | None:
    """Extract raw bytes, detected MIME, and suggested filename for 'body' or 'part-<index>'."""
    if not data:
        return None

    effective_ct = resolve_effective_content_type(content_type, headers)

    if attachment_id == "body":
        disp = _get_header(headers, "content-disposition")
        explicit_filename: str | None = None
        if disp:
            _, disp_params = _parse_header_params(disp)
            raw_fn = disp_params.get("filename")
            if raw_fn:
                explicit_filename = raw_fn.replace("\\", "/").rsplit("/", 1)[-1].strip() or None
        detected_mime = _resolve_mime(data, effective_ct, explicit_filename)
        filename = _derive_filename(
            explicit_filename=explicit_filename,
            field_name=None,
            url=url,
            side=side,
            mime=detected_mime,
        )
        return data, detected_mime, filename

    m = re.fullmatch(r"part-(\d+)", attachment_id)
    if not m:
        return None
    target_idx = int(m.group(1))
    boundary = _extract_boundary(effective_ct, data)
    if not boundary:
        return None
    parts = parse_multipart_parts(data, boundary)
    if target_idx < 0 or target_idx >= len(parts):
        return None
    part = parts[target_idx]
    detected_mime = _resolve_mime(part.data, part.content_type, part.filename)
    filename = _derive_filename(
        explicit_filename=part.filename,
        field_name=part.field_name,
        url=url,
        side=side,
        mime=detected_mime,
    )
    return part.data, detected_mime, filename


def build_content_disposition(filename: str) -> str:
    """Build a header-injection-safe Content-Disposition value with RFC 5987 UTF-8 filename*."""
    cleaned = re.sub(r"[\x00-\x1f\x7f/\\]+", "_", filename).strip()
    if not cleaned:
        cleaned = "attachment.bin"
    ascii_fallback = "".join(ch if 32 <= ord(ch) < 127 and ch not in ('"', "\\", ";") else "_" for ch in cleaned).strip(" ._")
    if not ascii_fallback:
        ext = "." + cleaned.rsplit(".", 1)[-1] if "." in cleaned else ""
        ascii_ext = "".join(ch for ch in ext if 32 <= ord(ch) < 127 and ch not in ('"', "\\", ";"))
        ascii_fallback = f"attachment{ascii_ext or '.bin'}"
    utf8_encoded = quote(cleaned, safe="-_.!~*'()")
    return f'attachment; filename="{ascii_fallback}"; filename*=UTF-8\'\'{utf8_encoded}'

