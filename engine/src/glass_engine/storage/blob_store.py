"""Disk blob spillover for payloads larger than 256 KiB."""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import uuid
from dataclasses import dataclass
from pathlib import Path

from ..config import BLOB_THRESHOLD_DEFAULT, FTS_BODY_CHAR_LIMIT, PREVIEW_CHAR_LIMIT

_SAFE_SEGMENT_RE = re.compile(r"[^A-Za-z0-9._-]+")

_TEXT_CONTENT_TYPES = (
    "text/",
    "application/json",
    "application/problem+json",
    "application/ld+json",
    "application/vnd.api+json",
    "application/xml",
    "application/xhtml+xml",
    "application/javascript",
    "application/x-javascript",
    "application/ecmascript",
    "application/x-www-form-urlencoded",
    "application/graphql",
    "application/soap+xml",
    "application/yaml",
    "application/x-yaml",
    "application/toml",
    "image/svg+xml",
)


def is_probably_text(data: bytes, content_type: str | None) -> bool:
    if not data:
        return True
    ct = (content_type or "").split(";", 1)[0].strip().lower()
    if any(ct.startswith(prefix) or ct == prefix for prefix in _TEXT_CONTENT_TYPES) or ct.endswith("+json") or ct.endswith("+xml"):
        return True
    if ct.startswith(("image/", "audio/", "video/", "font/", "application/octet-stream", "application/pdf", "application/zip", "application/wasm")):
        return False
    # Heuristic sniff on first 2048 bytes
    sample = data[:2048]
    if b"\x00" in sample:
        return False
    try:
        sample.decode("utf-8")
        return True
    except UnicodeDecodeError:
        return False


def _safe_name(value: str) -> str:
    cleaned = _SAFE_SEGMENT_RE.sub("_", value).strip("._")
    return cleaned or "blob"


@dataclass(slots=True)
class StoredPayload:
    size_bytes: int
    is_binary: bool
    sha256: str | None
    inline_body: bytes | None
    blob_rel_path: str | None
    preview_text: str | None
    fts_text: str


class BlobStore:
    """Stores <= threshold payloads inline and writes > threshold payloads to disk."""

    def __init__(self, blobs_root: Path, threshold_bytes: int = BLOB_THRESHOLD_DEFAULT) -> None:
        self.blobs_root = blobs_root.resolve()
        self.threshold_bytes = threshold_bytes
        self.blobs_root.mkdir(parents=True, exist_ok=True)

    def store(
        self,
        session_id: str,
        filename_stem: str,
        data: bytes,
        content_type: str | None = None,
        extract_fts: bool = True,
    ) -> StoredPayload:
        size_bytes = len(data)
        if size_bytes == 0:
            return StoredPayload(
                size_bytes=0,
                is_binary=False,
                sha256=None,
                inline_body=b"",
                blob_rel_path=None,
                preview_text="",
                fts_text="",
            )

        text_like = is_probably_text(data, content_type)
        is_binary = not text_like
        digest = hashlib.sha256(data).hexdigest()

        preview_text: str | None = None
        fts_text = ""
        if text_like:
            preview_text = data[: PREVIEW_CHAR_LIMIT * 2].decode("utf-8", errors="replace")[:PREVIEW_CHAR_LIMIT]
            if extract_fts:
                fts_text = data[: FTS_BODY_CHAR_LIMIT * 2].decode("utf-8", errors="replace")[:FTS_BODY_CHAR_LIMIT]

        if size_bytes <= self.threshold_bytes:
            return StoredPayload(
                size_bytes=size_bytes,
                is_binary=is_binary,
                sha256=digest,
                inline_body=data,
                blob_rel_path=None,
                preview_text=preview_text,
                fts_text=fts_text,
            )

        safe_session = _safe_name(session_id)
        safe_stem = _safe_name(filename_stem)
        rel_path = f"{safe_session}/{safe_stem}.bin"
        abs_path = self._resolve_safe(rel_path)
        abs_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = abs_path.parent / f".{safe_stem}.{uuid.uuid4().hex[:8]}.tmp"
        try:
            tmp_path.write_bytes(data)
            os.replace(tmp_path, abs_path)
        except Exception:
            try:
                tmp_path.unlink(missing_ok=True)
            except OSError:
                pass
            raise

        return StoredPayload(
            size_bytes=size_bytes,
            is_binary=is_binary,
            sha256=digest,
            inline_body=None,
            blob_rel_path=rel_path,
            preview_text=preview_text,
            fts_text=fts_text,
        )

    def exists(self, blob_rel_path: str | None) -> bool:
        if not blob_rel_path:
            return False
        return self._resolve_safe(blob_rel_path).exists()

    def read_slice(
        self,
        inline_body: bytes | None,
        blob_rel_path: str | None,
        offset: int = 0,
        limit: int = BLOB_THRESHOLD_DEFAULT,
    ) -> tuple[bytes, int]:
        offset = max(0, offset)
        limit = max(0, limit)
        if blob_rel_path:
            abs_path = self._resolve_safe(blob_rel_path)
            if not abs_path.exists():
                return b"", 0
            total = abs_path.stat().st_size
            if offset >= total or limit == 0:
                return b"", total
            with abs_path.open("rb") as fh:
                fh.seek(offset)
                return fh.read(limit), total
        raw = inline_body or b""
        total = len(raw)
        return raw[offset : offset + limit], total

    def delete_session(self, session_id: str) -> None:
        safe_session = _safe_name(session_id)
        target = self._resolve_safe(safe_session)
        if target.exists() and target.is_dir():
            shutil.rmtree(target, ignore_errors=True)

    def _resolve_safe(self, rel_path: str) -> Path:
        resolved = (self.blobs_root / rel_path).resolve()
        if not resolved.is_relative_to(self.blobs_root):
            raise ValueError(f"Invalid blob relative path: {rel_path}")
        return resolved
