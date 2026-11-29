"""Incremental Server-Sent Events (SSE) parser resilient to arbitrary chunk boundaries."""

from __future__ import annotations

import codecs
from dataclasses import dataclass


@dataclass(slots=True)
class ParsedSSEEvent:
    event: str | None
    data: str
    event_id: str | None
    retry: int | None


MAX_SSE_EVENT_BYTES = 4 * 1024 * 1024  # 4 MiB safety cap per buffered event/line


def _truncate_utf8(text: str, max_bytes: int) -> tuple[str, int]:
    """Return `(prefix, byte_len)` whose UTF-8 encoding is at most `max_bytes` bytes."""
    if max_bytes <= 0 or not text:
        return "", 0
    encoded = text.encode("utf-8", errors="replace")
    if len(encoded) <= max_bytes:
        return text, len(encoded)
    cut = encoded[:max_bytes]
    # Trim incomplete trailing multi-byte UTF-8 continuation bytes
    while cut and (cut[-1] & 0xC0) == 0x80:
        cut = cut[:-1]
    if cut:
        lead = cut[-1]
        expected = 1
        if (lead & 0xE0) == 0xC0:
            expected = 2
        elif (lead & 0xF0) == 0xE0:
            expected = 3
        elif (lead & 0xF8) == 0xF0:
            expected = 4
        if expected > 1:
            cut = cut[:-1]
    decoded = cut.decode("utf-8", errors="ignore")
    return decoded, len(decoded.encode("utf-8"))


class SSEParser:
    """WHATWG EventSource-compatible incremental SSE stream parser."""

    def __init__(self) -> None:
        self._decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._buffer = ""
        self._pending_cr = False
        self._event_type: str | None = None
        self._data_lines: list[str] = []
        self._data_bytes: int = 0
        self._data_capped: bool = False
        self._last_event_id: str | None = None
        self._event_id: str | None = None
        self._retry: int | None = None
        self._has_field = False

    def feed(self, chunk: bytes) -> list[ParsedSSEEvent]:
        if not chunk:
            return []
        text = self._decoder.decode(chunk, final=False)
        return self._process_text(text)

    def flush(self) -> list[ParsedSSEEvent]:
        text = self._decoder.decode(b"", final=True)
        events = self._process_text(text)
        if self._buffer:
            self._consume_line(self._buffer)
            self._buffer = ""
        evt = self._dispatch()
        if evt is not None:
            events.append(evt)
        return events

    def _process_text(self, text: str) -> list[ParsedSSEEvent]:
        if not text:
            return []
        if self._pending_cr:
            self._pending_cr = False
            if text.startswith("\n"):
                text = text[1:]
                if not text:
                    return []

        # Normalize CRLF first so `\r\r` is never collapsed into a single `\n`.
        text = text.replace("\r\n", "\n")
        if text.endswith("\r"):
            self._pending_cr = True
        text = text.replace("\r", "\n")

        self._buffer += text
        if "\n" not in self._buffer and len(self._buffer.encode("utf-8", errors="replace")) > MAX_SSE_EVENT_BYTES:
            self._buffer, _ = _truncate_utf8(self._buffer, MAX_SSE_EVENT_BYTES)
        events: list[ParsedSSEEvent] = []
        while "\n" in self._buffer:
            line, self._buffer = self._buffer.split("\n", 1)
            if line == "":
                evt = self._dispatch()
                if evt is not None:
                    events.append(evt)
            else:
                self._consume_line(line)
        return events

    def _consume_line(self, line: str) -> None:
        # Strip optional UTF-8 BOM on first line
        if line.startswith("\ufeff"):
            line = line.lstrip("\ufeff")
        if not line or line.startswith(":"):
            return

        if ":" in line:
            field_name, value = line.split(":", 1)
            if value.startswith(" "):
                value = value[1:]
        else:
            field_name, value = line, ""

        if field_name == "data":
            if not self._data_capped:
                sep_bytes = 1 if self._data_lines else 0
                remaining = MAX_SSE_EVENT_BYTES - self._data_bytes - sep_bytes
                if remaining < 0:
                    self._data_capped = True
                else:
                    piece, piece_bytes = _truncate_utf8(value, remaining)
                    self._data_lines.append(piece)
                    self._data_bytes += sep_bytes + piece_bytes
                    if piece != value or self._data_bytes >= MAX_SSE_EVENT_BYTES:
                        self._data_capped = True
            self._has_field = True
        elif field_name == "event":
            self._event_type = value
            self._has_field = True
        elif field_name == "id":
            if "\x00" not in value:
                self._event_id = value
                self._last_event_id = value
                self._has_field = True
        elif field_name == "retry":
            if value.isdigit():
                self._retry = int(value)
                self._has_field = True

    def _dispatch(self) -> ParsedSSEEvent | None:
        if not self._data_lines:
            self._reset_current()
            return None

        evt = ParsedSSEEvent(
            event=self._event_type or "message",
            data="\n".join(self._data_lines),
            event_id=self._event_id if self._event_id is not None else self._last_event_id,
            retry=self._retry,
        )
        self._reset_current()
        return evt

    def _reset_current(self) -> None:
        self._event_type = None
        self._data_lines = []
        self._data_bytes = 0
        self._data_capped = False
        self._event_id = None
        self._retry = None
        self._has_field = False
