"""Tests for incremental SSE parser edge cases."""

from glass_engine.sse_parser import SSEParser


def test_sse_split_chunks_utf8_and_multiline_data() -> None:
    parser = SSEParser()
    # Multi-byte UTF-8 ("你好") split mid-character across chunks + CRLF split across chunks
    payload = "id: 1\r\nevent: token\r\ndata: hello 你好\r\ndata: world\r\n\r\n: keepalive comment\n\ndata: second\n\n".encode(
        "utf-8"
    )
    events = []
    # Feed 3 bytes at a time to stress chunk boundaries
    for i in range(0, len(payload), 3):
        events.extend(parser.feed(payload[i : i + 3]))
    events.extend(parser.flush())

    assert len(events) == 2
    assert events[0].event == "token"
    assert events[0].event_id == "1"
    assert events[0].data == "hello 你好\nworld"
    assert events[1].event == "message"
    assert events[1].event_id == "1"  # last_event_id sticks per WHATWG spec
    assert events[1].data == "second"


def test_sse_flush_without_trailing_blank_line() -> None:
    parser = SSEParser()
    assert parser.feed(b"event: done\ndata: [DONE]\nretry: 1500\n") == []
    flushed = parser.flush()
    assert len(flushed) == 1
    assert flushed[0].event == "done"
    assert flushed[0].data == "[DONE]"
    assert flushed[0].retry == 1500
