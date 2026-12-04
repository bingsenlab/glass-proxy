"""Unit and control-plane tests for multipart and binary media/file attachment inspection and export."""

from __future__ import annotations

import base64
import struct
from pathlib import Path

import aiohttp
import pytest

from glass_engine.attachments import (
    analyze_body_attachments,
    build_content_disposition,
    extract_body_attachment,
    extract_image_dimensions,
    sniff_mime,
)
from glass_engine.config import EngineConfig
from glass_engine.control import ControlServer, WsHub
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


def _make_png(width: int, height: int) -> bytes:
    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    return b"\x89PNG\r\n\x1a\n" + struct.pack(">I", len(ihdr)) + b"IHDR" + ihdr + b"\x00\x00\x00\x00"


def _make_jpeg(width: int, height: int) -> bytes:
    # Minimal valid SOI + APP0 (JFIF) + SOF0 + EOI
    app0 = b"\xff\xe0" + struct.pack(">H", 16) + b"JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    sof0_payload = struct.pack(">BHHB", 8, height, width, 3) + b"\x01\x11\x00\x02\x11\x01\x03\x11\x01"
    sof0 = b"\xff\xc0" + struct.pack(">H", len(sof0_payload) + 2) + sof0_payload
    return b"\xff\xd8" + app0 + sof0 + b"\xff\xd9"


def _make_gif(width: int, height: int) -> bytes:
    return b"GIF89a" + struct.pack("<HH", width, height) + b"\x00\x00\x00;"


def _make_bmp(width: int, height: int) -> bytes:
    # 14-byte file header + 40-byte BITMAPINFOHEADER
    file_header = b"BM" + struct.pack("<IHHI", 54, 0, 0, 54)
    dib_header = struct.pack("<IiiHHIIiiII", 40, width, -height, 1, 24, 0, 0, 0, 0, 0, 0)
    return file_header + dib_header


def test_dio_multipart_jpeg_and_form_fields() -> None:
    """Matches real Flutter Dio upload payload (boundary starting with --, image/jpg alias)."""
    jpeg_bytes = _make_jpeg(640, 480)
    boundary = "--dio-boundary-3663736846"
    body = (
        f"--{boundary}\r\n"
        'content-disposition: form-data; name="userId"\r\n'
        "\r\n"
        "trader_42\r\n"
        f"--{boundary}\r\n"
        'content-disposition: form-data; name="file"; filename="avatar.jpg"\r\n'
        "content-type: image/jpg\r\n"
        "\r\n"
    ).encode("utf-8") + jpeg_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    result = analyze_body_attachments(
        flow_id="f-dio",
        side="request",
        data=body,
        content_type=f"multipart/form-data; boundary={boundary}",
        is_binary=True,
        is_truncated=False,
        headers=[["content-type", f"multipart/form-data; boundary={boundary}"]],
        url="https://fm.bitrue.com/trader/upload_avatar",
    )

    assert result["kind"] == "multipart"
    assert result["boundary"] == boundary
    assert len(result["fields"]) == 1
    assert result["fields"][0]["name"] == "userId"
    assert result["fields"][0]["value"] == "trader_42"

    assert len(result["attachments"]) == 1
    att = result["attachments"][0]
    assert att["id"] == "part-1"
    assert att["field_name"] == "file"
    assert att["filename"] == "avatar.jpg"
    assert att["content_type"] == "image/jpg"
    assert att["detected_mime"] == "image/jpeg"
    assert att["kind"] == "image"
    assert att["width"] == 640
    assert att["height"] == 480
    assert att["size_bytes"] == len(jpeg_bytes)
    assert att["previewable"] is True

    extracted = extract_body_attachment(
        data=body,
        content_type=f"multipart/form-data; boundary={boundary}",
        headers=[],
        attachment_id="part-1",
        side="request",
        url="https://fm.bitrue.com/trader/upload_avatar",
    )
    assert extracted is not None
    raw, mime, fname = extracted
    assert raw == jpeg_bytes
    assert mime == "image/jpeg"
    assert fname == "avatar.jpg"


def test_multipart_rfc5987_utf8_filename_base64_and_fallback_boundary() -> None:
    png_bytes = _make_png(128, 256)
    b64_png = base64.b64encode(png_bytes)
    boundary = "WebKitFormBoundaryABC123"
    body = (
        f"--{boundary}\n"
        "Content-Disposition: form-data; name=\"photo\"; filename=\"fallback.png\"; filename*=UTF-8''%E5%A4%B4%E5%83%8F.png\n"
        "Content-Type: application/octet-stream\n"
        "Content-Transfer-Encoding: base64\n"
        "\n"
    ).encode("utf-8") + b64_png + (
        f"\n--{boundary}\n"
        'Content-Disposition: form-data; name="log"; filename="crash.log"\n'
        "Content-Type: text/plain; charset=utf-8\n"
        "\n"
        "FATAL: OOM\n"
        f"--{boundary}--\n"
    ).encode("utf-8")

    # Even when Content-Type lost its boundary parameter, fallback detection still parses cleanly.
    result = analyze_body_attachments(
        flow_id="f-rfc",
        side="request",
        data=body,
        content_type="multipart/form-data",
        is_binary=False,
        is_truncated=False,
        headers=[],
        url="https://api.example.com/upload",
    )

    assert result["kind"] == "multipart"
    assert len(result["attachments"]) == 2

    img_att = result["attachments"][0]
    assert img_att["filename"] == "头像.png"
    assert img_att["detected_mime"] == "image/png"
    assert img_att["width"] == 128
    assert img_att["height"] == 256

    log_att = result["attachments"][1]
    assert log_att["filename"] == "crash.log"
    assert log_att["kind"] == "text"
    assert log_att["previewable"] is True
    assert log_att["text_preview"] == "FATAL: OOM"


def test_magic_sniffing_dimensions_and_non_attachment_guards() -> None:
    gif = _make_gif(32, 16)
    bmp = _make_bmp(40, 20)
    svg = b'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 240 120"><rect/></svg>'
    pdf = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n"

    assert sniff_mime(gif) == "image/gif"
    assert extract_image_dimensions(gif, "image/gif") == (32, 16)
    assert sniff_mime(bmp) == "image/bmp"
    assert extract_image_dimensions(bmp, "image/bmp") == (40, 20)
    assert sniff_mime(svg) == "image/svg+xml"
    assert extract_image_dimensions(svg, "image/svg+xml") == (240, 120)
    assert sniff_mime(pdf) == "application/pdf"

    # Regular JSON request should NOT be treated as attachment
    json_res = analyze_body_attachments(
        flow_id="f-json",
        side="request",
        data=b'{"ok":true}',
        content_type="application/json",
        is_binary=False,
        is_truncated=False,
        headers=[["Content-Type", "application/json"]],
        url="https://api.example.com/v1/profile",
    )
    assert json_res["kind"] == "none"
    assert json_res["attachments"] == []

    # Protobuf / gRPC binary should NOT be auto-treated as attachment
    proto_res = analyze_body_attachments(
        flow_id="f-grpc",
        side="request",
        data=b"\x00\x00\x00\x00\x02\x08\x01",
        content_type="application/grpc+proto",
        is_binary=True,
        is_truncated=False,
        headers=[["Content-Type", "application/grpc+proto"]],
        url="https://api.example.com/trade.v1.OrderService/GetOrder",
    )
    assert proto_res["kind"] == "none"

    # Direct raw PNG upload with octet-stream header should be sniffed as image/png
    raw_png = _make_png(512, 512)
    direct_res = analyze_body_attachments(
        flow_id="f-direct",
        side="request",
        data=raw_png,
        content_type="application/octet-stream",
        is_binary=True,
        is_truncated=False,
        headers=[["Content-Type", "application/octet-stream"]],
        url="https://s3.example.com/uploads/my_avatar?X-Amz-Signature=abc",
    )
    assert direct_res["kind"] == "media"
    assert len(direct_res["attachments"]) == 1
    assert direct_res["attachments"][0]["id"] == "body"
    assert direct_res["attachments"][0]["filename"] == "my_avatar.png"
    assert direct_res["attachments"][0]["detected_mime"] == "image/png"
    assert direct_res["attachments"][0]["width"] == 512
    assert direct_res["attachments"][0]["height"] == 512


def test_content_disposition_sanitizes_injection_and_utf8() -> None:
    hdr = build_content_disposition('../evil\r\nInjected: 1/头像 "test".png')
    assert "\r" not in hdr
    assert "\n" not in hdr
    assert "filename*=UTF-8''" in hdr
    assert "%E5%A4%B4%E5%83%8F" in hdr


class _MinimalController:
    def __init__(self, session_id: str, ssl_rules_path: Path) -> None:
        self.session_id = session_id
        self.recording = True
        self.proxy_host = "127.0.0.1"
        self.proxy_port = 8888
        self.upstream_proxy: str | None = None
        self.local_capture = False
        self.local_capture_filter = ""
        self.wireguard_enabled = False
        self.wireguard_port = 51820
        self.cert_portal_port = 0
        self.max_sessions = 20
        self.max_storage_mb = 1024
        self.ssl_rules = SslRuleStore(ssl_rules_path)


@pytest.mark.asyncio
async def test_control_api_attachments_list_and_binary_download(tmp_path: Path) -> None:
    token = "attach-token-test"
    cfg = EngineConfig(
        session_token=token,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        control_port=0,
    )
    blob_store = BlobStore(cfg.blobs_dir)
    writer = StorageWriter(cfg.db_path, blob_store)
    await writer.create_session("s1", "Session 1")
    reader = StorageReader(cfg.db_path, blob_store)
    ctrl = _MinimalController("s1", tmp_path / "ssl_rules.json")
    ws_hub = WsHub(session_token=token, get_state=lambda: {"session_id": ctrl.session_id, "recording": ctrl.recording})
    server = ControlServer(config=cfg, controller=ctrl, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    base = f"http://127.0.0.1:{port}"

    png_bytes = _make_png(300, 200)
    boundary = "--dio-boundary-999"
    multipart_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="avatar"; filename="profile.png"\r\n'
        "Content-Type: image/png\r\n"
        "\r\n"
    ).encode("utf-8") + png_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    ct_header = f"multipart/form-data; boundary={boundary}"
    seq_id = writer.alloc_seq_id()
    writer.enqueue_upsert_flow(
        {
            "seq_id": seq_id,
            "id": "flow-upload-1",
            "session_id": "s1",
            "protocol": "https",
            "http_version": "HTTP/2",
            "method": "POST",
            "scheme": "https",
            "host": "fm.bitrue.com",
            "port": 443,
            "path": "/trader/upload_avatar",
            "url": "https://fm.bitrue.com/trader/upload_avatar",
            "status_code": 200,
            "reason": "OK",
            "state": "completed",
            "req_content_type": ct_header,
            "res_content_type": "application/json",
            "req_size_bytes": len(multipart_body),
            "res_size_bytes": 11,
            "started_at_ms": 1700000000000,
            "ended_at_ms": 1700000000120,
            "duration_ms": 120,
            "req_headers": [["Content-Type", ct_header]],
            "res_headers": [["Content-Type", "application/json"]],
            "client_ip": "10.0.0.1",
            "server_ip": "1.2.3.4",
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
    )
    writer.enqueue_upsert_body(
        session_id="s1",
        seq_id=seq_id,
        flow_id="flow-upload-1",
        side="request",
        encoding=None,
        content_type=ct_header,
        decoded_bytes=multipart_body,
        raw_size_bytes=len(multipart_body),
        is_truncated=False,
    )
    await writer.flush()

    headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}
    try:
        async with aiohttp.ClientSession() as client:
            async with client.get(
                f"{base}/api/v1/flows/flow-upload-1/attachments/request",
                headers=headers,
            ) as resp:
                assert resp.status == 200
                meta = await resp.json()
                assert meta["kind"] == "multipart"
                assert len(meta["attachments"]) == 1
                assert meta["attachments"][0]["filename"] == "profile.png"
                assert meta["attachments"][0]["width"] == 300
                assert meta["attachments"][0]["height"] == 200

            async with client.get(
                f"{base}/api/v1/flows/flow-upload-1/attachments/request/part-0",
                headers=headers,
            ) as resp:
                assert resp.status == 200
                assert resp.headers.get("Content-Type") == "image/png"
                assert resp.headers.get("X-Content-Type-Options") == "nosniff"
                assert resp.headers.get("Cache-Control") == "no-store"
                assert "profile.png" in (resp.headers.get("Content-Disposition") or "")
                downloaded = await resp.read()
                assert downloaded == png_bytes

            async with client.get(
                f"{base}/api/v1/flows/flow-upload-1/attachments/request/part-99",
                headers=headers,
            ) as resp:
                assert resp.status == 404
    finally:
        await server.stop()
        await writer.close()


def test_har_stripped_content_type_uses_raw_header_boundary() -> None:
    """HAR imports strip parameters from body metadata content_type but preserve full raw headers."""
    png_bytes = _make_png(16, 16)
    boundary = "rel-1"
    body = (
        f"--{boundary}\r\n"
        "Content-Type: application/json\r\n"
        "\r\n"
        '{"meta":1}\r\n'
        f"--{boundary}\r\n"
        "Content-Type: image/png\r\n"
        "\r\n"
    ).encode("utf-8") + png_bytes + f"\r\n--{boundary}--\r\n".encode("utf-8")

    headers = [["Content-Type", f"multipart/related; boundary={boundary}"]]
    res = analyze_body_attachments(
        flow_id="f-har-rel",
        side="request",
        data=body,
        content_type="multipart/related",
        is_binary=True,
        is_truncated=False,
        headers=headers,
        url="https://api.example.com/upload",
    )
    assert res["kind"] == "multipart"
    assert res["boundary"] == boundary
    assert len(res["fields"]) == 1
    assert len(res["attachments"]) == 1
    assert res["attachments"][0]["detected_mime"] == "image/png"

    extracted = extract_body_attachment(
        data=body,
        content_type="multipart/related",
        headers=headers,
        attachment_id="part-1",
        side="request",
        url="https://api.example.com/upload",
    )
    assert extracted is not None
    assert extracted[0] == png_bytes


def test_multibyte_utf8_sample_boundary_not_misclassified_as_binary() -> None:
    """2000 CJK chars (6000 UTF-8 bytes) split mid-character at 4096 bytes must remain a text field."""
    cjk_text = "汉" * 2000
    boundary = "utf8-boundary-123"
    body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="bio"\r\n'
        "\r\n"
        f"{cjk_text}\r\n"
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="bad"\r\n'
        "\r\n"
    ).encode("utf-8") + b"abc\xff\xfe" + f"\r\n--{boundary}--\r\n".encode("utf-8")

    res = analyze_body_attachments(
        flow_id="f-utf8",
        side="request",
        data=body,
        content_type=f"multipart/form-data; boundary={boundary}",
        is_binary=True,
        is_truncated=False,
        headers=[],
        url="https://api.example.com/profile",
    )
    assert res["kind"] == "multipart"
    assert len(res["fields"]) == 1
    assert res["fields"][0]["name"] == "bio"
    assert res["fields"][0]["value"] == cjk_text
    assert len(res["attachments"]) == 1
    assert res["attachments"][0]["field_name"] == "bad"


def test_shared_container_preserves_compatible_media_declarations() -> None:
    ogg_video = b"OggS\x00\x02" + b"\x00" * 32
    res_ogg = analyze_body_attachments(
        flow_id="f-ogg",
        side="response",
        data=ogg_video,
        content_type="video/ogg",
        is_binary=True,
        is_truncated=False,
        headers=[["Content-Type", "video/ogg"]],
        url="https://cdn.example.com/clip.ogv",
    )
    assert res_ogg["kind"] == "media"
    assert res_ogg["attachments"][0]["detected_mime"] == "video/ogg"
    assert res_ogg["attachments"][0]["kind"] == "video"

    webm_audio = b"\x1a\x45\xdf\xa3\x9f\x42\x82\x84webm" + b"\x00" * 32
    res_webm = analyze_body_attachments(
        flow_id="f-webm",
        side="response",
        data=webm_audio,
        content_type="audio/webm",
        is_binary=True,
        is_truncated=False,
        headers=[["Content-Type", "audio/webm"]],
        url="https://cdn.example.com/voice.weba",
    )
    assert res_webm["kind"] == "media"
    assert res_webm["attachments"][0]["detected_mime"] == "audio/webm"
    assert res_webm["attachments"][0]["kind"] == "audio"


@pytest.mark.asyncio
async def test_control_api_rejects_truncated_export_and_reuses_multipart_slice_cache(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    token = "slice-cache-token"
    cfg = EngineConfig(
        session_token=token,
        data_dir=tmp_path / "data",
        certs_dir=tmp_path / "certs",
        control_port=0,
    )
    blob_store = BlobStore(cfg.blobs_dir)
    writer = StorageWriter(cfg.db_path, blob_store)
    await writer.create_session("s1", "Session 1")
    reader = StorageReader(cfg.db_path, blob_store)
    ctrl = _MinimalController("s1", tmp_path / "ssl_rules.json")
    ws_hub = WsHub(session_token=token, get_state=lambda: {"session_id": ctrl.session_id, "recording": ctrl.recording})
    server = ControlServer(config=cfg, controller=ctrl, writer=writer, reader=reader, ws_hub=ws_hub)
    port = await server.start()
    base = f"http://127.0.0.1:{port}"

    png1 = _make_png(64, 64)
    png2 = _make_png(128, 96)
    boundary = "multi-cache-boundary"
    mp_body = (
        f"--{boundary}\r\n"
        'Content-Disposition: form-data; name="p1"; filename="one.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode("utf-8") + png1 + (
        f"\r\n--{boundary}\r\n"
        'Content-Disposition: form-data; name="p2"; filename="two.png"\r\n'
        "Content-Type: image/png\r\n\r\n"
    ).encode("utf-8") + png2 + f"\r\n--{boundary}--\r\n".encode("utf-8")

    ct_mp = f"multipart/form-data; boundary={boundary}"
    for fid, ct, raw_b, is_trunc in [
        ("flow-multi", ct_mp, mp_body, False),
        ("flow-trunc", "image/png", png1, True),
    ]:
        seq_id = writer.alloc_seq_id()
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq_id,
                "id": fid,
                "session_id": "s1",
                "protocol": "https",
                "http_version": "HTTP/2",
                "method": "POST",
                "scheme": "https",
                "host": "api.example.com",
                "port": 443,
                "path": f"/{fid}",
                "url": f"https://api.example.com/{fid}",
                "status_code": 200,
                "reason": "OK",
                "state": "completed",
                "req_content_type": ct,
                "res_content_type": "application/json",
                "req_size_bytes": len(raw_b),
                "res_size_bytes": 2,
                "started_at_ms": 1700000000000,
                "ended_at_ms": 1700000000010,
                "duration_ms": 10,
                "req_headers": [["Content-Type", ct]],
                "res_headers": [["Content-Type", "application/json"]],
                "client_ip": "127.0.0.1",
                "server_ip": "1.2.3.4",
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
        )
        writer.enqueue_upsert_body(
            session_id="s1",
            seq_id=seq_id,
            flow_id=fid,
            side="request",
            encoding=None,
            content_type=ct,
            decoded_bytes=raw_b,
            raw_size_bytes=len(raw_b),
            is_truncated=is_trunc,
        )
    await writer.flush()

    headers = {"Authorization": f"Bearer {token}", "Origin": "http://localhost:1420"}
    try:
        async with aiohttp.ClientSession() as client:
            # Truncated body must not report fake attachments or allow 200 export
            async with client.get(f"{base}/api/v1/flows/flow-trunc/attachments/request", headers=headers) as resp:
                assert resp.status == 200
                meta = await resp.json()
                assert meta["kind"] == "none"
                assert meta["is_truncated"] is True
                assert meta["attachments"] == []

            async with client.get(f"{base}/api/v1/flows/flow-trunc/attachments/request/body", headers=headers) as resp:
                assert resp.status == 409

            # Analyze multipart once to populate lightweight byte-span cache
            async with client.get(f"{base}/api/v1/flows/flow-multi/attachments/request", headers=headers) as resp:
                assert resp.status == 200
                meta = await resp.json()
                assert len(meta["attachments"]) == 2

            # Subsequent part fetches must use targeted byte-slice reads without calling get_flow_body_raw
            raw_calls = 0
            orig_raw = reader.get_flow_body_raw

            def _counting_raw(*args: object, **kwargs: object) -> dict[str, object] | None:
                nonlocal raw_calls
                raw_calls += 1
                return orig_raw(*args, **kwargs)  # type: ignore[arg-type]

            monkeypatch.setattr(reader, "get_flow_body_raw", _counting_raw)

            async with client.get(f"{base}/api/v1/flows/flow-multi/attachments/request/part-0", headers=headers) as resp:
                assert resp.status == 200
                assert resp.headers.get("Cache-Control") == "no-store"
                assert await resp.read() == png1

            async with client.get(f"{base}/api/v1/flows/flow-multi/attachments/request/part-1", headers=headers) as resp:
                assert resp.status == 200
                assert await resp.read() == png2

            assert raw_calls == 0
    finally:
        await server.stop()
        await writer.close()
