"""Tests for M4 in-place Rewrite rules, No Caching, execution order, Rule Bundle, and control routes."""

from __future__ import annotations

import asyncio
import gzip
import json
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import aiohttp
import pytest
from mitmproxy import connection as mitm_connection
from mitmproxy import http

from glass_engine.addon import GlassAddon
from glass_engine.breakpoints import BreakpointManager
from glass_engine.config import EngineConfig
from glass_engine.control.server import ControlServer
from glass_engine.control.ws_hub import WsHub
from glass_engine.host_mapping import HostMappingStore
from glass_engine.network_profile import NetworkProfileStore
from glass_engine.profile_bundle import export_rule_bundle, import_rule_bundle
from glass_engine.rewrite_rules import MAX_BODY_REPLACE_BYTES, RewriteRuleStore
from glass_engine.script_hooks import DecryptHookStore
from glass_engine.ssl_rules import SslRuleStore
from glass_engine.storage import BlobStore, StorageReader, StorageWriter


class _CaptureWsHub:
    def __init__(self) -> None:
        self.upserts: list[dict[str, Any]] = []
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.broadcasts: list[dict[str, Any]] = []

    def publish_flow_upsert(self, summary: dict[str, Any]) -> None:
        self.upserts.append(summary)

    def publish_flow_event(self, flow_id: str, event: dict[str, Any]) -> None:
        self.events.append((flow_id, event))

    async def broadcast_immediate(self, payload: dict[str, Any]) -> None:
        self.broadcasts.append(payload)


def _make_flow(
    *,
    flow_id: str = "flow-1",
    method: str = "GET",
    url: str = "https://api.example.com/v1/orders?page=1&debug=0",
    req_headers: dict[str, str] | None = None,
    req_body: bytes = b"",
    res_status: int | None = 200,
    res_headers: dict[str, str] | None = None,
    res_body: bytes = b'{"env":"prod","price":100,"note":"prod"}',
) -> http.HTTPFlow:
    client_conn = mitm_connection.Client(peername=("127.0.0.1", 51000), sockname=("127.0.0.1", 8888))
    server_conn = mitm_connection.Server(address=("api.example.com", 443))
    flow = http.HTTPFlow(client_conn, server_conn)
    flow.id = flow_id
    flow.request = http.Request.make(method, url, req_body, req_headers or {})
    if res_status is not None:
        hdrs = res_headers if res_headers is not None else {"Content-Type": "application/json; charset=utf-8"}
        flow.response = http.Response.make(res_status, res_body, hdrs)
    return flow


def _make_addon(
    tmp_path: Path,
    *,
    rewrite_rules: RewriteRuleStore,
    breakpoints: BreakpointManager | None = None,
) -> tuple[GlassAddon, StorageWriter, StorageReader, _CaptureWsHub]:
    db_path = tmp_path / "glass.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    ws_hub = _CaptureWsHub()
    addon = GlassAddon(
        session_id="s1",
        writer=writer,
        ws_hub=ws_hub,  # type: ignore[arg-type]
        rewrite_rules=rewrite_rules,
        breakpoints=breakpoints,
    )
    return addon, writer, reader, ws_hub


# --- 1. Store validation & legacy JSON backward compatibility ---


def test_legacy_rewrite_rules_json_loads_with_safe_defaults(tmp_path: Path) -> None:
    rules_path = tmp_path / "rewrite_rules.json"
    legacy_payload = {
        "map_local_enabled": True,
        "map_remote_enabled": False,
        "map_local_rules": [
            {
                "id": "ml-legacy",
                "name": "Legacy Local",
                "url_pattern": "api.legacy.com/v1/*",
                "status_code": 200,
                "body_text": '{"legacy":true}',
            }
        ],
        "map_remote_rules": [],
    }
    rules_path.write_text(json.dumps(legacy_payload), encoding="utf-8")

    store = RewriteRuleStore(rules_path)
    snap = store.snapshot()
    assert snap["map_local_enabled"] is True
    assert snap["map_remote_enabled"] is False
    assert snap["modify_enabled"] is True
    assert snap["modify_rules"] == []
    assert snap["no_caching"] == {"enabled": False, "scope": "all", "patterns": []}
    assert len(snap["map_local_rules"]) == 1


def test_modify_action_and_no_caching_validation(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")

    invalid_cases = [
        # query_set on response
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "response", "type": "query_set", "name": "k", "value": "v"}],
        },
        # status_set on request
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "request", "type": "status_set", "status_code": 418}],
        },
        # status_code out of range / bool
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "response", "type": "status_set", "status_code": 700}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "response", "type": "status_set", "status_code": True}],
        },
        # invalid header name / framing headers / CRLF value
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "request", "type": "header_set", "name": "Bad Header:", "value": "1"}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "request", "type": "header_remove", "name": "Content-Length"}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "response", "type": "header_set", "name": "Transfer-Encoding", "value": "chunked"}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "request", "type": "header_set", "name": "X-Ok", "value": "a\r\nb"}],
        },
        # empty body_replace match / invalid regex / invalid replacement template (named & numeric)
        {
            "url_pattern": "api.example.com/*",
            "actions": [{"scope": "response", "type": "body_replace", "match": "", "replace": "x"}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [
                {"scope": "response", "type": "body_replace", "match": "[unclosed", "replace": "x", "is_regex": True}
            ],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [
                {
                    "scope": "response",
                    "type": "body_replace",
                    "match": "foo",
                    "replace": r"\g<missing>",
                    "is_regex": True,
                }
            ],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [
                {"scope": "response", "type": "body_replace", "match": "(foo)", "replace": r"\2", "is_regex": True}
            ],
        },
        # string booleans must be rejected under strict validation
        {
            "url_pattern": "api.example.com/*",
            "enabled": "false",
            "actions": [{"scope": "request", "type": "header_set", "name": "X-A", "value": "1"}],
        },
        {
            "url_pattern": "api.example.com/*",
            "actions": [
                {
                    "scope": "response",
                    "type": "body_replace",
                    "match": "a",
                    "replace": "b",
                    "is_regex": "false",
                }
            ],
        },
        # invalid rule URL regex
        {
            "url_pattern": "[bad-url",
            "is_regex": True,
            "actions": [{"scope": "request", "type": "header_set", "name": "X-A", "value": "1"}],
        },
    ]

    for bad_rule in invalid_cases:
        with pytest.raises(ValueError):
            store.replace(
                map_local_enabled=True,
                map_remote_enabled=True,
                map_local_rules=[],
                map_remote_rules=[],
                modify_enabled=True,
                modify_rules=[bad_rule],
            )

    with pytest.raises(ValueError):
        store.update_no_caching(enabled=True, scope="invalid_scope")
    with pytest.raises(ValueError):
        store.update_no_caching(enabled="yes")  # type: ignore[arg-type]

    # Updating legacy fields without modify_rules/no_caching preserves existing modify_rules and no_caching
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-keep",
                "name": "Keep Me",
                "url_pattern": "api.example.com/*",
                "actions": [{"scope": "request", "type": "header_set", "name": "X-Keep", "value": "1"}],
            }
        ],
        no_caching={"enabled": True, "scope": "patterns", "patterns": ["api.example.com/*"]},
    )
    snap2 = store.replace(
        map_local_enabled=False,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
    )
    assert snap2["map_local_enabled"] is False
    assert [r["id"] for r in snap2["modify_rules"]] == ["rw-keep"]
    assert snap2["no_caching"] == {"enabled": True, "scope": "patterns", "patterns": ["api.example.com/*"]}


# --- 2. All 6 Rewrite actions (single + multi-rule composition, regex, gzip, method/URL matching) ---


@pytest.mark.asyncio
async def test_all_six_modify_actions_and_multi_rule_composition(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-req",
                "name": "Request Mutations",
                "url_pattern": "api.example.com/v1/*",
                "methods": ["POST"],
                "actions": [
                    {"scope": "request", "type": "header_set", "name": "X-Env", "value": "staging"},
                    {"scope": "request", "type": "header_remove", "name": "x-drop-me"},
                    {"scope": "request", "type": "query_set", "name": "debug", "value": "1"},
                    {"scope": "request", "type": "query_set", "name": "trace", "value": "abc"},
                    {"scope": "request", "type": "query_remove", "name": "utm"},
                    {
                        "scope": "request",
                        "type": "body_replace",
                        "match": "prod",
                        "replace": "stage",
                        "is_regex": False,
                        "replace_all": False,
                    },
                ],
            },
            {
                "id": "rw-res-1",
                "name": "Response Header + Regex Replace",
                "url_pattern": r"^https://api\.example\.com/v1/orders",
                "is_regex": True,
                "methods": ["POST"],
                "actions": [
                    {"scope": "response", "type": "header_set", "name": "X-Patched", "value": "yes"},
                    {"scope": "response", "type": "header_remove", "name": "X-Server-Secret"},
                    {"scope": "response", "type": "status_set", "status_code": 202},
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": r'"price":(\d+)',
                        "replace": r'"price":999',
                        "is_regex": True,
                        "replace_all": True,
                    },
                ],
            },
            {
                "id": "rw-res-2",
                "name": "Chained Second Rule",
                "url_pattern": "api.example.com/v1/*",
                "methods": [],
                "actions": [
                    {"scope": "response", "type": "header_set", "name": "X-Chain", "value": "2"},
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "prod",
                        "replace": "dev",
                        "is_regex": False,
                        "replace_all": True,
                    },
                ],
            },
        ],
    )

    addon, writer, reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "Rewrite Test")
    try:
        # 1. Non-matching method GET should skip rw-req and rw-res-1, only run rw-res-2
        f_get = _make_flow(
            flow_id="f-get",
            method="GET",
            url="https://api.example.com/v1/orders?utm=1",
            req_headers={"X-Drop-Me": "keep"},
            res_body=b'{"env":"prod","price":100}',
        )
        await addon.requestheaders(f_get)
        await addon.request(f_get)
        addon.responseheaders(f_get)
        await addon.response(f_get)
        assert f_get.request.headers.get("X-Env") is None
        assert f_get.request.headers.get("X-Drop-Me") == "keep"
        assert "utm" in f_get.request.query
        assert f_get.response is not None
        assert f_get.response.status_code == 200
        assert f_get.response.headers.get("X-Chain") == "2"
        assert f_get.response.content == b'{"env":"dev","price":100}'

        # 2. Matching POST with gzip-encoded response exercises all 6 action types + Content-Length recalculation
        raw_res = gzip.compress(b'{"env":"prod","price":100,"note":"prod"}')
        f_post = _make_flow(
            flow_id="f-post",
            method="POST",
            url="https://api.example.com/v1/orders?page=1&debug=0&utm=ads",
            req_headers={"Content-Type": "application/json", "X-Drop-Me": "secret"},
            req_body=b'{"a":"prod","b":"prod"}',
            res_status=200,
            res_headers={
                "Content-Type": "application/json",
                "Content-Encoding": "gzip",
                "Content-Length": str(len(raw_res)),
                "X-Server-Secret": "hide",
            },
            res_body=raw_res,
        )
        assert f_post.response is not None
        f_post.response.raw_content = raw_res
        f_post.response.headers["Content-Length"] = str(len(raw_res))

        await addon.requestheaders(f_post)
        await addon.request(f_post)
        addon.responseheaders(f_post)
        await addon.response(f_post)
        await writer.flush()

        # Request checks
        assert f_post.request.headers.get("X-Env") == "staging"
        assert "X-Drop-Me" not in f_post.request.headers
        assert f_post.request.query.get("debug") == "1"
        assert f_post.request.query.get("trace") == "abc"
        assert "utm" not in f_post.request.query
        assert f_post.request.query.get("page") == "1"
        # replace_all=False only replaces first occurrence
        assert f_post.request.content == b'{"a":"stage","b":"prod"}'

        # Response checks
        assert f_post.response.status_code == 202
        assert f_post.response.reason == "Accepted"
        assert f_post.response.headers.get("X-Patched") == "yes"
        assert f_post.response.headers.get("X-Chain") == "2"
        assert "X-Server-Secret" not in f_post.response.headers
        assert f_post.response.headers.get("Content-Encoding") == "gzip"
        assert f_post.response.content == b'{"env":"dev","price":999,"note":"dev"}'
        assert int(f_post.response.headers["Content-Length"]) == len(f_post.response.raw_content or b"")
        assert "rewritten" in f_post.metadata.get("glass_tags", [])

        stored = reader.get_flow_detail("f-post")
        assert stored is not None
        assert "rewritten" in stored["tags"]
        assert stored["status_code"] == 202
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_status_set_204_strips_body_even_across_responseheaders_and_response(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-204",
                "name": "Force 204",
                "url_pattern": "api.example.com/v1/empty",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 204}],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "204 Test")
    try:
        flow = _make_flow(
            flow_id="f-204",
            url="https://api.example.com/v1/empty",
            res_status=200,
            res_headers={"Content-Type": "application/json", "Content-Length": "11"},
            res_body=b'{"ok":true}',
        )
        assert flow.response is not None
        await addon.requestheaders(flow)
        await addon.request(flow)
        # Simulate mitmproxy calling responseheaders before body is populated
        flow.response.raw_content = None
        addon.responseheaders(flow)
        assert flow.response.status_code == 204
        flow.response.raw_content = b'{"ok":true}'
        await addon.response(flow)
        assert flow.response.raw_content == b""
        assert "content-length" not in flow.response.headers
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_body_replace_skips_binary_streamed_oversized_and_gzip_bomb(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-body",
                "name": "Replace foo",
                "url_pattern": "api.example.com/*",
                "actions": [
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "foo",
                        "replace": "bar",
                        "is_regex": False,
                        "replace_all": True,
                    }
                ],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "Safety Skip Test")
    try:
        # 1. Binary Content-Type (image/png) skipped even if bytes look UTF-8
        f_png = _make_flow(
            flow_id="f-png",
            res_headers={"Content-Type": "image/png"},
            res_body=b"foo-not-text",
        )
        await addon.requestheaders(f_png)
        await addon.request(f_png)
        addon.responseheaders(f_png)
        await addon.response(f_png)
        assert f_png.response is not None and f_png.response.raw_content == b"foo-not-text"
        assert "rewritten" not in f_png.metadata.get("glass_tags", [])

        # 2. image/svg+xml IS text and should still be replaced
        f_svg = _make_flow(
            flow_id="f-svg",
            res_headers={"Content-Type": "image/svg+xml"},
            res_body=b"<svg><title>foo</title></svg>",
        )
        await addon.requestheaders(f_svg)
        await addon.request(f_svg)
        addon.responseheaders(f_svg)
        await addon.response(f_svg)
        assert f_svg.response is not None and f_svg.response.content == b"<svg><title>bar</title></svg>"
        assert "rewritten" in f_svg.metadata.get("glass_tags", [])

        # 3. Raw binary payload with NUL byte under generic Content-Type skipped
        bin_bytes = b"foo\x00\xff\xfe"
        f_bin = _make_flow(
            flow_id="f-bin",
            res_headers={"Content-Type": "text/plain"},
            res_body=bin_bytes,
        )
        await addon.requestheaders(f_bin)
        await addon.request(f_bin)
        addon.responseheaders(f_bin)
        await addon.response(f_bin)
        assert f_bin.response is not None and f_bin.response.raw_content == bin_bytes

        # 4. Streamed response skipped
        f_stream = _make_flow(
            flow_id="f-stream",
            res_headers={"Content-Type": "text/plain"},
            res_body=b"foo",
        )
        assert f_stream.response is not None
        f_stream.response.stream = True
        await addon.requestheaders(f_stream)
        await addon.request(f_stream)
        addon.responseheaders(f_stream)
        await addon.response(f_stream)
        assert f_stream.response.raw_content == b"foo"

        # 5. Oversized (> 5 MiB) response skipped
        big_body = b"foo" + (b"x" * (MAX_BODY_REPLACE_BYTES + 1024))
        f_big = _make_flow(
            flow_id="f-big",
            res_headers={"Content-Type": "text/plain"},
            res_body=big_body,
        )
        await addon.requestheaders(f_big)
        await addon.request(f_big)
        addon.responseheaders(f_big)
        await addon.response(f_big)
        assert f_big.response is not None and f_big.response.raw_content == big_body

        # 6. High-ratio gzip bomb (> 5 MiB decompressed, small compressed) skipped safely
        bomb_raw = gzip.compress(b"foo" + (b"a" * (MAX_BODY_REPLACE_BYTES + 65536)))
        assert len(bomb_raw) < 100_000
        f_bomb = _make_flow(
            flow_id="f-bomb",
            res_headers={"Content-Type": "text/plain", "Content-Encoding": "gzip"},
            res_body=bomb_raw,
        )
        assert f_bomb.response is not None
        f_bomb.response.raw_content = bomb_raw
        await addon.requestheaders(f_bomb)
        await addon.request(f_bomb)
        addon.responseheaders(f_bomb)
        await addon.response(f_bomb)
        assert f_bomb.response.raw_content == bomb_raw
        assert "rewritten" not in f_bomb.metadata.get("glass_tags", [])
    finally:
        await writer.close()


# --- 3. No Caching header rewriting & scope matching ---


@pytest.mark.asyncio
async def test_no_caching_headers_and_scope_matching(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.update_no_caching(enabled=True, scope="patterns", patterns=["api.example.com/v1/*"])

    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "No Cache Test")
    try:
        # Matched flow: strips conditional request headers & cache validators, adds no-cache headers
        f_hit = _make_flow(
            flow_id="f-hit",
            url="https://api.example.com/v1/feed",
            req_headers={
                "If-None-Match": '"abc"',
                "If-Modified-Since": "Wed, 21 Oct 2025 07:28:00 GMT",
                "If-Unmodified-Since": "Wed, 21 Oct 2025 07:28:00 GMT",
                "If-Range": '"abc"',
                "Cache-Control": "max-age=3600",
            },
            res_headers={
                "Content-Type": "application/json",
                "ETag": '"xyz"',
                "Last-Modified": "Wed, 21 Oct 2025 07:28:00 GMT",
                "Expires": "Thu, 22 Oct 2026 07:28:00 GMT",
                "Cache-Control": "public, max-age=86400",
            },
        )
        await addon.requestheaders(f_hit)
        await addon.request(f_hit)
        addon.responseheaders(f_hit)
        await addon.response(f_hit)

        for removed in ("If-None-Match", "If-Modified-Since", "If-Unmodified-Since", "If-Range"):
            assert removed not in f_hit.request.headers
        assert f_hit.request.headers.get("Cache-Control") == "no-cache"
        assert f_hit.request.headers.get("Pragma") == "no-cache"

        assert f_hit.response is not None
        for removed in ("ETag", "Last-Modified", "Expires"):
            assert removed not in f_hit.response.headers
        assert f_hit.response.headers.get("Cache-Control") == "no-store, no-cache, must-revalidate"
        assert "no-cache" in f_hit.metadata.get("glass_tags", [])

        # Unmatched host remains untouched
        f_miss = _make_flow(
            flow_id="f-miss",
            url="https://cdn.other.com/app.js",
            req_headers={"If-None-Match": '"keep-etag"'},
            res_headers={"Content-Type": "application/javascript", "ETag": '"keep-etag"', "Cache-Control": "max-age=60"},
        )
        await addon.requestheaders(f_miss)
        await addon.request(f_miss)
        addon.responseheaders(f_miss)
        await addon.response(f_miss)

        assert f_miss.request.headers.get("If-None-Match") == '"keep-etag"'
        assert f_miss.response is not None
        assert f_miss.response.headers.get("ETag") == '"keep-etag"'
        assert f_miss.response.headers.get("Cache-Control") == "max-age=60"
        assert "no-cache" not in f_miss.metadata.get("glass_tags", [])

        # Switch to global scope ("all"): now cdn.other.com IS stripped
        store.update_no_caching(enabled=True, scope="all")
        f_all = _make_flow(
            flow_id="f-all",
            url="https://cdn.other.com/app.js",
            req_headers={"If-None-Match": '"drop-me"'},
            res_headers={"Content-Type": "application/javascript", "ETag": '"drop-me"'},
        )
        await addon.requestheaders(f_all)
        await addon.request(f_all)
        addon.responseheaders(f_all)
        await addon.response(f_all)
        assert "If-None-Match" not in f_all.request.headers
        assert f_all.response is not None and "ETag" not in f_all.response.headers
        assert "no-cache" in f_all.metadata.get("glass_tags", [])

        # Even when recording is paused, active No Caching rules continue taking effect
        addon.set_recording(False)
        f_paused_rec = _make_flow(
            flow_id="f-paused-rec",
            url="https://api.example.com/v1/paused",
            req_headers={"If-None-Match": '"drop-while-paused"'},
            res_headers={"Content-Type": "application/json", "ETag": '"drop-while-paused"'},
        )
        await addon.requestheaders(f_paused_rec)
        await addon.request(f_paused_rec)
        addon.responseheaders(f_paused_rec)
        await addon.response(f_paused_rec)
        assert "If-None-Match" not in f_paused_rec.request.headers
        assert f_paused_rec.response is not None and "ETag" not in f_paused_rec.response.headers

        # Internal onboarding host (http://glass.local/) MUST bypass Rewrite & No Caching
        addon.set_recording(True)
        f_internal = _make_flow(
            flow_id="f-internal",
            url="http://glass.local/",
            req_headers={"If-None-Match": '"keep-internal"'},
            res_headers={"Content-Type": "text/html", "ETag": '"keep-internal"'},
        )
        await addon.requestheaders(f_internal)
        addon.responseheaders(f_internal)
        await addon.response(f_internal)
        assert f_internal.request.headers.get("If-None-Match") == '"keep-internal"'
        assert f_internal.response is not None and f_internal.response.headers.get("ETag") == '"keep-internal"'
    finally:
        await writer.close()


# --- 4. Full execution order: No Caching -> Rewrite -> Map Remote -> Map Local (short-circuit) -> Breakpoint ---


@pytest.mark.asyncio
async def test_execution_order_request_and_response_pipelines(tmp_path: Path) -> None:
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    bps = BreakpointManager(tmp_path / "breakpoints.json")

    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        modify_enabled=True,
        no_caching={"enabled": True, "scope": "all", "patterns": []},
        modify_rules=[
            {
                "id": "rw-override-cache",
                "name": "Rewrite after No Caching",
                "url_pattern": "api.prod.com/v1/*",
                "actions": [
                    # Runs AFTER No Caching: overrides Cache-Control and adds query param before Map Remote
                    {"scope": "request", "type": "header_set", "name": "Cache-Control", "value": "no-cache, x-rw=1"},
                    {"scope": "request", "type": "query_set", "name": "from_rw", "value": "yes"},
                    # Response runs AFTER No Caching(response) and BEFORE Response Breakpoint
                    # Override the SAME Cache-Control header set by No Caching to prove strict ordering.
                    {"scope": "response", "type": "header_set", "name": "Cache-Control", "value": "no-store, x-rw-res=1"},
                    {"scope": "response", "type": "body_replace", "match": "ORIGIN", "replace": "REWRITTEN"},
                ],
            }
        ],
        map_remote_rules=[
            {
                "id": "mr-1",
                "name": "Prod to Staging",
                "url_pattern": "api.prod.com/v1/*",
                "target_url": "http://127.0.0.1:9999/v2",
                "preserve_path": True,
            }
        ],
        map_local_rules=[
            {
                "id": "ml-short",
                "name": "Short-circuit on mapped target",
                "url_pattern": "127.0.0.1/v2/short*",
                "status_code": 200,
                "content_type": "application/json",
                "body_text": '{"source":"ORIGIN"}',
            }
        ],
    )
    bps.replace(
        enabled=True,
        rules=[
            {
                "id": "bp-all",
                "name": "Break mapped traffic",
                "url_pattern": "127.0.0.1/v2/*",
                "break_request": True,
                "break_response": True,
            }
        ],
    )

    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store, breakpoints=bps)
    await writer.create_session("s1", "Order Test")
    try:
        # Case A: Map Local short-circuits -> Request Breakpoint MUST NOT trigger!
        #         Then response runs No Caching -> Rewrite(response) -> Response Breakpoint (sees REWRITTEN body).
        f_short = _make_flow(
            flow_id="f-short",
            url="https://api.prod.com/v1/short?orig=1",
            req_headers={"If-None-Match": '"e1"'},
            res_status=None,
        )
        await addon.requestheaders(f_short)
        await asyncio.wait_for(addon.request(f_short), timeout=2.0)

        # Verify request pipeline: No Caching -> Rewrite -> Map Remote -> Map Local (short-circuit, no req BP pause)
        assert "If-None-Match" not in f_short.request.headers
        assert f_short.request.headers.get("Pragma") == "no-cache"
        assert f_short.request.headers.get("Cache-Control") == "no-cache, x-rw=1"
        assert f_short.request.pretty_url == "http://127.0.0.1:9999/v2/short?orig=1&from_rw=yes"
        assert f_short.response is not None
        assert f_short.response.content == b'{"source":"ORIGIN"}'
        assert bps.list_paused() == []
        assert {"no-cache", "rewritten", "map_remote", "map_local"}.issubset(
            set(f_short.metadata.get("glass_tags", []))
        )

        # Now run response lifecycle: No Caching -> Rewrite(response) -> Response Breakpoint
        seen_at_res_bp: dict[str, Any] = {}

        async def _resume_res_bp() -> None:
            for _ in range(50):
                paused = bps.get_paused("f-short")
                if paused is not None:
                    seen_at_res_bp["body"] = paused["body_text"]
                    seen_at_res_bp["headers"] = dict(paused["headers"])
                    bps.resolve(
                        "f-short",
                        action="resume",
                        modifications={"body_text": paused["body_text"].replace("REWRITTEN", "BP_FINAL")},
                    )
                    return
                await asyncio.sleep(0.01)

        addon.responseheaders(f_short)
        res_task = asyncio.create_task(addon.response(f_short))
        bp_task = asyncio.create_task(_resume_res_bp())
        await asyncio.wait_for(asyncio.gather(res_task, bp_task), timeout=5.0)

        assert seen_at_res_bp["body"] == '{"source":"REWRITTEN"}'
        # Proves Rewrite(response) ran AFTER No Caching(response) and BEFORE Response Breakpoint
        assert seen_at_res_bp["headers"].get("Cache-Control") == "no-store, x-rw-res=1"
        assert f_short.response.content == b'{"source":"BP_FINAL"}'
        assert "breakpoint" in f_short.metadata.get("glass_tags", [])

        # Case B: No Map Local match -> Request Breakpoint triggers and sees No Caching + Rewrite + Map Remote output
        f_pass = _make_flow(
            flow_id="f-pass",
            url="https://api.prod.com/v1/upstream?orig=1",
            req_headers={"If-None-Match": '"e2"'},
            res_status=None,
        )
        seen_at_req_bp: dict[str, Any] = {}

        async def _resume_req_bp() -> None:
            for _ in range(50):
                paused = bps.get_paused("f-pass")
                if paused is not None:
                    seen_at_req_bp["url"] = paused["url"]
                    seen_at_req_bp["headers"] = dict(paused["headers"])
                    bps.resolve("f-pass", action="resume")
                    return
                await asyncio.sleep(0.01)

        await addon.requestheaders(f_pass)
        req_task = asyncio.create_task(addon.request(f_pass))
        bp_req_task = asyncio.create_task(_resume_req_bp())
        await asyncio.wait_for(asyncio.gather(req_task, bp_req_task), timeout=5.0)

        assert seen_at_req_bp["url"] == "http://127.0.0.1:9999/v2/upstream?orig=1&from_rw=yes"
        assert seen_at_req_bp["headers"].get("Cache-Control") == "no-cache, x-rw=1"
        assert "If-None-Match" not in seen_at_req_bp["headers"]
    finally:
        await writer.close()


# --- 5. Rule Bundle export/import with Rewrite + No Caching & legacy bundle compat ---


def test_rule_bundle_export_import_with_modify_and_no_caching(tmp_path: Path) -> None:
    def _make_ctrl(subdir: str) -> Any:
        d = tmp_path / subdir
        d.mkdir(parents=True, exist_ok=True)
        return SimpleNamespace(
            ssl_rules=SslRuleStore(d / "ssl.json"),
            rewrite_rules=RewriteRuleStore(d / "rewrite.json"),
            breakpoints=BreakpointManager(d / "bp.json"),
            host_mapping=HostMappingStore(d / "hosts.json"),
            network_profile=NetworkProfileStore(d / "net.json"),
            decrypt_hooks=DecryptHookStore(d / "hooks.json"),
        )

    src = _make_ctrl("src")
    src.rewrite_rules.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-b1",
                "name": "Bundle Rewrite",
                "url_pattern": "api.bundle.com/*",
                "actions": [{"scope": "request", "type": "header_set", "name": "X-Bundle", "value": "1"}],
            }
        ],
        no_caching={"enabled": True, "scope": "patterns", "patterns": ["api.bundle.com/*"]},
    )

    bundle = export_rule_bundle(src, sections=["rewrite_rules"])
    rw_sec = bundle["sections"]["rewrite_rules"]
    assert rw_sec["modify_enabled"] is True
    assert [r["id"] for r in rw_sec["modify_rules"]] == ["rw-b1"]
    assert rw_sec["no_caching"] == {"enabled": True, "scope": "patterns", "patterns": ["api.bundle.com/*"]}

    # Merge into a target that already has a different modify rule & no_caching pattern
    dst = _make_ctrl("dst")
    dst.rewrite_rules.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-local-only",
                "name": "Existing Rewrite",
                "url_pattern": "existing.com/*",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 201}],
            }
        ],
        no_caching={"enabled": False, "scope": "patterns", "patterns": ["existing.com/*"]},
    )
    import_rule_bundle(dst, bundle, mode="merge")
    merged = dst.rewrite_rules.snapshot()
    assert {r["id"] for r in merged["modify_rules"]} == {"rw-local-only", "rw-b1"}
    assert merged["no_caching"]["enabled"] is True
    assert merged["no_caching"]["patterns"] == ["existing.com/*", "api.bundle.com/*"]

    # Legacy bundle (without modify_rules / no_caching) in merge mode preserves existing modify_rules & no_caching
    legacy_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "rewrite_rules": {
                "map_local_enabled": True,
                "map_remote_enabled": True,
                "map_local_rules": [
                    {
                        "id": "ml-old",
                        "name": "Old Bundle ML",
                        "url_pattern": "old.example.com/*",
                        "body_text": "ok",
                    }
                ],
                "map_remote_rules": [],
            }
        },
    }
    import_rule_bundle(dst, legacy_bundle, mode="merge")
    after_legacy_merge = dst.rewrite_rules.snapshot()
    assert [r["id"] for r in after_legacy_merge["map_local_rules"]] == ["ml-old"]
    assert {r["id"] for r in after_legacy_merge["modify_rules"]} == {"rw-local-only", "rw-b1"}
    assert after_legacy_merge["no_caching"]["enabled"] is True

    # Legacy bundle in replace mode resets modify_rules and no_caching cleanly
    import_rule_bundle(dst, legacy_bundle, mode="replace")
    after_legacy_replace = dst.rewrite_rules.snapshot()
    assert after_legacy_replace["modify_rules"] == []
    assert after_legacy_replace["no_caching"] == {"enabled": False, "scope": "all", "patterns": []}


# --- 6. Control REST API & CLI token security boundary ---


@pytest.mark.asyncio
async def test_control_api_rewrite_and_no_caching_routes_and_cli_boundary(tmp_path: Path) -> None:
    session_token = "sess-m4-token"
    cli_token = "cli-m4-token"
    db_path = tmp_path / "glass.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    await writer.create_session("s1", "Control Test")

    rw_store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    controller = SimpleNamespace(
        session_id="s1",
        recording=True,
        proxy_host="127.0.0.1",
        proxy_port=8888,
        upstream_proxy=None,
        local_capture=False,
        local_capture_filter="",
        wireguard_enabled=False,
        wireguard_port=51820,
        wireguard_restore_state="idle",
        cert_portal_port=0,
        max_sessions=50,
        max_storage_mb=2048,
        ssl_rules=SslRuleStore(tmp_path / "ssl.json"),
        rewrite_rules=rw_store,
        breakpoints=BreakpointManager(tmp_path / "bp.json"),
        proto_schemas=None,
        decrypt_hooks=DecryptHookStore(tmp_path / "hooks.json"),
        host_mapping=HostMappingStore(tmp_path / "hosts.json"),
        network_profile=NetworkProfileStore(tmp_path / "net.json"),
    )

    cfg = EngineConfig(
        session_token=session_token,
        cli_token=cli_token,
        agent_access_mode="debug",
        control_port=0,
        data_dir=tmp_path,
        certs_dir=tmp_path / "certs",
    )
    ws_hub = WsHub(
        session_token=session_token,
        get_state=lambda: {"session_id": "s1", "recording": True, "rewrite_rules": rw_store.snapshot()},
        cli_token=cli_token,
        agent_access_mode="debug",
    )
    server = ControlServer(
        config=cfg,
        controller=controller,  # type: ignore[arg-type]
        writer=writer,
        reader=reader,
        ws_hub=ws_hub,
    )
    port = await server.start()
    base = f"http://127.0.0.1:{port}/api/v1"
    sess_headers = {"Authorization": f"Bearer {session_token}"}
    cli_headers = {"Authorization": f"Bearer {cli_token}"}

    try:
        async with aiohttp.ClientSession() as client:
            # 1. CLI token CANNOT mutate No Caching or persisted rewrite rules (403 CLI_FORBIDDEN)
            async with client.put(
                f"{base}/rewrite-rules/no-caching",
                headers=cli_headers,
                json={"enabled": True},
            ) as resp:
                assert resp.status == 403
                assert (await resp.json())["code"] == "CLI_FORBIDDEN"

            # 2. Session token toggles No Caching via lightweight endpoint & pushes WS rewrite_rules.changed
            async with client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws") as ws:
                await ws.send_json({"type": "auth", "token": session_token})
                auth_msg = await asyncio.wait_for(ws.receive_json(), timeout=5.0)
                assert auth_msg["type"] == "auth_ok"

                async with client.put(
                    f"{base}/rewrite-rules/no-caching",
                    headers=sess_headers,
                    json={"enabled": True, "scope": "patterns", "patterns": ["api.example.com/*"]},
                ) as resp:
                    assert resp.status == 200
                    data = await resp.json()
                    assert data["no_caching"] == {
                        "enabled": True,
                        "scope": "patterns",
                        "patterns": ["api.example.com/*"],
                    }

                ws_evt = await asyncio.wait_for(ws.receive_json(), timeout=5.0)
                assert ws_evt["type"] == "rewrite_rules.changed"
                assert ws_evt["rewrite_rules"]["no_caching"]["enabled"] is True

            # 3. Session token saves Rewrite rules via PUT /api/v1/rewrite-rules without clobbering no_caching
            async with client.put(
                f"{base}/rewrite-rules",
                headers=sess_headers,
                json={
                    "map_local_enabled": True,
                    "map_remote_enabled": True,
                    "modify_enabled": True,
                    "map_local_rules": [],
                    "map_remote_rules": [],
                    "modify_rules": [
                        {
                            "id": "rw-api-1",
                            "name": "API Header",
                            "url_pattern": "api.example.com/*",
                            "actions": [{"scope": "request", "type": "header_set", "name": "X-Api", "value": "v2"}],
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200
                data = await resp.json()
                assert len(data["modify_rules"]) == 1
                assert data["modify_rules"][0]["id"] == "rw-api-1"
                # Preserved!
                assert data["no_caching"]["enabled"] is True
                assert data["no_caching"]["patterns"] == ["api.example.com/*"]

            # 4. Invalid payloads return 400
            async with client.put(
                f"{base}/rewrite-rules/no-caching",
                headers=sess_headers,
                json={"enabled": "true"},
            ) as resp:
                assert resp.status == 400

            async with client.put(
                f"{base}/rewrite-rules",
                headers=sess_headers,
                json={
                    "map_local_enabled": True,
                    "map_remote_enabled": True,
                    "map_local_rules": [],
                    "map_remote_rules": [],
                    "modify_rules": [
                        {
                            "url_pattern": "api.example.com/*",
                            "actions": [{"scope": "request", "type": "status_set", "status_code": 500}],
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 400

            # 5. CLI read-only GET /api/v1/rewrite-rules works and reflects updated modify_rules & no_caching
            async with client.get(f"{base}/rewrite-rules", headers=cli_headers) as resp:
                assert resp.status == 200
                snap = await resp.json()
                assert len(snap["modify_rules"]) == 1
                assert snap["no_caching"]["enabled"] is True

            # 6. Partial PUT /api/v1/rewrite-rules (modify_rules only) preserves existing Map Local/Remote rules
            async with client.put(
                f"{base}/rewrite-rules",
                headers=sess_headers,
                json={
                    "map_local_enabled": True,
                    "map_remote_enabled": False,
                    "map_local_rules": [
                        {
                            "id": "ml-keep",
                            "name": "Keep Local",
                            "url_pattern": "api.example.com/mock*",
                            "body_text": "mock",
                        }
                    ],
                    "map_remote_rules": [
                        {
                            "id": "mr-keep",
                            "name": "Keep Remote",
                            "url_pattern": "api.example.com/rem*",
                            "target_url": "http://127.0.0.1:9000",
                        }
                    ],
                },
            ) as resp:
                assert resp.status == 200

            async with client.put(
                f"{base}/rewrite-rules",
                headers=sess_headers,
                json={
                    "modify_enabled": False,
                    "modify_rules": [],
                },
            ) as resp:
                assert resp.status == 200
                partial_snap = await resp.json()
                assert partial_snap["modify_enabled"] is False
                assert partial_snap["modify_rules"] == []
                assert [r["id"] for r in partial_snap["map_local_rules"]] == ["ml-keep"]
                assert [r["id"] for r in partial_snap["map_remote_rules"]] == ["mr-keep"]
                assert partial_snap["map_local_enabled"] is True
                assert partial_snap["map_remote_enabled"] is False

            # Explicit wrong types on optional fields and explicit null scope/patterns return 400
            async with client.put(
                f"{base}/rewrite-rules",
                headers=sess_headers,
                json={"map_local_rules": "not-a-list"},
            ) as resp:
                assert resp.status == 400

            async with client.put(
                f"{base}/rewrite-rules/no-caching",
                headers=sess_headers,
                json={"enabled": True, "scope": None},
            ) as resp:
                assert resp.status == 400

            async with client.put(
                f"{base}/rewrite-rules/no-caching",
                headers=sess_headers,
                json={"enabled": True, "patterns": None},
            ) as resp:
                assert resp.status == 400
    finally:
        await server.stop()
        await writer.close()


# --- 7. Round 1 regression suite (F-01..F-08, F-11..F-13, F-18) ---


@pytest.mark.asyncio
async def test_corrupt_regex_template_isolated_at_runtime_and_map_local_still_runs(tmp_path: Path) -> None:
    """F-01: Corrupt regex template loaded from legacy disk JSON must not crash request() or bypass Map Local."""
    rules_path = tmp_path / "rewrite_rules.json"
    rules_path.write_text(
        json.dumps(
            {
                "map_local_enabled": True,
                "map_remote_enabled": True,
                "modify_enabled": True,
                "map_local_rules": [
                    {
                        "id": "ml-after-bad-rw",
                        "name": "Local Fallback",
                        "url_pattern": "api.example.com/v1/*",
                        "status_code": 200,
                        "body_text": '{"ok":true}',
                    }
                ],
                "map_remote_rules": [],
                "modify_rules": [
                    {
                        "id": "rw-corrupt",
                        "name": "Corrupt Regex Template",
                        "url_pattern": "api.example.com/v1/*",
                        "actions": [
                            {
                                "scope": "request",
                                "type": "body_replace",
                                "match": "foo",
                                "replace": r"\g<missing>",
                                "is_regex": True,
                                "replace_all": True,
                            }
                        ],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    store = RewriteRuleStore(rules_path)
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F01 Test")
    try:
        flow = _make_flow(
            flow_id="f-f01",
            method="POST",
            url="https://api.example.com/v1/items",
            req_headers={"Content-Type": "text/plain"},
            req_body=b"hello foo world",
            res_status=None,
        )
        await addon.requestheaders(flow)
        await addon.request(flow)
        assert flow.request.content == b"hello foo world"
        assert flow.response is not None
        assert flow.response.content == b'{"ok":true}'
        assert "map_local" in flow.metadata.get("glass_tags", [])
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_body_replace_expansion_cap_literal_regex_and_chained(tmp_path: Path) -> None:
    """F-02: Output expansion exceeding MAX_BODY_REPLACE_BYTES is rejected for literal, regex, and chained actions."""
    from glass_engine.rewrite_rules import apply_body_replace_text

    # 1. Direct helper checks (literal & regex & multi-byte UTF-8)
    seed_100k = "a" * 100_000
    out_lit, chg_lit = apply_body_replace_text(
        seed_100k,
        match="a",
        replace="x" * 100,
        is_regex=False,
        replace_all=True,
        max_output_bytes=MAX_BODY_REPLACE_BYTES,
    )
    assert chg_lit is False and out_lit == seed_100k

    out_re, chg_re = apply_body_replace_text(
        seed_100k,
        match="a",
        replace="x" * 100,
        is_regex=True,
        replace_all=True,
        max_output_bytes=MAX_BODY_REPLACE_BYTES,
    )
    assert chg_re is False and out_re == seed_100k

    # Multi-byte UTF-8 character (4 bytes per emoji): 200k * 4 * 8 = 6.4 MB > 5 MiB
    out_mb, chg_mb = apply_body_replace_text(
        "a" * 200_000,
        match="a",
        replace="\U0001f680" * 8,
        is_regex=False,
        replace_all=True,
        max_output_bytes=MAX_BODY_REPLACE_BYTES,
    )
    assert chg_mb is False and len(out_mb) == 200_000

    # 2. Chained rules in addon: step 1 expands 100 KB -> 1 MB (allowed); step 2 tries 1 MB -> 10 MB (skipped)
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-expand-chain",
                "name": "Expand Chain",
                "url_pattern": "api.example.com/*",
                "actions": [
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "a",
                        "replace": "b" * 10,
                        "is_regex": False,
                        "replace_all": True,
                    },
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "b",
                        "replace": "c" * 10,
                        "is_regex": True,
                        "replace_all": True,
                    },
                ],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F02 Test")
    try:
        flow = _make_flow(
            flow_id="f-f02",
            res_headers={"Content-Type": "text/plain"},
            res_body=b"a" * 100_000,
        )
        await addon.requestheaders(flow)
        await addon.request(flow)
        addon.responseheaders(flow)
        await addon.response(flow)
        assert flow.response is not None
        assert flow.response.content == b"b" * 1_000_000
        assert len(flow.response.raw_content or b"") <= MAX_BODY_REPLACE_BYTES
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_body_replace_skips_protobuf_grpc_mutated_binary_ct_and_paused_sse(tmp_path: Path) -> None:
    """F-03: Protobuf/gRPC, binary->text Content-Type coercion, and SSE under paused recording must skip body_replace."""
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-coerce-ct",
                "name": "Coerce CT then Body Replace",
                "url_pattern": "api.example.com/*",
                "actions": [
                    {"scope": "request", "type": "header_set", "name": "Content-Type", "value": "text/plain"},
                    {"scope": "request", "type": "body_replace", "match": "foo", "replace": "bar"},
                    {"scope": "response", "type": "header_set", "name": "Content-Type", "value": "text/plain"},
                    {"scope": "response", "type": "body_replace", "match": "foo", "replace": "bar"},
                ],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F03 Test")
    try:
        # 1. Valid UTF-8 protobuf wire bytes under google protobuf / grpc content types
        proto_wire = b"\x0a\x03foo"
        for idx, ct in enumerate(
            (
                "application/vnd.google.protobuf",
                "application/x-google-protobuf",
                "application/grpc",
                "application/grpc-web",
                "application/grpc-web-text",
            )
        ):
            flow = _make_flow(
                flow_id=f"f-proto-{idx}",
                method="POST",
                req_headers={"Content-Type": ct},
                req_body=proto_wire,
                res_headers={"Content-Type": ct},
                res_body=proto_wire,
            )
            await addon.requestheaders(flow)
            await addon.request(flow)
            addon.responseheaders(flow)
            await addon.response(flow)
            assert flow.request.raw_content == proto_wire
            assert flow.response is not None and flow.response.raw_content == proto_wire

        # 2. Binary image/png & application/octet-stream coerced to text/plain by earlier header_set
        f_coerce = _make_flow(
            flow_id="f-coerce",
            method="POST",
            req_headers={"Content-Type": "application/octet-stream"},
            req_body=b"foo-req",
            res_headers={"Content-Type": "image/png"},
            res_body=b"foo-res",
        )
        await addon.requestheaders(f_coerce)
        await addon.request(f_coerce)
        addon.responseheaders(f_coerce)
        await addon.response(f_coerce)
        assert f_coerce.request.raw_content == b"foo-req"
        assert f_coerce.response is not None and f_coerce.response.raw_content == b"foo-res"

        # 3. SSE response when recording=False MUST still be recognized as SSE and skip body_replace
        addon.set_recording(False)
        f_sse_paused = _make_flow(
            flow_id="f-sse-paused",
            res_headers={"Content-Type": "text/event-stream"},
            res_body=b"data: foo\n\n",
        )
        await addon.requestheaders(f_sse_paused)
        await addon.request(f_sse_paused)
        addon.responseheaders(f_sse_paused)
        await addon.response(f_sse_paused)
        assert f_sse_paused.response is not None and f_sse_paused.response.raw_content == b"data: foo\n\n"
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_status_set_bodyless_and_bodyless_to_normal_with_real_mitmproxy_http_stream(tmp_path: Path) -> None:
    """F-04: Drive real mitmproxy HttpStream for >5 MiB streamed, chunked, SSE -> 204/304 and 304 -> 200."""
    from mitmproxy import options as mitm_options
    from mitmproxy.proxy import commands as proxy_commands
    from mitmproxy.proxy import context as mitm_context
    from mitmproxy.proxy import events as proxy_events
    from mitmproxy.proxy.layers import http as http_layer

    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-to-204",
                "name": "Force 204",
                "url_pattern": "api.example.com/to204/*",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 204}],
            },
            {
                "id": "rw-to-304",
                "name": "Force 304",
                "url_pattern": "api.example.com/to304/*",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 304}],
            },
            {
                "id": "rw-304-to-200",
                "name": "304 to 200",
                "url_pattern": "api.example.com/to200/*",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 200}],
            },
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F04 Stream Test")

    async def _drive_stream(
        *,
        url: str,
        res: http.Response,
        chunks: list[bytes],
        trailers: http.Headers | None = None,
    ) -> tuple[http.HTTPFlow, list[Any]]:
        opts = mitm_options.Options()
        opts.add_option("stream_large_bodies", str | None, "5m", "")
        opts.add_option("body_size_limit", str | None, None, "")
        opts.add_option("store_streamed_bodies", bool, False, "")
        opts.add_option("validate_inbound_headers", bool, True, "")
        opts.add_option("rawtcp", bool, True, "")
        client = mitm_connection.Client(peername=("127.0.0.1", 51000), sockname=("127.0.0.1", 8888))
        ctx = mitm_context.Context(client, opts)
        ctx.server = mitm_connection.Server(address=("api.example.com", 443))
        stream = http_layer.HttpStream(ctx, stream_id=1)
        req = http.Request.make("GET", url, b"", {})
        stream.flow = http.HTTPFlow(client, ctx.server)
        stream.flow.request = req
        stream.client_state = stream.state_done
        stream.server_state = stream.state_wait_for_response_headers

        await addon.requestheaders(stream.flow)
        await addon.request(stream.flow)

        sent_to_client: list[Any] = []

        async def _pump(ev: Any) -> None:
            queue: list[Any] = [ev]
            while queue:
                cur = queue.pop(0)
                for cmd in stream.handle_event(cur):
                    if isinstance(cmd, http_layer.HttpResponseHeadersHook):
                        addon.responseheaders(cmd.flow)
                        queue.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.HttpResponseHook):
                        await addon.response(cmd.flow)
                        queue.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, proxy_commands.StartHook):
                        queue.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is ctx.client:
                        sent_to_client.append(cmd.event)

        await _pump(http_layer.ResponseHeaders(1, res, end_stream=(len(chunks) == 0 and trailers is None)))
        for c in chunks:
            await _pump(http_layer.ResponseData(1, c))
        if trailers is not None:
            await _pump(http_layer.ResponseTrailers(1, trailers))
        await _pump(http_layer.ResponseEndOfMessage(1))
        return stream.flow, sent_to_client

    try:
        six_mib = 6 * 1024 * 1024
        one_mib_chunk = b"x" * (1024 * 1024)

        # Case 1: 6 MiB Content-Length 200 -> 204 emits 0 ResponseData & 0 ResponseTrailers
        res_big = http.Response.make(200, b"", {"Content-Type": "application/octet-stream"})
        res_big.raw_content = None
        res_big.headers["Content-Length"] = str(six_mib)
        flow1, evts1 = await _drive_stream(
            url="https://api.example.com/to204/big",
            res=res_big,
            chunks=[one_mib_chunk] * 6,
            trailers=http.Headers([(b"X-Trailer", b"drop-me")]),
        )
        assert flow1.response is not None and flow1.response.status_code == 204
        assert "content-length" not in flow1.response.headers
        assert not any(isinstance(e, http_layer.ResponseData) for e in evts1)
        assert not any(isinstance(e, http_layer.ResponseTrailers) for e in evts1)
        assert any(isinstance(e, http_layer.ResponseHeaders) and e.response.status_code == 204 and e.end_stream for e in evts1)
        assert any(isinstance(e, http_layer.ResponseEndOfMessage) for e in evts1)

        # Case 2: 6 MiB chunked 200 -> 204 keeps response_body_buf cleared and emits 0 ResponseData
        res_chunked = http.Response.make(
            200, b"", {"Content-Type": "text/plain", "Transfer-Encoding": "chunked"}
        )
        res_chunked.raw_content = None
        flow2, evts2 = await _drive_stream(
            url="https://api.example.com/to204/chunked",
            res=res_chunked,
            chunks=[one_mib_chunk] * 6,
        )
        assert flow2.response is not None and flow2.response.status_code == 204
        assert flow2.response.raw_content == b""
        assert "transfer-encoding" not in flow2.response.headers
        assert not any(isinstance(e, http_layer.ResponseData) for e in evts2)

        # Case 3: SSE 200 -> 204 skips SSE callback and drops streamed chunks
        res_sse = http.Response.make(200, b"", {"Content-Type": "text/event-stream"})
        res_sse.raw_content = None
        flow3, evts3 = await _drive_stream(
            url="https://api.example.com/to204/sse",
            res=res_sse,
            chunks=[b"data: hello\n\n", b"data: world\n\n"],
        )
        assert flow3.response is not None and flow3.response.status_code == 204
        assert not flow3.metadata.get("glass_is_sse")
        assert not any(isinstance(e, http_layer.ResponseData) for e in evts3)

        # Case 4: 200 chunked -> 304 strips Transfer-Encoding and trailers
        res_304 = http.Response.make(
            200, b"", {"Content-Type": "application/json", "Transfer-Encoding": "chunked"}
        )
        res_304.raw_content = None
        flow4, evts4 = await _drive_stream(
            url="https://api.example.com/to304/item",
            res=res_304,
            chunks=[b'{"hello":"world"}'],
            trailers=http.Headers([(b"X-Checksum", b"abc")]),
        )
        assert flow4.response is not None and flow4.response.status_code == 304
        assert "transfer-encoding" not in flow4.response.headers
        assert flow4.response.trailers is None
        assert not any(isinstance(e, http_layer.ResponseData) for e in evts4)
        assert not any(isinstance(e, http_layer.ResponseTrailers) for e in evts4)

        # Case 5: 304 carrying representation Content-Length: 6 MiB -> 200 normalizes Content-Length to 0
        res_304_to_200 = http.Response.make(304, b"", {"Content-Type": "application/json"})
        res_304_to_200.raw_content = None
        res_304_to_200.headers["Content-Length"] = str(six_mib)
        flow5, evts5 = await _drive_stream(
            url="https://api.example.com/to200/cached",
            res=res_304_to_200,
            chunks=[],
        )
        assert flow5.response is not None and flow5.response.status_code == 200
        assert flow5.response.headers.get("Content-Length") == "0"
        assert flow5.response.raw_content == b""
        hdr_evts = [e for e in evts5 if isinstance(e, http_layer.ResponseHeaders)]
        assert len(hdr_evts) == 1 and hdr_evts[0].response.headers.get("Content-Length") == "0"
    finally:
        await writer.close()


def test_rule_bundle_import_is_atomic_when_any_section_fails_validation(tmp_path: Path) -> None:
    """F-05: A bundle with valid ssl_rules + invalid rewrite_rules must NOT partially apply ssl_rules."""
    d = tmp_path / "atomic"
    d.mkdir(parents=True, exist_ok=True)
    ctrl = SimpleNamespace(
        ssl_rules=SslRuleStore(d / "ssl.json"),
        rewrite_rules=RewriteRuleStore(d / "rewrite.json"),
        breakpoints=BreakpointManager(d / "bp.json"),
        host_mapping=HostMappingStore(d / "hosts.json"),
        network_profile=NetworkProfileStore(d / "net.json"),
        decrypt_hooks=DecryptHookStore(d / "hooks.json"),
    )
    ctrl.ssl_rules.replace(
        mode="allowlist",
        include_rules=[{"pattern": "safe.example.com", "enabled": True}],
        exclude_rules=[],
    )
    ctrl.rewrite_rules.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-existing",
                "name": "Existing",
                "url_pattern": "safe.example.com/*",
                "actions": [{"scope": "request", "type": "header_set", "name": "X-Safe", "value": "1"}],
            }
        ],
    )

    bad_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "ssl_rules": {"mode": "all", "include_rules": [], "exclude_rules": []},
            "rewrite_rules": {
                "map_local_enabled": True,
                "map_remote_enabled": True,
                "modify_enabled": True,
                "map_local_rules": [],
                "map_remote_rules": [],
                "modify_rules": [
                    {
                        "url_pattern": "api.example.com/*",
                        "actions": [{"scope": "request", "type": "status_set", "status_code": 200}],
                    }
                ],
            },
        },
    }
    with pytest.raises(ValueError):
        import_rule_bundle(ctrl, bad_bundle, mode="replace")

    # SSL rules must remain completely untouched ("allowlist")!
    ssl_after = ctrl.ssl_rules.snapshot()
    assert ssl_after["mode"] == "allowlist"
    assert [dom["pattern"] for dom in ssl_after["include_rules"]] == ["safe.example.com"]
    assert [r["id"] for r in ctrl.rewrite_rules.snapshot()["modify_rules"]] == ["rw-existing"]

    # Reverse direction: valid rewrite_rules + invalid ssl_rules must NOT mutate rewrite_rules
    bad_ssl_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "rewrite_rules": {
                "map_local_enabled": False,
                "map_remote_enabled": False,
                "modify_enabled": False,
                "map_local_rules": [],
                "map_remote_rules": [],
                "modify_rules": [],
            },
            "ssl_rules": {"mode": "invalid_mode", "include_rules": [], "exclude_rules": []},
        },
    }
    with pytest.raises(ValueError):
        import_rule_bundle(ctrl, bad_ssl_bundle, mode="replace")
    assert [r["id"] for r in ctrl.rewrite_rules.snapshot()["modify_rules"]] == ["rw-existing"]


@pytest.mark.asyncio
async def test_cli_redaction_for_rewrite_rules_across_rest_and_ws(tmp_path: Path) -> None:
    """F-06: CLI tokens (allow_cli_unredacted=False) get redacted rewrite snapshots on REST, WS auth_ok, and WS push."""
    session_token = "sess-redact-tok"
    cli_token = "cli-redact-tok"
    db_path = tmp_path / "glass.db"
    blobs = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(db_path, blobs)
    reader = StorageReader(db_path, blobs)
    await writer.create_session("s1", "Redaction Test")

    rw_store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    rw_store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[
            {
                "id": "ml-sec",
                "name": "Local Secret",
                "url_pattern": "https://api.example.com/v1?api_key=url-secret-ml",
                "headers": [["Authorization", "Bearer ml-secret-jwt"]],
                "body_text": '{"access_token":"ml-body-secret"}',
            }
        ],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-sec",
                "name": "Modify Secret",
                "url_pattern": "https://api.example.com/v1?token=url-secret-rw",
                "actions": [
                    {"scope": "request", "type": "header_set", "name": "Authorization", "value": "Bearer rw-secret-jwt"},
                    {"scope": "request", "type": "header_set", "name": "X-Custom-Token", "value": "custom-tok-secret"},
                    {"scope": "request", "type": "query_set", "name": "api_key", "value": "query-secret-123"},
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": '"password":"old-pw"',
                        "replace": '"password":"new-pw-secret"',
                    },
                    {
                        "scope": "request",
                        "type": "body_replace",
                        "match": "token=old",
                        "replace": "token=kv-body-secret",
                    },
                ],
            }
        ],
        no_caching={"enabled": True, "scope": "patterns", "patterns": ["https://api.example.com/v1?secret=nc-secret"]},
    )

    controller = SimpleNamespace(
        session_id="s1",
        recording=True,
        proxy_host="127.0.0.1",
        proxy_port=8888,
        upstream_proxy=None,
        local_capture=False,
        local_capture_filter="",
        wireguard_enabled=False,
        wireguard_port=51820,
        wireguard_restore_state="idle",
        cert_portal_port=0,
        max_sessions=50,
        max_storage_mb=2048,
        ssl_rules=SslRuleStore(tmp_path / "ssl.json"),
        rewrite_rules=rw_store,
        breakpoints=BreakpointManager(tmp_path / "bp.json"),
        proto_schemas=None,
        decrypt_hooks=DecryptHookStore(tmp_path / "hooks.json"),
        host_mapping=HostMappingStore(tmp_path / "hosts.json"),
        network_profile=NetworkProfileStore(tmp_path / "net.json"),
    )
    cfg = EngineConfig(
        session_token=session_token,
        cli_token=cli_token,
        agent_access_mode="debug",
        allow_cli_unredacted=False,
        control_port=0,
        data_dir=tmp_path,
        certs_dir=tmp_path / "certs",
    )
    ws_hub = WsHub(
        session_token=session_token,
        get_state=lambda: {"session_id": "s1", "recording": True, "rewrite_rules": rw_store.snapshot()},
        cli_token=cli_token,
        agent_access_mode="debug",
    )
    server = ControlServer(config=cfg, controller=controller, writer=writer, reader=reader, ws_hub=ws_hub)  # type: ignore[arg-type]
    port = await server.start()
    base = f"http://127.0.0.1:{port}/api/v1"
    sess_headers = {"Authorization": f"Bearer {session_token}"}
    cli_headers = {"Authorization": f"Bearer {cli_token}"}

    secrets = (
        "url-secret-ml",
        "ml-secret-jwt",
        "ml-body-secret",
        "url-secret-rw",
        "rw-secret-jwt",
        "custom-tok-secret",
        "query-secret-123",
        "new-pw-secret",
        "kv-body-secret",
        "nc-secret",
    )

    try:
        async with aiohttp.ClientSession() as client:
            # 1. Session REST gets raw secrets
            async with client.get(f"{base}/rewrite-rules", headers=sess_headers) as resp:
                assert resp.status == 200
                sess_text = json.dumps(await resp.json())
                for s in secrets:
                    assert s in sess_text

            # 2. CLI REST gets redacted snapshot
            async with client.get(f"{base}/rewrite-rules", headers=cli_headers) as resp:
                assert resp.status == 200
                cli_text = json.dumps(await resp.json())
                for s in secrets:
                    assert s not in cli_text, f"Secret leaked in CLI GET /rewrite-rules: {s}"

            # 3. Simultaneous Session WS + CLI WS: auth_ok AND rewrite_rules.changed role-split redaction
            async with (
                client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws") as ws_sess,
                client.ws_connect(f"ws://127.0.0.1:{port}/api/v1/ws") as ws_cli,
            ):
                await ws_sess.send_json({"type": "auth", "token": session_token})
                sess_auth = await asyncio.wait_for(ws_sess.receive_json(), timeout=5.0)
                assert sess_auth["type"] == "auth_ok"
                assert "rw-secret-jwt" in json.dumps(sess_auth["rewrite_rules"])

                await ws_cli.send_json({"type": "auth", "token": cli_token})
                cli_auth = await asyncio.wait_for(ws_cli.receive_json(), timeout=5.0)
                assert cli_auth["type"] == "auth_ok"
                cli_auth_text = json.dumps(cli_auth["rewrite_rules"])
                for s in secrets:
                    assert s not in cli_auth_text, f"Secret leaked in CLI auth_ok: {s}"

                # Trigger live mutation from session -> broadcast must be raw for session, redacted for CLI
                async with client.put(
                    f"{base}/rewrite-rules/no-caching",
                    headers=sess_headers,
                    json={"enabled": True, "scope": "patterns", "patterns": ["https://api.example.com/?api_key=live-push-secret"]},
                ) as resp:
                    assert resp.status == 200

                async def _recv_type(ws: aiohttp.ClientWebSocketResponse, expected_type: str) -> dict[str, Any]:
                    for _ in range(10):
                        msg = await asyncio.wait_for(ws.receive_json(), timeout=5.0)
                        if msg.get("type") == expected_type:
                            return msg
                    raise AssertionError(f"Did not receive event type {expected_type}")

                sess_evt = await _recv_type(ws_sess, "rewrite_rules.changed")
                cli_evt = await _recv_type(ws_cli, "rewrite_rules.changed")
                assert sess_evt["type"] == "rewrite_rules.changed"
                assert cli_evt["type"] == "rewrite_rules.changed"
                assert "live-push-secret" in json.dumps(sess_evt["rewrite_rules"])
                assert "rw-secret-jwt" in json.dumps(sess_evt["rewrite_rules"])
                assert "live-push-secret" not in json.dumps(cli_evt["rewrite_rules"])
                assert "rw-secret-jwt" not in json.dumps(cli_evt["rewrite_rules"])

            # 4. CLI ephemeral rule endpoints also redact sensitive fields in response
            async with client.post(
                f"{base}/rewrite-rules/ephemeral",
                headers=cli_headers,
                json={
                    "kind": "map_local",
                    "url_pattern": "https://api.example.com/eph?token=eph-url-secret",
                    "headers": [["Authorization", "Bearer eph-hdr-secret"]],
                    "body_text": '{"api_key":"eph-body-secret"}',
                },
            ) as resp:
                assert resp.status == 201
                eph_create_txt = json.dumps(await resp.json())
                assert "eph-url-secret" not in eph_create_txt
                assert "eph-hdr-secret" not in eph_create_txt
                assert "eph-body-secret" not in eph_create_txt

            async with client.get(f"{base}/rewrite-rules/ephemeral", headers=cli_headers) as resp:
                assert resp.status == 200
                eph_list_txt = json.dumps(await resp.json())
                assert "eph-url-secret" not in eph_list_txt
                assert "eph-hdr-secret" not in eph_list_txt
                assert "eph-body-secret" not in eph_list_txt
    finally:
        await server.stop()
        await writer.close()


@pytest.mark.asyncio
async def test_no_caching_preserves_write_optimistic_locks_and_range_if_range(tmp_path: Path) -> None:
    """F-07: No Caching preserves optimistic-lock headers on write methods and If-Range when Range is present."""
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.update_no_caching(enabled=True, scope="all")
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F07 Test")
    try:
        for idx, method in enumerate(("PUT", "POST", "PATCH", "DELETE")):
            flow = _make_flow(
                flow_id=f"f-write-{idx}",
                method=method,
                url="https://api.example.com/v1/doc/42",
                req_headers={
                    "If-None-Match": "*",
                    "If-Unmodified-Since": "Wed, 21 Oct 2025 07:28:00 GMT",
                    "If-Range": '"etag-write"',
                    "If-Modified-Since": "Wed, 21 Oct 2025 07:28:00 GMT",
                },
            )
            await addon.requestheaders(flow)
            await addon.request(flow)
            assert flow.request.headers.get("If-None-Match") == "*"
            assert flow.request.headers.get("If-Unmodified-Since") == "Wed, 21 Oct 2025 07:28:00 GMT"
            assert flow.request.headers.get("If-Range") == '"etag-write"'
            assert "If-Modified-Since" not in flow.request.headers
            assert flow.request.headers.get("Cache-Control") == "no-cache"
            assert flow.request.headers.get("Pragma") == "no-cache"

        # GET with Range preserves If-Range while still stripping If-None-Match & If-Modified-Since
        f_range = _make_flow(
            flow_id="f-range",
            method="GET",
            url="https://api.example.com/v1/archive.zip",
            req_headers={
                "Range": "bytes=0-1023",
                "If-Range": '"etag-zip"',
                "If-None-Match": '"etag-zip"',
                "If-Modified-Since": "Wed, 21 Oct 2025 07:28:00 GMT",
            },
        )
        await addon.requestheaders(f_range)
        await addon.request(f_range)
        assert f_range.request.headers.get("If-Range") == '"etag-zip"'
        assert "If-None-Match" not in f_range.request.headers
        assert "If-Modified-Since" not in f_range.request.headers
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_request_breakpoint_url_edit_rechecks_map_local_and_disabled_rules_noop(tmp_path: Path) -> None:
    """F-08 & F-18: Normal Request Breakpoint URL edit re-checks Map Local; disabled rules & global off are no-ops."""
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    bps = BreakpointManager(tmp_path / "bp.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        modify_enabled=True,
        map_local_rules=[
            {
                "id": "ml-target",
                "name": "Target Mock",
                "url_pattern": "api.example.com/v1/mocked*",
                "status_code": 201,
                "body_text": '{"from":"map_local_after_bp"}',
            }
        ],
        map_remote_rules=[],
        modify_rules=[
            {
                "id": "rw-disabled",
                "name": "Disabled Rule",
                "url_pattern": "api.example.com/*",
                "enabled": False,
                "actions": [
                    {"scope": "request", "type": "header_set", "name": "X-Disabled", "value": "1"},
                    {"scope": "response", "type": "header_set", "name": "X-Disabled-Res", "value": "1"},
                ],
            }
        ],
    )
    bps.replace(
        enabled=True,
        rules=[
            {
                "id": "bp-req",
                "name": "Pause normal request",
                "url_pattern": "api.example.com/v1/live*",
                "break_request": True,
                "break_response": False,
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store, breakpoints=bps)
    await writer.create_session("s1", "F08 Test")
    try:
        flow = _make_flow(
            flow_id="f-bp-ml",
            method="GET",
            url="https://api.example.com/v1/live",
            res_status=None,
        )

        async def _edit_url_at_bp() -> None:
            for _ in range(50):
                if bps.get_paused("f-bp-ml") is not None:
                    bps.resolve(
                        "f-bp-ml",
                        action="resume",
                        modifications={"url": "https://api.example.com/v1/mocked"},
                    )
                    return
                await asyncio.sleep(0.01)

        await addon.requestheaders(flow)
        await asyncio.wait_for(asyncio.gather(addon.request(flow), _edit_url_at_bp()), timeout=5.0)
        assert flow.response is not None
        assert flow.response.status_code == 201
        assert flow.response.content == b'{"from":"map_local_after_bp"}'
        assert "map_local" in flow.metadata.get("glass_tags", [])
        assert "X-Disabled" not in flow.request.headers
        assert "rewritten" not in flow.metadata.get("glass_tags", [])

        # Global modify_enabled=False disables even enabled rules
        store.replace(
            map_local_enabled=False,
            map_remote_enabled=False,
            modify_enabled=False,
            map_local_rules=[],
            map_remote_rules=[],
            modify_rules=[
                {
                    "id": "rw-global-off",
                    "name": "Enabled rule under global off",
                    "url_pattern": "api.example.com/*",
                    "enabled": True,
                    "actions": [
                        {"scope": "request", "type": "header_set", "name": "X-Should-Not-Run", "value": "1"},
                        {"scope": "response", "type": "body_replace", "match": "prod", "replace": "dev"},
                    ],
                }
            ],
        )
        f_off = _make_flow(flow_id="f-off", url="https://api.example.com/v1/noop", res_body=b"prod")
        await addon.requestheaders(f_off)
        await addon.request(f_off)
        addon.responseheaders(f_off)
        await addon.response(f_off)
        assert "X-Should-Not-Run" not in f_off.request.headers
        assert f_off.response is not None and f_off.response.content == b"prod"
        assert "rewritten" not in f_off.metadata.get("glass_tags", [])
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_http2_host_header_set_and_remove_clears_authority(tmp_path: Path) -> None:
    """F-12: Removing Host (case-insensitive) on HTTP/2 requests clears :authority / host_header."""
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-h2-host",
                "name": "H2 Host Set then Remove",
                "url_pattern": "api.example.com/v1/*",
                "actions": [
                    {"scope": "request", "type": "header_set", "name": "Host", "value": "override.example.com"},
                    {"scope": "request", "type": "header_remove", "name": "hOsT"},
                ],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "F12 Test")
    try:
        flow = _make_flow(flow_id="f-h2-host", url="https://api.example.com/v1/ping")
        flow.request.http_version = "HTTP/2.0"
        flow.request.host_header = "api.example.com"
        await addon.requestheaders(flow)
        await addon.request(flow)
        assert flow.request.host_header is None
        assert "host" not in flow.request.headers
        assert "rewritten" in flow.metadata.get("glass_tags", [])
    finally:
        await writer.close()


# --- 8. Round 2 architectural regression suite (R2-01..R2-15) ---


def test_r2_regex_capture_expansion_zero_spike_and_surrogate_and_strict_map_rules(tmp_path: Path) -> None:
    """R2-01, R2-11, R2-14, R2-15: Zero-alloc regex expansion budget, 1xx rejection, lone surrogate safety, strict MapRemote/MapLocal bools."""
    import tracemalloc
    from glass_engine.rewrite_rules import apply_body_replace_text

    # R2-01: 128 KiB capture group expanded 128x (16+ MiB) must abort BEFORE m.expand() allocates tens of MiB
    seed = "a" * (128 * 1024)
    tracemalloc.start()
    try:
        out, changed = apply_body_replace_text(
            seed,
            match="(a+)",
            replace=r"\1" * 128,
            is_regex=True,
            replace_all=True,
            max_output_bytes=MAX_BODY_REPLACE_BYTES,
        )
        _cur, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
    assert changed is False and out == seed
    assert peak < 4 * 1024 * 1024, f"Expected pre-allocation abort (<4 MiB), got peak={peak} bytes"

    # R2-14: Lone surrogate in regex/literal template is rejected at save time and isolated at runtime
    out_sur, chg_sur = apply_body_replace_text(
        "hello foo",
        match="foo",
        replace="\ud800",
        is_regex=True,
        replace_all=True,
    )
    assert chg_sur is False and out_sur == "hello foo"

    out_lit_sur, chg_lit_sur = apply_body_replace_text(
        "hello foo",
        match="foo",
        replace="\ud800",
        is_regex=False,
        replace_all=True,
    )
    assert chg_lit_sur is False and out_lit_sur == "hello foo"

    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    for bad_status in (100, 101, 103, 199):
        with pytest.raises(ValueError):
            store.replace(
                map_local_enabled=True,
                map_remote_enabled=True,
                map_local_rules=[],
                map_remote_rules=[],
                modify_enabled=True,
                modify_rules=[
                    {
                        "url_pattern": "api.example.com/*",
                        "actions": [{"scope": "response", "type": "status_set", "status_code": bad_status}],
                    }
                ],
            )

    with pytest.raises(ValueError):
        store.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[],
            map_remote_rules=[],
            modify_enabled=True,
            modify_rules=[
                {
                    "url_pattern": "api.example.com/*",
                    "actions": [{"scope": "response", "type": "body_replace", "match": "foo", "replace": "\ud800", "is_regex": True}],
                }
            ],
        )

    # R2-15: String "false" on MapRemoteRule / MapLocalRule rejected under strict replace & bundle import
    with pytest.raises(ValueError):
        store.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[],
            map_remote_rules=[
                {
                    "url_pattern": "api.example.com/*",
                    "target_url": "https://debug.test/",
                    "enabled": "false",
                }
            ],
        )
    with pytest.raises(ValueError):
        store.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[
                {
                    "url_pattern": "api.example.com/*",
                    "enabled": "false",
                }
            ],
            map_remote_rules=[],
        )


@pytest.mark.asyncio
async def test_r2_http2_304_sse_immediate_end_and_receive_buffer_zero_growth(tmp_path: Path) -> None:
    """R2-02, R2-09, R2-10: Real Http2Server + h2 client & Http1Server keep-alive for 6 MiB 200->304 and infinite SSE->204."""
    import h2.config
    import h2.connection
    import h2.events
    from mitmproxy import options as mitm_options
    from mitmproxy.proxy import commands as proxy_commands
    from mitmproxy.proxy import context as mitm_context
    from mitmproxy.proxy import events as proxy_events
    from mitmproxy.proxy.layers import http as http_layer
    from mitmproxy.proxy.layers.http import _http1, _http2

    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-304",
                "name": "Big to 304",
                "url_pattern": "api.example.com/big304",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 304}],
            },
            {
                "id": "rw-sse-204",
                "name": "SSE to 204",
                "url_pattern": "api.example.com/sse",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 204}],
            },
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "R2 Protocol Framing Test")

    async def _run_h2_rewrite(*, url: str, upstream_res: http.Response) -> tuple[list[Any], list[Any]]:
        opts = mitm_options.Options()
        opts.add_option("stream_large_bodies", str | None, "5m", "")
        opts.add_option("body_size_limit", str | None, None, "")
        opts.add_option("store_streamed_bodies", bool, False, "")
        opts.add_option("validate_inbound_headers", bool, True, "")
        opts.add_option("rawtcp", bool, True, "")

        client_conn = mitm_connection.Client(peername=("127.0.0.1", 51000), sockname=("127.0.0.1", 8888))
        client_conn.alpn = b"h2"
        server_conn = mitm_connection.Server(address=("api.example.com", 443))

        # Real H2 client <-> mitmproxy Http2Server
        h2_cli = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        h2_cli.initiate_connection()

        h2_ctx = mitm_context.Context(client_conn, opts)
        h2_srv = _http2.Http2Server(h2_ctx)
        for cmd in h2_srv.handle_event(proxy_events.Start()):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)
        for cmd in h2_srv.handle_event(proxy_events.DataReceived(client_conn, h2_cli.data_to_send())):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)

        h2_cli.send_headers(
            1,
            [
                (":method", "GET"),
                (":path", url.split("api.example.com", 1)[1]),
                (":scheme", "https"),
                (":authority", "api.example.com"),
            ],
            end_stream=True,
        )
        for cmd in h2_srv.handle_event(proxy_events.DataReceived(client_conn, h2_cli.data_to_send())):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)

        stream_ctx = mitm_context.Context(client_conn, opts)
        stream_ctx.server = server_conn
        stream = http_layer.HttpStream(stream_ctx, stream_id=1)
        stream.flow = http.HTTPFlow(client_conn, server_conn)
        stream.flow.request = http.Request.make("GET", url, b"", {})
        stream.flow.request.http_version = "HTTP/2.0"
        stream.client_state = stream.state_done
        stream.server_state = stream.state_wait_for_response_headers

        await addon.requestheaders(stream.flow)
        await addon.request(stream.flow)

        server_cmds: list[Any] = []
        h2_client_events: list[Any] = []

        # ONLY send ResponseHeaders(end_stream=False) — NO chunks, NO upstream EOF!
        queue: list[Any] = [http_layer.ResponseHeaders(1, upstream_res, end_stream=False)]
        while queue:
            cur = queue.pop(0)
            for cmd in stream.handle_event(cur):
                if isinstance(cmd, http_layer.HttpResponseHeadersHook):
                    addon.responseheaders(cmd.flow)
                    queue.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, http_layer.HttpResponseHook):
                    await addon.response(cmd.flow)
                    queue.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, proxy_commands.StartHook):
                    queue.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is client_conn:
                    for h2_cmd in h2_srv.handle_event(cmd.event):
                        if isinstance(h2_cmd, proxy_commands.SendData):
                            h2_client_events.extend(h2_cli.receive_data(h2_cmd.data))
                elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is server_conn:
                    server_cmds.append(cmd.event)
        assert len(stream.response_body_buf) == 0
        return h2_client_events, server_cmds

    try:
        # 1. R2-10: Real 6 MiB Content-Length 200 -> 304 on real Http2Server + h2 client (NO InvalidBodyLengthError!)
        res_6m = http.Response.make(200, b"", {"Content-Type": "application/octet-stream"})
        res_6m.raw_content = None
        res_6m.headers["Content-Length"] = str(6 * 1024 * 1024)
        evts_304, srv_304 = await _run_h2_rewrite(url="https://api.example.com/big304", upstream_res=res_6m)
        resp_recv = [e for e in evts_304 if isinstance(e, h2.events.ResponseReceived)]
        assert len(resp_recv) == 1
        hdr_map = {k.decode() if isinstance(k, bytes) else k: v.decode() if isinstance(v, bytes) else v for k, v in resp_recv[0].headers}
        assert hdr_map[":status"] == "304"
        assert "content-length" not in hdr_map
        assert any(isinstance(e, h2.events.StreamEnded) for e in evts_304)
        assert not any(isinstance(e, h2.events.DataReceived) for e in evts_304)
        assert any(isinstance(c, http_layer.RequestProtocolError) and c.code == http_layer.ErrorCode.CANCEL for c in srv_304)

        # 2. R2-09: Infinite SSE 200 -> 204 finishes immediately on H2 WITHOUT waiting for upstream EOF!
        res_sse = http.Response.make(200, b"", {"Content-Type": "text/event-stream"})
        res_sse.raw_content = None
        evts_sse, srv_sse = await _run_h2_rewrite(url="https://api.example.com/sse", upstream_res=res_sse)
        assert any(isinstance(e, h2.events.ResponseReceived) for e in evts_sse)
        assert any(isinstance(e, h2.events.StreamEnded) for e in evts_sse)
        assert not any(isinstance(e, h2.events.DataReceived) for e in evts_sse)
        assert any(isinstance(c, http_layer.RequestProtocolError) and c.code == http_layer.ErrorCode.CANCEL for c in srv_sse)

        # 3. R2-09 (HTTP/1.1 keep-alive): Infinite SSE -> 204 finishes Http1Server so a 2nd request on the same conn proceeds immediately
        opts = mitm_options.Options()
        opts.add_option("stream_large_bodies", str | None, "5m", "")
        opts.add_option("body_size_limit", str | None, None, "")
        opts.add_option("store_streamed_bodies", bool, False, "")
        opts.add_option("validate_inbound_headers", bool, True, "")
        opts.add_option("rawtcp", bool, True, "")
        c1 = mitm_connection.Client(peername=("127.0.0.1", 51001), sockname=("127.0.0.1", 8888))
        s1 = mitm_connection.Server(address=("api.example.com", 443))
        h1_srv = _http1.Http1Server(mitm_context.Context(c1, opts))
        list(h1_srv.handle_event(proxy_events.Start()))
        req1_cmds = list(
            h1_srv.handle_event(
                proxy_events.DataReceived(c1, b"GET /sse HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            )
        )
        assert any(isinstance(c, http_layer.ReceiveHttp) and isinstance(c.event, http_layer.RequestHeaders) for c in req1_cmds)

        st_ctx = mitm_context.Context(c1, opts)
        st_ctx.server = s1
        st = http_layer.HttpStream(st_ctx, stream_id=1)
        st.flow = http.HTTPFlow(c1, s1)
        st.flow.request = http.Request.make("GET", "https://api.example.com/sse", b"", {})
        st.client_state = st.state_done
        st.server_state = st.state_wait_for_response_headers
        await addon.requestheaders(st.flow)
        await addon.request(st.flow)

        raw_wire = bytearray()
        res_sse_h1 = http.Response.make(200, b"", {"Content-Type": "text/event-stream", "Transfer-Encoding": "chunked"})
        res_sse_h1.raw_content = None
        q_h1: list[Any] = [http_layer.ResponseHeaders(1, res_sse_h1, end_stream=False)]
        while q_h1:
            cur = q_h1.pop(0)
            for cmd in st.handle_event(cur):
                if isinstance(cmd, http_layer.HttpResponseHeadersHook):
                    addon.responseheaders(cmd.flow)
                    q_h1.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, http_layer.HttpResponseHook):
                    await addon.response(cmd.flow)
                    q_h1.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, proxy_commands.StartHook):
                    q_h1.append(proxy_events.HookCompleted(cmd))
                elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is c1:
                    for h1_cmd in h1_srv.handle_event(cmd.event):
                        if isinstance(h1_cmd, proxy_commands.SendData):
                            raw_wire.extend(h1_cmd.data)
        assert raw_wire.startswith(b"HTTP/1.1 204 No Content\r\n")
        assert b"Transfer-Encoding" not in raw_wire and b"Content-Length" not in raw_wire
        # Next keep-alive request on the SAME HTTP/1.1 connection is dispatched immediately (NOT stuck in wait!)
        req2_cmds = list(
            h1_srv.handle_event(
                proxy_events.DataReceived(c1, b"GET /next HTTP/1.1\r\nHost: api.example.com\r\n\r\n")
            )
        )
        assert any(isinstance(c, http_layer.ReceiveHttp) and isinstance(c.event, http_layer.RequestHeaders) for c in req2_cmds)

        # 4. R2-02: Direct check that ReceiveBuffer is actually cleared by _guarded_check_body_size
        st_buf = http_layer.HttpStream(st_ctx, stream_id=2)
        st_buf.flow = http.HTTPFlow(c1, s1)
        st_buf.flow.metadata["glass_strip_response_body"] = True
        st_buf.response_body_buf += b"x" * 1024
        assert len(st_buf.response_body_buf) == 1024
        list(st_buf.check_body_size(False))
        assert len(st_buf.response_body_buf) == 0
    finally:
        await writer.close()


@pytest.mark.asyncio
async def test_r2_response_breakpoint_bodyless_guard_and_request_breakpoint_head_get_framing(tmp_path: Path) -> None:
    """R2-12 & R2-13: Response Breakpoint cannot re-add body to 204 (incl. gzip empty str); Request Breakpoint GET<->HEAD frames Map Local for client method."""
    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    bps = BreakpointManager(tmp_path / "bp.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        modify_enabled=True,
        map_local_rules=[
            {
                "id": "ml-head-only",
                "name": "HEAD Rule",
                "url_pattern": "api.example.com/v1/head-mock*",
                "methods": ["HEAD"],
                "status_code": 200,
                "body_text": "abc",
            },
            {
                "id": "ml-get-only",
                "name": "GET Rule",
                "url_pattern": "api.example.com/v1/get-mock*",
                "methods": ["GET"],
                "status_code": 200,
                "body_text": "abc",
            },
        ],
        map_remote_rules=[],
        modify_rules=[
            {
                "id": "rw-to-204-bp",
                "name": "200 to 204",
                "url_pattern": "api.example.com/v1/bp204*",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 204}],
            }
        ],
    )
    bps.replace(
        enabled=True,
        rules=[
            {
                "id": "bp-res-204",
                "name": "Break 204 response",
                "url_pattern": "api.example.com/v1/bp204*",
                "break_request": False,
                "break_response": True,
            },
            {
                "id": "bp-req-method",
                "name": "Break request method swap",
                "url_pattern": "api.example.com/v1/swap*",
                "break_request": True,
                "break_response": False,
            },
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store, breakpoints=bps)
    await writer.create_session("s1", "R2 Breakpoint Framing Test")
    try:
        # 1. R2-12: Response Breakpoint tries to write body_text="abc" onto 204 -> stripped cleanly
        f_bp1 = _make_flow(
            flow_id="f-bp-204-text",
            url="https://api.example.com/v1/bp204/a",
            res_status=200,
            res_headers={"Content-Type": "text/plain"},
            res_body=b"orig",
        )
        await addon.requestheaders(f_bp1)
        await addon.request(f_bp1)
        addon.responseheaders(f_bp1)

        async def _submit_res(flow_id: str, mods: dict[str, Any]) -> None:
            for _ in range(50):
                if bps.get_paused(flow_id) is not None:
                    bps.resolve(flow_id, action="resume", modifications=mods)
                    return
                await asyncio.sleep(0.01)

        await asyncio.wait_for(
            asyncio.gather(
                addon.response(f_bp1),
                _submit_res("f-bp-204-text", {"body_text": "abc", "headers": [["Content-Length", "3"]]}),
            ),
            timeout=5.0,
        )
        assert f_bp1.response is not None
        assert f_bp1.response.status_code == 204
        assert f_bp1.response.raw_content == b""
        assert "content-length" not in f_bp1.response.headers

        # 2. R2-12 (gzip): Response Breakpoint submits body_text="" on gzip 204 -> must NOT produce 20-byte gzip body
        f_bp2 = _make_flow(
            flow_id="f-bp-204-gzip",
            url="https://api.example.com/v1/bp204/gz",
            res_status=200,
            res_headers={"Content-Type": "text/plain", "Content-Encoding": "gzip"},
            res_body=gzip.compress(b"orig"),
        )
        await addon.requestheaders(f_bp2)
        await addon.request(f_bp2)
        addon.responseheaders(f_bp2)
        await asyncio.wait_for(
            asyncio.gather(
                addon.response(f_bp2),
                _submit_res("f-bp-204-gzip", {"body_text": ""}),
            ),
            timeout=5.0,
        )
        assert f_bp2.response is not None
        assert f_bp2.response.status_code == 204
        assert f_bp2.response.raw_content == b""
        assert "content-length" not in f_bp2.response.headers

        # 3. R2-13: Client sent GET, Request Breakpoint changes method -> HEAD & URL -> /head-mock -> keeps 3-byte body for GET client!
        f_get_to_head = _make_flow(
            flow_id="f-get-to-head",
            method="GET",
            url="https://api.example.com/v1/swap/1",
            res_status=None,
        )
        await addon.requestheaders(f_get_to_head)
        await asyncio.wait_for(
            asyncio.gather(
                addon.request(f_get_to_head),
                _submit_res(
                    "f-get-to-head",
                    {"method": "HEAD", "url": "https://api.example.com/v1/head-mock"},
                ),
            ),
            timeout=5.0,
        )
        assert f_get_to_head.response is not None
        assert f_get_to_head.response.raw_content == b"abc"
        assert f_get_to_head.response.headers.get("Content-Length") == "3"

        # 4. R2-13 reverse: Client sent HEAD, Request Breakpoint changes method -> GET & URL -> /get-mock -> strips body for HEAD client!
        f_head_to_get = _make_flow(
            flow_id="f-head-to-get",
            method="HEAD",
            url="https://api.example.com/v1/swap/2",
            res_status=None,
        )
        await addon.requestheaders(f_head_to_get)
        await asyncio.wait_for(
            asyncio.gather(
                addon.request(f_head_to_get),
                _submit_res(
                    "f-head-to-get",
                    {"method": "GET", "url": "https://api.example.com/v1/get-mock"},
                ),
            ),
            timeout=5.0,
        )
        assert f_head_to_get.response is not None
        assert f_head_to_get.response.raw_content == b""
        assert f_head_to_get.response.headers.get("Content-Length") == "3"
    finally:
        await writer.close()


def test_r2_atomic_bundle_all_sections_and_network_profile_no_offline_leak(tmp_path: Path) -> None:
    """R2-03 & R2-04: Invalid later bundle section rolls back zero changes; invalid NetworkProfile never enables offline."""
    d = tmp_path / "r2_atomic"
    d.mkdir(parents=True, exist_ok=True)
    ctrl = SimpleNamespace(
        ssl_rules=SslRuleStore(d / "ssl.json"),
        rewrite_rules=RewriteRuleStore(d / "rewrite.json"),
        breakpoints=BreakpointManager(d / "bp.json"),
        host_mapping=HostMappingStore(d / "hosts.json"),
        network_profile=NetworkProfileStore(d / "net.json"),
        decrypt_hooks=DecryptHookStore(d / "hooks.json"),
    )
    ctrl.ssl_rules.replace(
        mode="allowlist",
        include_rules=[{"pattern": "keep.example.com", "enabled": True}],
        exclude_rules=[],
    )
    ctrl.rewrite_rules.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "rw-keep-atomic",
                "name": "Keep",
                "url_pattern": "keep.example.com/*",
                "actions": [{"scope": "request", "type": "header_set", "name": "X-Keep", "value": "1"}],
            }
        ],
    )

    # R2-03: Valid ssl_rules + valid rewrite_rules + INVALID breakpoints regex `[` -> ZERO mutations in both modes
    bad_bp_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "ssl_rules": {"mode": "all", "include_rules": [], "exclude_rules": []},
            "rewrite_rules": {
                "map_local_enabled": False,
                "map_remote_enabled": False,
                "modify_enabled": False,
                "map_local_rules": [],
                "map_remote_rules": [],
                "modify_rules": [],
            },
            "breakpoints": {
                "enabled": True,
                "rules": [{"url_pattern": "[", "is_regex": True, "break_request": True}],
            },
        },
    }
    for mode in ("replace", "merge"):
        with pytest.raises(ValueError):
            import_rule_bundle(ctrl, bad_bp_bundle, mode=mode)
        assert ctrl.ssl_rules.snapshot()["mode"] == "allowlist"
        assert [r["id"] for r in ctrl.rewrite_rules.snapshot()["modify_rules"]] == ["rw-keep-atomic"]

    # R2-04: Invalid network_profile (offline=True + invalid chaos_rules=[{}]) MUST NOT leave proxy offline!
    bad_np_payload = {
        "preset": "custom",
        "throttle_enabled": True,
        "offline": True,
        "chaos_enabled": True,
        "chaos_rules": [{}],
    }
    with pytest.raises(ValueError):
        ctrl.network_profile.replace(bad_np_payload)
    assert ctrl.network_profile.should_drop_offline_or_loss() is None
    assert ctrl.network_profile.snapshot()["offline"] is False

    bad_np_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "ssl_rules": {"mode": "all", "include_rules": [], "exclude_rules": []},
            "network_profile": bad_np_payload,
        },
    }
    with pytest.raises(ValueError):
        import_rule_bundle(ctrl, bad_np_bundle, mode="replace")
    assert ctrl.ssl_rules.snapshot()["mode"] == "allowlist"
    assert ctrl.network_profile.should_drop_offline_or_loss() is None

    # R2-15 via bundle import (both replace & merge)
    bad_mr_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "rewrite_rules": {
                "map_remote_rules": [
                    {
                        "url_pattern": "api.example.com/*",
                        "target_url": "https://debug.test/",
                        "enabled": "false",
                    }
                ]
            }
        },
    }
    for mode in ("replace", "merge"):
        with pytest.raises(ValueError):
            import_rule_bundle(ctrl, bad_mr_bundle, mode=mode)


def test_r2_universal_rule_redaction_edge_cases(tmp_path: Path) -> None:
    """R2-05, R2-06, R2-07, R2-08: Stale type-switch values, MapRemote auto-name & regex query, quoted/auth body_replace, compound headers."""
    from glass_engine.redaction import redact_rewrite_rules_snapshot

    store = RewriteRuleStore(tmp_path / "rw_redaction.json")
    # 1. R2-05 canonicalization: header_remove submitted with stale Bearer value clears value at save time
    snap = store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        modify_enabled=True,
        map_local_rules=[
            {
                "id": "ml-hdrs",
                "url_pattern": "api.test/a",
                "headers": [
                    ["X-AuthToken", "AuthTokenVal"],
                    ["X-AccessToken", "AccessTokenVal"],
                    ["X-Debug-Env", "staging"],
                ],
            }
        ],
        map_remote_rules=[
            {
                "id": "mr-auto",
                "url_pattern": "api.test/*?token=SourceKey",
                "target_url": "https://debug.test/",
            },
            {
                "id": "mr-regex",
                "url_pattern": r"^https?://api\.test/demo\?token=RegexKey$",
                "target_url": "https://debug.test/demo",
                "is_regex": True,
            },
        ],
        modify_rules=[
            {
                "id": "rw-all",
                "url_pattern": "api.test/*",
                "actions": [
                    {
                        "scope": "request",
                        "type": "header_remove",
                        "name": "Authorization",
                        "value": "Bearer StalePersistedSecret",
                    },
                    {
                        "scope": "request",
                        "type": "header_set",
                        "name": "X-SessionToken",
                        "value": "SessionTokenVal",
                    },
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "Authorization: Bearer OldSecret",
                        "replace": "Authorization: Bearer ActiveSecret",
                    },
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": 'password="OldPass"',
                        "replace": 'password="PasswordValue"',
                    },
                ],
            }
        ],
    )
    # Canonicalization already wiped stale value on header_remove
    assert snap["modify_rules"][0]["actions"][0]["value"] == ""

    # 2. Defense-in-depth: even a raw legacy snapshot that still has stale value on header_remove is redacted
    legacy_snap = json.loads(json.dumps(snap))
    legacy_snap["modify_rules"][0]["actions"][0]["value"] = "Bearer LegacyStaleSecret"

    redacted = redact_rewrite_rules_snapshot(legacy_snap)
    redacted_json = json.dumps(redacted)
    for secret in (
        "LegacyStaleSecret",
        "AuthTokenVal",
        "AccessTokenVal",
        "SessionTokenVal",
        "SourceKey",
        "RegexKey",
        "OldSecret",
        "ActiveSecret",
        "OldPass",
        "PasswordValue",
    ):
        assert secret not in redacted_json, f"Secret leaked in redacted snapshot: {secret}"
    # Benign header remains intact
    assert "staging" in redacted_json


# --- 9. Round 3 blocker regression suite (R3-01..R3-07) ---


@pytest.mark.asyncio
async def test_r3_empty_200_to_204_no_state_done_crash_and_map_local_strips_transfer_encoding(tmp_path: Path) -> None:
    """R3-01 & R3-02: 200 Content-Length: 0 (end_stream=True + queued EOM) -> 204/304 never crashes state_done; Map Local strips Transfer-Encoding."""
    import h2.config
    import h2.connection
    import h2.events
    from mitmproxy import options as mitm_options
    from mitmproxy.proxy import commands as proxy_commands
    from mitmproxy.proxy import context as mitm_context
    from mitmproxy.proxy import events as proxy_events
    from mitmproxy.proxy.layers import http as http_layer
    from mitmproxy.proxy.layers.http import _http1, _http2

    store = RewriteRuleStore(tmp_path / "rewrite_rules.json")
    store.replace(
        map_local_enabled=True,
        map_remote_enabled=True,
        modify_enabled=True,
        map_local_rules=[
            {
                "id": "ml-chunked-hdr",
                "name": "Local with chunked header",
                "url_pattern": "api.example.com/local-te",
                "headers": [["Transfer-Encoding", "chunked"]],
                "body_text": "abc",
            }
        ],
        map_remote_rules=[],
        modify_rules=[
            {
                "id": "rw-empty-204",
                "name": "Empty 200 to 204",
                "url_pattern": "api.example.com/empty200",
                "actions": [{"scope": "response", "type": "status_set", "status_code": 204}],
            }
        ],
    )
    addon, writer, _reader, _ws = _make_addon(tmp_path, rewrite_rules=store)
    await writer.create_session("s1", "R3 Framing Test")
    try:
        opts = mitm_options.Options()
        opts.add_option("stream_large_bodies", str | None, "5m", "")
        opts.add_option("body_size_limit", str | None, None, "")
        opts.add_option("store_streamed_bodies", bool, False, "")
        opts.add_option("validate_inbound_headers", bool, True, "")
        opts.add_option("rawtcp", bool, True, "")

        # 1. R3-01 on real HTTP/1.1 + HttpStream: ResponseHeaders(end_stream=True) followed by queued ResponseEndOfMessage
        c1 = mitm_connection.Client(peername=("127.0.0.1", 52001), sockname=("127.0.0.1", 8888))
        s1 = mitm_connection.Server(address=("api.example.com", 443))
        h1_srv = _http1.Http1Server(mitm_context.Context(c1, opts))
        list(h1_srv.handle_event(proxy_events.Start()))
        list(h1_srv.handle_event(proxy_events.DataReceived(c1, b"GET /empty200 HTTP/1.1\r\nHost: api.example.com\r\n\r\n")))

        ctx1 = mitm_context.Context(c1, opts)
        ctx1.server = s1
        st1 = http_layer.HttpStream(ctx1, stream_id=1)
        st1.flow = http.HTTPFlow(c1, s1)
        st1.flow.request = http.Request.make("GET", "https://api.example.com/empty200", b"", {})
        st1.client_state = st1.state_done
        st1.server_state = st1.state_wait_for_response_headers
        await addon.requestheaders(st1.flow)
        await addon.request(st1.flow)

        res_empty = http.Response.make(200, b"", {"Content-Length": "0"})
        wire1 = bytearray()
        for ev in (http_layer.ResponseHeaders(1, res_empty, end_stream=True), http_layer.ResponseEndOfMessage(1)):
            q: list[Any] = [ev]
            while q:
                cur = q.pop(0)
                for cmd in st1.handle_event(cur):
                    if isinstance(cmd, http_layer.HttpResponseHeadersHook):
                        addon.responseheaders(cmd.flow)
                        q.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.HttpResponseHook):
                        await addon.response(cmd.flow)
                        q.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, proxy_commands.StartHook):
                        q.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is c1:
                        for h1_cmd in h1_srv.handle_event(cmd.event):
                            if isinstance(h1_cmd, proxy_commands.SendData):
                                wire1.extend(h1_cmd.data)
        assert wire1.startswith(b"HTTP/1.1 204 No Content\r\n")

        # 2. R3-01 on real HTTP/2 + h2 client: ResponseHeaders(end_stream=True) + ResponseEndOfMessage -> clean 204 + StreamEnded
        c2 = mitm_connection.Client(peername=("127.0.0.1", 52002), sockname=("127.0.0.1", 8888))
        c2.alpn = b"h2"
        s2 = mitm_connection.Server(address=("api.example.com", 443))
        h2_cli = h2.connection.H2Connection(config=h2.config.H2Configuration(client_side=True))
        h2_cli.initiate_connection()
        h2_srv = _http2.Http2Server(mitm_context.Context(c2, opts))
        for cmd in h2_srv.handle_event(proxy_events.Start()):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)
        for cmd in h2_srv.handle_event(proxy_events.DataReceived(c2, h2_cli.data_to_send())):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)
        h2_cli.send_headers(
            1,
            [(":method", "GET"), (":path", "/empty200"), (":scheme", "https"), (":authority", "api.example.com")],
            end_stream=True,
        )
        for cmd in h2_srv.handle_event(proxy_events.DataReceived(c2, h2_cli.data_to_send())):
            if isinstance(cmd, proxy_commands.SendData):
                h2_cli.receive_data(cmd.data)

        ctx2 = mitm_context.Context(c2, opts)
        ctx2.server = s2
        st2 = http_layer.HttpStream(ctx2, stream_id=1)
        st2.flow = http.HTTPFlow(c2, s2)
        st2.flow.request = http.Request.make("GET", "https://api.example.com/empty200", b"", {})
        st2.flow.request.http_version = "HTTP/2.0"
        st2.client_state = st2.state_done
        st2.server_state = st2.state_wait_for_response_headers
        await addon.requestheaders(st2.flow)
        await addon.request(st2.flow)

        h2_evts: list[Any] = []
        res_empty2 = http.Response.make(200, b"", {"Content-Length": "0"})
        for ev in (http_layer.ResponseHeaders(1, res_empty2, end_stream=True), http_layer.ResponseEndOfMessage(1)):
            q2: list[Any] = [ev]
            while q2:
                cur = q2.pop(0)
                for cmd in st2.handle_event(cur):
                    if isinstance(cmd, http_layer.HttpResponseHeadersHook):
                        addon.responseheaders(cmd.flow)
                        q2.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.HttpResponseHook):
                        await addon.response(cmd.flow)
                        q2.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, proxy_commands.StartHook):
                        q2.append(proxy_events.HookCompleted(cmd))
                    elif isinstance(cmd, http_layer.SendHttp) and cmd.connection is c2:
                        for h2_cmd in h2_srv.handle_event(cmd.event):
                            if isinstance(h2_cmd, proxy_commands.SendData):
                                h2_evts.extend(h2_cli.receive_data(h2_cmd.data))
        assert any(isinstance(e, h2.events.ResponseReceived) for e in h2_evts)
        assert any(isinstance(e, h2.events.StreamEnded) for e in h2_evts)

        # 3. R3-02: Map Local strips user-supplied Transfer-Encoding header
        f_ml = _make_flow(flow_id="f-ml-te", url="https://api.example.com/local-te", res_status=None)
        await addon.requestheaders(f_ml)
        await addon.request(f_ml)
        assert f_ml.response is not None
        assert "transfer-encoding" not in f_ml.response.headers
        assert f_ml.response.raw_content == b"abc"
    finally:
        await writer.close()


def test_r3_surrogate_bundle_atomicity_redaction_edge_cases_and_strict_map_rules(tmp_path: Path) -> None:
    """R3-03..R3-07: Surrogate UTF-8 bundle atomicity, %74oken/$secret/Cookie/Digest redaction, target_url=None & MapLocal 103 rejection."""
    from glass_engine.redaction import redact_rewrite_rules_snapshot

    # R3-03: Bundle containing lone surrogate in network_profile fails BEFORE mutating ssl_rules or offline state
    d = tmp_path / "r3_atomic"
    d.mkdir(parents=True, exist_ok=True)
    ctrl = SimpleNamespace(
        ssl_rules=SslRuleStore(d / "ssl.json"),
        rewrite_rules=RewriteRuleStore(d / "rewrite.json"),
        breakpoints=BreakpointManager(d / "bp.json"),
        host_mapping=HostMappingStore(d / "hosts.json"),
        network_profile=NetworkProfileStore(d / "net.json"),
        decrypt_hooks=DecryptHookStore(d / "hooks.json"),
    )
    ctrl.ssl_rules.replace(mode="allowlist", include_rules=[{"pattern": "safe.test", "enabled": True}], exclude_rules=[])
    surrogate_bundle = {
        "app": "GlassProxy",
        "schema_version": 1,
        "exported_at_ms": 1700000000000,
        "sections": {
            "ssl_rules": {"mode": "all", "include_rules": [], "exclude_rules": []},
            "network_profile": {
                "preset": "custom",
                "throttle_enabled": True,
                "offline": True,
                "chaos_enabled": True,
                "chaos_rules": [{"url_pattern": "*", "body_text": "\ud800"}],
            },
        },
    }
    for mode in ("replace", "merge"):
        with pytest.raises(ValueError):
            import_rule_bundle(ctrl, surrogate_bundle, mode=mode)
        assert ctrl.ssl_rules.snapshot()["mode"] == "allowlist"
        assert ctrl.network_profile.should_drop_offline_or_loss() is None

    with pytest.raises(ValueError):
        ctrl.network_profile.replace(surrogate_bundle["sections"]["network_profile"])
    assert ctrl.network_profile.should_drop_offline_or_loss() is None

    # R3-04 & R3-05: Percent-encoded param names, $-prefixed secrets, full Cookie & Digest headers
    raw_snap = {
        "map_local_rules": [],
        "map_remote_rules": [
            {
                "id": "mr-pct",
                "name": "api.test/*?%74oken=PctSecret -> https://debug.test/",
                "url_pattern": "api.test/*?%74oken=PctSecret",
                "target_url": "https://debug.test/?token=$DollarTarget",
            },
            {
                "id": "mr-dollar",
                "name": "api.test/v=2/data?%74oken=$DollarSource -> https://debug.test/",
                "url_pattern": "api.test/v=2/data?%74oken=$DollarSource",
                "target_url": "https://debug.test/",
            },
        ],
        "modify_rules": [
            {
                "id": "rw-r3-red",
                "name": "R3 Redaction",
                "url_pattern": "api.test/*",
                "actions": [
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": "password=$OldDollar",
                        "replace": "password=$DollarBodySecret",
                    },
                    {
                        "scope": "request",
                        "type": "body_replace",
                        "match": "X-Note:\r\nCookie: theme=light; JSESSIONID=DemoCookieVal",
                        "replace": 'X-Note:\r\nAuthorization: Digest username="u", response="DigestRespSecret"',
                    },
                ],
            }
        ],
    }
    redacted_json = json.dumps(redact_rewrite_rules_snapshot(raw_snap))
    for secret in (
        "PctSecret",
        "DollarTarget",
        "DollarSource",
        "OldDollar",
        "DollarBodySecret",
        "DemoCookieVal",
        "DigestRespSecret",
    ):
        assert secret not in redacted_json, f"Secret leaked in R3 redaction check: {secret}"

    # R3-06 & R3-07: target_url=None rejected (not coerced to "None"); MapLocal status_code=103 rejected
    rw = RewriteRuleStore(tmp_path / "r3_strict.json")
    with pytest.raises(ValueError):
        rw.add_ephemeral_rule(kind="map_remote", payload={"url_pattern": "api.example.test/*", "target_url": None})
    with pytest.raises(ValueError):
        rw.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[],
            map_remote_rules=[{"url_pattern": "api.example.test/*", "target_url": None}],
        )
    with pytest.raises(ValueError):
        rw.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[{"url_pattern": "api.example.test/*", "status_code": 103, "body_text": "abc"}],
            map_remote_rules=[],
        )
    with pytest.raises(ValueError):
        rw.add_ephemeral_rule(
            kind="map_local",
            payload={"url_pattern": "api.example.test/*", "status_code": 103, "body_text": "abc"},
        )


def test_r1_review_rewrite_redaction_rollback_sse_stream_and_har_version(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Regression tests for F-04 (body_replace standalone secret redaction), F-05 (SSE streaming
    preserved after Content-Type rewrite), F-06 (RewriteRuleStore rollback on disk save failure),
    and F-08 (HAR creator.version matches engine __version__)."""
    from glass_engine import __version__ as ENGINE_VERSION
    from glass_engine.har import export_session_to_har
    from glass_engine.redaction import redact_rewrite_rules_snapshot
    from glass_engine.storage.reader import StorageReader
    from glass_engine.storage.writer import StorageWriter

    # F-04: body_replace match/replace without inline key names must still be masked under redaction
    snap = {
        "modify_rules": [
            {
                "id": "r1",
                "name": "swap-token",
                "url_pattern": "api.example.test/*",
                "actions": [
                    {
                        "scope": "response",
                        "type": "body_replace",
                        "match": r'(access_token":")[^"]+',
                        "replace": r"\g<1>standalone-secret-value-99",
                        "is_regex": True,
                    }
                ],
            }
        ]
    }
    red = redact_rewrite_rules_snapshot(snap)
    act = red["modify_rules"][0]["actions"][0]
    assert "standalone-secret-value-99" not in act["replace"]
    assert act["replace"].startswith("[REDACTED")
    assert act["match"].startswith("[REDACTED")

    # F-06: Disk save failure in replace() and update_no_caching() must NOT mutate live memory state
    rw = RewriteRuleStore(tmp_path / "rollback.json")
    rw.replace(
        map_local_enabled=False,
        map_remote_enabled=False,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=False,
        modify_rules=[],
        no_caching={"enabled": False, "scope": "all", "patterns": []},
    )
    def _boom() -> None:
        raise OSError("simulated disk full")
    monkeypatch.setattr(rw, "_save_locked", _boom)

    with pytest.raises(OSError, match="simulated disk full"):
        rw.update_no_caching(enabled=True, scope="all", patterns=[])
    assert rw.snapshot()["no_caching"]["enabled"] is False
    assert rw.should_disable_cache(method="GET", url="https://a.test/", host="a.test", path="/") is False

    with pytest.raises(OSError, match="simulated disk full"):
        rw.replace(
            map_local_enabled=True,
            map_remote_enabled=True,
            map_local_rules=[],
            map_remote_rules=[],
            modify_enabled=True,
            modify_rules=[
                {
                    "id": "m1",
                    "name": "m1",
                    "enabled": True,
                    "url_pattern": "a.test/*",
                    "actions": [{"scope": "request", "type": "header_set", "name": "X-Test", "value": "1"}],
                }
            ],
            no_caching={"enabled": True, "scope": "all", "patterns": []},
        )
    snap_after = rw.snapshot()
    assert snap_after["modify_enabled"] is False
    assert snap_after["modify_rules"] == []
    assert snap_after["no_caching"]["enabled"] is False

    # F-05: Removing Content-Type on an SSE response via Rewrite must keep SSE streaming active
    addon_rw = RewriteRuleStore(tmp_path / "sse_rw.json")
    addon_rw.replace(
        map_local_enabled=False,
        map_remote_enabled=False,
        map_local_rules=[],
        map_remote_rules=[],
        modify_enabled=True,
        modify_rules=[
            {
                "id": "strip-sse-ct",
                "name": "strip-sse-ct",
                "enabled": True,
                "url_pattern": "sse.example.test/*",
                "actions": [{"scope": "response", "type": "header_remove", "name": "Content-Type"}],
            }
        ],
    )
    addon, sse_writer, sse_reader, _ws = _make_addon(tmp_path / "sse_addon", rewrite_rules=addon_rw)
    try:
        flow = _make_flow(
            url="https://sse.example.test/events",
            res_headers={"Content-Type": "text/event-stream"},
            res_body=b"",
        )
        flow.metadata["glass_session_id"] = addon.session_id
        addon.responseheaders(flow)
        assert flow.metadata.get("glass_orig_is_sse") is True
        assert flow.metadata.get("glass_is_sse") is True
        assert callable(flow.response.stream)

        # F-05b: Paused recording (glass_ignored=True) or rotated session must still stream rewritten SSE
        flow_paused = _make_flow(
            flow_id="f-sse-paused",
            url="https://sse.example.test/events",
            res_headers={"Content-Type": "text/event-stream"},
            res_body=b"",
        )
        flow_paused.metadata["glass_ignored"] = True
        addon.responseheaders(flow_paused)
        assert flow_paused.metadata.get("glass_orig_is_sse") is True
        assert flow_paused.response.stream is True

        flow_old_sess = _make_flow(
            flow_id="f-sse-old-sess",
            url="https://sse.example.test/events",
            res_headers={"Content-Type": "text/event-stream"},
            res_body=b"",
        )
        flow_old_sess.metadata["glass_session_id"] = "other-session"
        addon.responseheaders(flow_old_sess)
        assert flow_old_sess.response.stream is True

        # F-08: HAR export creator.version matches engine __version__ (0.4.3)
        har_doc, count = export_session_to_har(sse_reader, "empty-session")
        assert count == 0
        assert har_doc["log"]["creator"]["version"] == ENGINE_VERSION
        assert ENGINE_VERSION == "0.4.3"
    finally:
        sse_writer._stopped.set()
        sse_writer._queue.put(None)
        sse_writer._thread.join(timeout=2.0)
