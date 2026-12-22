"""Tests for M2 structured/negated query syntax, Focus/Exclude scope filtering, pagination, and HAR export."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest
from aiohttp.test_utils import TestClient, TestServer

from glass_engine.config import EngineConfig
from glass_engine.control.server import ControlServer
from glass_engine.control.ws_hub import WsHub
from glass_engine.har import export_session_to_har
from glass_engine.storage import BlobStore, StorageReader, StorageWriter
from glass_engine.storage.reader import normalize_scope_pattern, parse_scope_pattern, parse_search_query


async def _seed_flows(writer: StorageWriter, session_id: str, specs: list[dict[str, Any]]) -> None:
    for idx, spec in enumerate(specs, start=1):
        seq = writer.alloc_seq_id()
        scheme = spec.get("scheme", "https")
        host = spec.get("host", "api.example.com")
        port = spec.get("port", 443 if scheme == "https" else 80)
        path = spec.get("path", f"/item/{idx}")
        url = spec.get("url", f"{scheme}://{host}:{port}{path}")
        flow_id = spec.get("id", f"flow-{idx}")
        writer.enqueue_upsert_flow(
            {
                "seq_id": seq,
                "id": flow_id,
                "session_id": session_id,
                "protocol": spec.get("protocol", scheme),
                "http_version": "HTTP/2.0",
                "method": spec.get("method", "GET"),
                "scheme": scheme,
                "host": host,
                "port": port,
                "path": path,
                "url": url,
                "status_code": spec.get("status_code", 200),
                "reason": "OK",
                "state": spec.get("state", "completed"),
                "req_content_type": None,
                "res_content_type": "application/json",
                "req_size_bytes": 10,
                "res_size_bytes": 64,
                "started_at_ms": 1_700_000_000_000 + idx * 100,
                "ended_at_ms": 1_700_000_000_000 + idx * 100 + 25,
                "duration_ms": 25,
                "req_headers": [],
                "res_headers": [["Content-Type", "application/json"]],
                "client_ip": spec.get("client_ip", "127.0.0.1"),
            }
        )
        if "body" in spec:
            raw = spec["body"].encode("utf-8")
            writer.enqueue_upsert_body(
                session_id=session_id,
                seq_id=seq,
                flow_id=flow_id,
                side="response",
                encoding=None,
                content_type="application/json",
                decoded_bytes=raw,
                raw_size_bytes=len(raw),
            )
    await writer.flush()


def test_parse_search_query_and_scope_pattern_normalization() -> None:
    parsed = parse_search_query("host:API. -host:telemetry path:/v1/user_profile -path:/health method:post status:2xx needle")
    assert parsed.hosts == ["api."]
    assert parsed.exclude_hosts == ["telemetry"]
    assert parsed.paths == ["/v1/user_profile"]
    assert parsed.exclude_paths == ["/health"]
    assert parsed.methods == ["POST"]
    assert parsed.status_filters == ["2xx"]
    assert parsed.free_terms == ["needle"]

    assert normalize_scope_pattern("https://API.Example.com/v1/*") == "api.example.com/v1"
    assert normalize_scope_pattern("wss://ws.example.com:8443/stream/?x=1#top") == "ws.example.com:8443/stream"
    assert normalize_scope_pattern("api.example.com/") == "api.example.com"
    assert normalize_scope_pattern("/") == ""
    assert normalize_scope_pattern("/*") == ""

    assert parse_scope_pattern("*.example.com/v1") == ("*.example.com", None, "/v1")
    assert parse_scope_pattern("localhost:3000/api") == ("localhost", 3000, "/api")
    assert parse_scope_pattern("[::1]:8080/health") == ("::1", 8080, "/health")
    assert parse_scope_pattern("/metrics") == (None, None, "/metrics")


@pytest.mark.asyncio
async def test_negated_search_tokens_and_like_escaping(tmp_path: Path) -> None:
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(tmp_path / "glass.db", blob_store)
    reader = StorageReader(tmp_path / "glass.db", blob_store)
    sid = "sess-neg"
    await writer.create_session(sid, "Negation")

    await _seed_flows(
        writer,
        sid,
        [
            {"id": "f-api-user", "host": "api.example.com", "path": "/v1/user_profile?id=1", "body": '{"k":"ORDER_TOKEN"}'},
            {"id": "f-api-userx", "host": "api.example.com", "path": "/v1/userXprofile", "body": '{"k":"ORDER_TOKEN"}'},
            {"id": "f-api-health", "host": "api.example.com", "path": "/health", "body": '{"k":"ORDER_TOKEN"}'},
            {"id": "f-telemetry", "host": "telemetry.example.com", "path": "/v1/events", "body": '{"k":"ORDER_TOKEN"}'},
            {"id": "f-cdn", "host": "cdn.assets.net", "path": "/static/app.js", "body": '{"k":"OTHER"}'},
        ],
    )

    # Exact LIKE escaping: underscore in path: does NOT match arbitrary char 'X'
    res_underscore = reader.query_flows(session_id=sid, q="path:/v1/user_profile")
    assert [r["id"] for r in res_underscore["items"]] == ["f-api-user"]
    assert res_underscore["total_matched"] == 1

    # Negated -host: and -path: combined
    res_neg = reader.query_flows(session_id=sid, q="-host:telemetry -host:cdn -path:/health")
    assert sorted(r["id"] for r in res_neg["items"]) == ["f-api-user", "f-api-userx"]
    assert res_neg["total_matched"] == 2

    # Combined with FTS free-text query
    res_fts_neg = reader.query_flows(session_id=sid, q="ORDER_TOKEN -host:telemetry -path:/health -path:userX")
    assert [r["id"] for r in res_fts_neg["items"]] == ["f-api-user"]
    assert res_fts_neg["total_matched"] == 1

    await writer.close()


@pytest.mark.asyncio
async def test_exclude_and_focus_scope_patterns_and_pagination(tmp_path: Path) -> None:
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(tmp_path / "glass.db", blob_store)
    reader = StorageReader(tmp_path / "glass.db", blob_store)
    sid = "sess-scope"
    await writer.create_session(sid, "Scope")

    specs: list[dict[str, Any]] = [
        {"id": "api-v1-root", "host": "api.example.com", "port": 443, "path": "/v1"},
        {"id": "api-v1-users", "host": "api.example.com", "port": 443, "path": "/v1/users"},
        {"id": "api-v1-query", "host": "api.example.com", "port": 443, "path": "/v1?page=2"},
        {"id": "api-v10-users", "host": "api.example.com", "port": 443, "path": "/v10/users"},
        {"id": "sub-example", "host": "auth.example.com", "port": 443, "path": "/oauth"},
        {"id": "apex-example", "host": "example.com", "port": 443, "path": "/home"},
        {"id": "bad-example", "host": "badexample.com", "port": 443, "path": "/home"},
        {"id": "local-3000", "scheme": "http", "host": "localhost", "port": 3000, "path": "/api/items"},
        {"id": "local-8080", "scheme": "http", "host": "localhost", "port": 8080, "path": "/api/items"},
        {"id": "health-any", "host": "metrics.other.io", "port": 443, "path": "/health/live"},
    ]
    # Add 8 noisy flows at the newest end to verify pagination fills with non-excluded rows
    for i in range(8):
        specs.append({"id": f"noise-{i}", "host": "tracker.noise.test", "port": 443, "path": f"/ping/{i}"})

    await _seed_flows(writer, sid, specs)

    # 1. Path boundary: api.example.com/v1 matches /v1, /v1/users, /v1?page=2 but NOT /v10/users
    v1_focus = reader.query_flows(session_id=sid, focus_patterns=["api.example.com/v1"])
    assert sorted(r["id"] for r in v1_focus["items"]) == ["api-v1-query", "api-v1-root", "api-v1-users"]
    assert v1_focus["total_matched"] == 3

    # 2. Wildcard subdomain: *.example.com matches apex + subdomains, NOT badexample.com
    wild_focus = reader.query_flows(session_id=sid, focus_patterns=["*.example.com"])
    wild_ids = {r["id"] for r in wild_focus["items"]}
    assert {"api-v1-root", "api-v1-users", "api-v1-query", "api-v10-users", "sub-example", "apex-example"} == wild_ids
    assert "bad-example" not in wild_ids

    # 3. Port-scoped rule: localhost:3000 does NOT match localhost:8080
    port_focus = reader.query_flows(session_id=sid, focus_patterns=["localhost:3000"])
    assert [r["id"] for r in port_focus["items"]] == ["local-3000"]

    # 4. Bare path exclude + noisy host exclude: page of limit=5 is NOT starved by 8 newest noise rows
    page1 = reader.query_flows(
        session_id=sid,
        limit=5,
        exclude_patterns=["tracker.noise.test", "/health"],
    )
    assert page1["total_matched"] == 9  # 18 total - 8 noise - 1 health
    assert len(page1["items"]) == 5
    assert all(r["host"] != "tracker.noise.test" for r in page1["items"])
    assert all(r["id"] != "health-any" for r in page1["items"])
    assert page1["next_cursor"] is not None

    page2 = reader.query_flows(
        session_id=sid,
        cursor_seq=page1["next_cursor"],
        limit=5,
        exclude_patterns=["tracker.noise.test", "/health"],
    )
    assert len(page2["items"]) == 4
    assert page2["next_cursor"] is None
    # Underlying SQLite retains all 18 rows untouched
    assert reader.count_flows(sid) == 18

    # 5. HAR export respects exclude_patterns & focus_patterns
    har_doc, count = export_session_to_har(
        reader,
        sid,
        exclude_patterns=["tracker.noise.test", "/health"],
        focus_patterns=["api.example.com/v1"],
    )
    assert count == 3
    assert len(har_doc["log"]["entries"]) == 3

    await writer.close()


class _MiniController:
    def __init__(self, session_id: str, reader: StorageReader) -> None:
        self.session_id = session_id
        self._reader = reader

    async def export_har(
        self,
        session_id: str,
        *,
        flow_ids: list[str] | None = None,
        q: str | None = None,
        host: str | None = None,
        client_ip: str | None = None,
        protocol: str | None = None,
        status_group: str | None = None,
        exclude_patterns: list[str] | None = None,
        focus_patterns: list[str] | None = None,
        sanitize: bool = False,
        reveal_headers: set[str] | None = None,
    ) -> tuple[dict[str, Any], int]:
        return export_session_to_har(
            self._reader,
            session_id,
            flow_ids=flow_ids,
            q=q,
            host=host,
            client_ip=client_ip,
            protocol=protocol,
            status_group=status_group,
            exclude_patterns=exclude_patterns,
            focus_patterns=focus_patterns,
            sanitize=sanitize,
            reveal_headers=reveal_headers,
        )


@pytest.mark.asyncio
async def test_control_api_flows_and_har_export_with_scope_params(tmp_path: Path) -> None:
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(tmp_path / "glass.db", blob_store)
    reader = StorageReader(tmp_path / "glass.db", blob_store)
    sid = "sess-http"
    await writer.create_session(sid, "HTTP")

    await _seed_flows(
        writer,
        sid,
        [
            {"id": "f1", "host": "api.example.com", "path": "/v1/orders"},
            {"id": "f2", "host": "api.example.com", "path": "/v2/orders"},
            {"id": "f3", "host": "noise.example.com", "path": "/beacon"},
        ],
    )

    cfg = EngineConfig(
        data_dir=tmp_path,
        session_token="sess-tok",
        host_token="host-tok",
        cli_token="cli-tok",
    )
    ws_hub = WsHub(session_token="sess-tok", get_state=lambda: {})
    controller = _MiniController(sid, reader)
    server = ControlServer(
        config=cfg,
        controller=controller,  # type: ignore[arg-type]
        writer=writer,
        reader=reader,
        ws_hub=ws_hub,
    )

    async with TestClient(TestServer(server.app)) as client:
        headers = {"Authorization": "Bearer sess-tok"}

        # GET /api/v1/flows with repeated exclude & focus params + negated q
        resp = await client.get(
            "/api/v1/flows",
            params=[("exclude", "noise.example.com"), ("focus", "api.example.com/v1")],
            headers=headers,
        )
        assert resp.status == 200
        body = await resp.json()
        assert body["total_matched"] == 1
        assert [i["id"] for i in body["items"]] == ["f1"]

        # POST /api/v1/sessions/{sid}/export/har with JSON flow_ids (large tree node support)
        har_resp = await client.post(
            f"/api/v1/sessions/{sid}/export/har",
            json={"flow_ids": ["f1", "f2"]},
            headers=headers,
        )
        assert har_resp.status == 200
        assert har_resp.headers["X-Glass-Har-Entries"] == "2"

        # CLI token cannot hit POST export/har (stays default-deny)
        cli_resp = await client.post(
            f"/api/v1/sessions/{sid}/export/har",
            json={"flow_ids": ["f1"], "sanitize": False},
            headers={"Authorization": "Bearer cli-tok"},
        )
        assert cli_resp.status == 403

    await writer.close()


@pytest.mark.asyncio
async def test_round1_regressions_path_redaction_har_validation_scope_limits_and_empty_tokens(
    tmp_path: Path,
) -> None:
    blob_store = BlobStore(tmp_path / "blobs")
    writer = StorageWriter(tmp_path / "glass.db", blob_store)
    reader = StorageReader(tmp_path / "glass.db", blob_store)
    sid = "sess-r1"
    await writer.create_session(sid, "Round 1")

    await _seed_flows(
        writer,
        sid,
        [
            {
                "id": "f-secret",
                "host": "api.example.com",
                "path": "/v1/pay?token=supersecret&api_key=leak99",
                "url": "https://api.example.com/v1/pay?token=supersecret&api_key=leak99",
            },
            {
                "id": "f-other",
                "host": "cdn.example.com",
                "path": "/assets/app.js",
            },
        ],
    )

    # F-01: path: and -path: match pathname only, never raw query string secrets
    assert reader.query_flows(session_id=sid, q="path:supersecret")["total_matched"] == 0
    neg_secret = reader.query_flows(session_id=sid, q="-path:supersecret")
    assert neg_secret["total_matched"] == 2
    path_hit = reader.query_flows(session_id=sid, q="path:/v1/pay")
    assert [r["id"] for r in path_hit["items"]] == ["f-secret"]

    # F-12: Empty-value structured keys do not degrade into FTS free_terms
    parsed_empty = parse_search_query("path: -host: -path: host: method: status: proto: client:")
    assert parsed_empty.free_terms == []
    assert parsed_empty.paths == []
    assert parsed_empty.exclude_hosts == []
    assert parsed_empty.exclude_paths == []
    assert parse_search_query("foo:bar path:").free_terms == ["foo:bar"]
    assert reader.query_flows(session_id=sid, q="path: -host: -path:")["total_matched"] == 2

    # F-02 & F-05: Direct export_session_to_har never falls back to full session on [] and caps > 5000
    empty_doc, empty_count = export_session_to_har(reader, sid, flow_ids=[])
    assert empty_count == 0
    assert empty_doc["log"]["entries"] == []
    with pytest.raises(ValueError, match="5000"):
        export_session_to_har(reader, sid, flow_ids=[f"id-{i}" for i in range(5001)])

    cfg = EngineConfig(
        data_dir=tmp_path,
        session_token="sess-tok",
        host_token="host-tok",
        cli_token="cli-tok",
        allow_cli_unredacted=False,
    )
    ws_hub = WsHub(session_token="sess-tok", get_state=lambda: {})
    controller = _MiniController(sid, reader)
    server = ControlServer(
        config=cfg,
        controller=controller,  # type: ignore[arg-type]
        writer=writer,
        reader=reader,
        ws_hub=ws_hub,
    )

    async with TestClient(TestServer(server.app)) as client:
        sess_headers = {"Authorization": "Bearer sess-tok"}
        cli_headers = {"Authorization": "Bearer cli-tok"}

        # F-01 over HTTP with redacted CLI token: no boolean oracle on redacted query params
        cli_probe = await client.get("/api/v1/flows", params={"q": "path:supersecret"}, headers=cli_headers)
        assert cli_probe.status == 200
        assert (await cli_probe.json())["total_matched"] == 0

        cli_neg = await client.get("/api/v1/flows", params={"q": "-path:supersecret"}, headers=cli_headers)
        assert cli_neg.status == 200
        cli_neg_body = await cli_neg.json()
        assert cli_neg_body["total_matched"] == 2
        assert all("supersecret" not in item["url"] for item in cli_neg_body["items"])

        # F-02 / R2-01: Invalid/empty/null explicit flow_ids rejected with HTTP 400 instead of exporting full session
        for bad_payload in [
            {"flow_ids": None},
            {"flow_ids": []},
            {"flow_ids": [""]},
            {"flow_ids": [123]},
            {"flow_ids": "f-secret"},
        ]:
            bad_resp = await client.post(
                f"/api/v1/sessions/{sid}/export/har",
                json=bad_payload,
                headers=sess_headers,
            )
            assert bad_resp.status == 400
        # Omitting flow_ids key in POST still runs filtered-session export cleanly
        ok_filtered_har = await client.post(
            f"/api/v1/sessions/{sid}/export/har",
            json={"exclude": ["cdn.example.com"]},
            headers=sess_headers,
        )
        assert ok_filtered_har.status == 200
        assert ok_filtered_har.headers["X-Glass-Har-Entries"] == "1"
        bad_get = await client.get(
            f"/api/v1/sessions/{sid}/export/har",
            params={"flow_ids": " , "},
            headers=sess_headers,
        )
        assert bad_get.status == 400

        # F-05: > 5000 flow_ids rejected with HTTP 400
        over_har = await client.post(
            f"/api/v1/sessions/{sid}/export/har",
            json={"flow_ids": [f"f-{i}" for i in range(5001)]},
            headers=sess_headers,
        )
        assert over_har.status == 400

        # F-06: Scope pattern count (> 100) and length (> 256) rejected with HTTP 400
        too_many_excludes = [("exclude", f"noise-{i}.example.com") for i in range(101)]
        resp_over_cap = await client.get("/api/v1/flows", params=too_many_excludes, headers=sess_headers)
        assert resp_over_cap.status == 400

        resp_over_len = await client.get(
            "/api/v1/flows",
            params={"focus": "a" * 257},
            headers=sess_headers,
        )
        assert resp_over_len.status == 400

        # F-06: POST /api/v1/flows/query supports 100 long patterns without GET URL limits
        hundred_excludes = [f"cdn.example.com"] + [
            f"very-long-subdomain-rule-{i:03d}.noise-tracker-domain.example.com/metrics/v1"
            for i in range(99)
        ]
        post_query = await client.post(
            "/api/v1/flows/query",
            json={"session_id": sid, "exclude": hundred_excludes},
            headers=sess_headers,
        )
        assert post_query.status == 200
        post_body = await post_query.json()
        assert [item["id"] for item in post_body["items"]] == ["f-secret"]

        post_over_cap = await client.post(
            "/api/v1/flows/query",
            json={"session_id": sid, "exclude": [f"n{i}.test" for i in range(101)]},
            headers=sess_headers,
        )
        assert post_over_cap.status == 400

        # POST /api/v1/flows/query stays default-deny for CLI token
        cli_post = await client.post(
            "/api/v1/flows/query",
            json={"session_id": sid},
            headers=cli_headers,
        )
        assert cli_post.status == 403

    await writer.close()
