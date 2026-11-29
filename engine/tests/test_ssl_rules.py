"""Unit tests for Proxyman-style SSL Proxying rule engine and persistence."""

from __future__ import annotations

from pathlib import Path

from glass_engine.ssl_rules import SslRuleStore, host_matches_pattern, wildcard_for_host


def test_host_pattern_matching_wildcards_and_ports() -> None:
    assert host_matches_pattern("api.httpbin.org", 443, "*.httpbin.org")
    assert host_matches_pattern("httpbin.org", 443, "*.httpbin.org")
    assert not host_matches_pattern("evilhttpbin.org", 443, "*.httpbin.org")
    assert host_matches_pattern("api.example.com", 8443, "api.example.com:8443")
    assert not host_matches_pattern("api.example.com", 443, "api.example.com:8443")
    assert wildcard_for_host("api.sub.example.com") == "*.example.com"
    assert wildcard_for_host("httpbin.org") == "*.httpbin.org"


def test_allowlist_default_passthrough_toggle_and_persistence(tmp_path: Path) -> None:
    rules_path = tmp_path / "ssl_rules.json"
    store = SslRuleStore(rules_path)

    # Default mode is allowlist with empty include list -> everything passes through safely
    assert store.snapshot()["mode"] == "allowlist"
    assert store.should_decrypt("query.ess.apple.com") is False
    assert store.should_decrypt("httpbin.org") is False

    # Enable targeted domain decryption
    store.toggle_domain(host="httpbin.org", enable=True, wildcard=False)
    assert store.should_decrypt("httpbin.org") is True
    assert store.should_decrypt("query.ess.apple.com") is False

    # Wildcard enable + selective exclude override
    store.toggle_domain(host="api.example.com", enable=True, wildcard=True)
    assert store.should_decrypt("cdn.example.com") is True
    store.toggle_domain(host="pinned.example.com", enable=False, wildcard=False)
    assert store.should_decrypt("pinned.example.com") is False
    assert store.should_decrypt("cdn.example.com") is True

    # Reload from disk confirms atomic persistence
    reloaded = SslRuleStore(rules_path)
    assert reloaded.should_decrypt("httpbin.org") is True
    assert reloaded.should_decrypt("cdn.example.com") is True
    assert reloaded.should_decrypt("pinned.example.com") is False
    assert reloaded.should_decrypt("query.ess.apple.com") is False

    # Switch to 'all' mode with exclude list still respected
    reloaded.replace(
        mode="all",
        include_rules=[],
        exclude_rules=[{"pattern": "*.apple.com", "enabled": True}],
    )
    assert reloaded.should_decrypt("any.domain.dev") is True
    assert reloaded.should_decrypt("query.ess.apple.com") is False
