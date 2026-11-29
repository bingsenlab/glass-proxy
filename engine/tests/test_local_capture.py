"""Unit tests for mitmproxy local transparent capture filter builder."""

import pytest

from glass_engine.runner import DEFAULT_LOCAL_EXCLUDES, build_local_mode_spec


def test_default_local_mode_excludes_vpn_and_glassproxy() -> None:
    spec = build_local_mode_spec("")
    assert spec.startswith("local:")
    for exc in DEFAULT_LOCAL_EXCLUDES:
        assert exc in spec
    assert "!ssh" in spec


def test_positive_app_filter_targets_explicit_apps_only() -> None:
    spec = build_local_mode_spec("Arc, Chrome, curl")
    assert spec == "local:Arc,Chrome,curl"


def test_negative_app_filter_merges_default_vpn_excludes() -> None:
    spec = build_local_mode_spec("!Safari, !Surge")
    parts = spec.removeprefix("local:").split(",")
    assert "!Safari" in parts
    assert "!Surge" in parts
    assert "!Clash" in parts
    assert parts.count("!Surge") == 1


def test_mixed_positive_and_negative_filter_rejected() -> None:
    with pytest.raises(ValueError, match="Cannot mix"):
        build_local_mode_spec("Arc, !Safari")
