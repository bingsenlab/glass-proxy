"""Unit tests for emergency OS system-proxy restoration when parent crashes."""

from __future__ import annotations

import json
from pathlib import Path

from glass_engine import proxy_recovery


def test_emergency_restore_macos_invokes_networksetup_and_removes_lock(
    tmp_path: Path, monkeypatch
) -> None:
    state_file = tmp_path / "proxy_guard_state.json"
    state_file.write_text(
        json.dumps(
            {
                "ownerPid": 999999,
                "active": True,
                "proxyHost": "127.0.0.1",
                "proxyPort": 8888,
                "updatedAtMs": 1,
                "backup": {
                    "platform": "macos",
                    "services": [
                        {
                            "serviceName": "Wi-Fi",
                            "http": {"enabled": False, "server": "", "port": 0},
                            "https": {"enabled": True, "server": "10.0.0.2", "port": 3128},
                            "bypassDomains": ["*.internal"],
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )

    calls: list[list[str]] = []

    def fake_run(args: list[str]) -> bool:
        calls.append(args)
        return True

    monkeypatch.setattr(proxy_recovery.sys, "platform", "darwin")
    monkeypatch.setattr(proxy_recovery, "_run_networksetup", fake_run)

    assert proxy_recovery.restore_system_proxy_if_dirty(state_file) is True
    assert not state_file.exists()
    assert ["-setwebproxystate", "Wi-Fi", "off"] in calls
    # Must turn proxy OFF *before* touching endpoint so a mid-exit interruption never leaves proxy ON
    first_off_idx = calls.index(["-setwebproxystate", "Wi-Fi", "off"])
    clear_http_idx = calls.index(["-setwebproxy", "Wi-Fi", "", "0"])
    assert first_off_idx < clear_http_idx
    assert calls.count(["-setwebproxystate", "Wi-Fi", "off"]) >= 2
    assert ["-setsecurewebproxy", "Wi-Fi", "10.0.0.2", "3128"] in calls
    assert ["-setsecurewebproxystate", "Wi-Fi", "on"] in calls
    assert ["-setproxybypassdomains", "Wi-Fi", "*.internal"] in calls


def test_emergency_restore_skips_inactive_or_missing_file(tmp_path: Path) -> None:
    assert proxy_recovery.restore_system_proxy_if_dirty(tmp_path / "missing.json") is False
    inactive = tmp_path / "inactive.json"
    inactive.write_text(json.dumps({"active": False}), encoding="utf-8")
    assert proxy_recovery.restore_system_proxy_if_dirty(inactive) is False
    assert inactive.exists()


def test_emergency_restore_succeeds_when_only_pre_disable_fails(
    tmp_path: Path, monkeypatch
) -> None:
    state_file = tmp_path / "proxy_guard_state.json"
    state_file.write_text(
        json.dumps(
            {
                "ownerPid": 999999,
                "active": True,
                "proxyHost": "127.0.0.1",
                "proxyPort": 8888,
                "updatedAtMs": 1,
                "backup": {
                    "platform": "macos",
                    "services": [
                        {
                            "serviceName": "Wi-Fi",
                            "http": {"enabled": False, "server": "", "port": 0},
                            "https": {"enabled": False, "server": "", "port": 0},
                            "bypassDomains": [],
                        }
                    ],
                },
            }
        ),
        encoding="utf-8",
    )

    off_counts = {"http": 0, "https": 0}

    def fake_run(args: list[str]) -> bool:
        if args == ["-setwebproxystate", "Wi-Fi", "off"]:
            off_counts["http"] += 1
            return off_counts["http"] > 1
        if args == ["-setsecurewebproxystate", "Wi-Fi", "off"]:
            off_counts["https"] += 1
            return off_counts["https"] > 1
        return True

    monkeypatch.setattr(proxy_recovery.sys, "platform", "darwin")
    monkeypatch.setattr(proxy_recovery, "_run_networksetup", fake_run)

    assert proxy_recovery.restore_system_proxy_if_dirty(state_file) is True
    assert not state_file.exists()
    assert off_counts == {"http": 2, "https": 2}
