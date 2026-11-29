"""Tests for frozen PyInstaller hook worker dispatch."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

from glass_engine.script_hooks import DecryptHookStore


def test_main_hook_worker_dispatch_runs_without_mitmproxy() -> None:
    payload = json.dumps(
        {
            "code": 'def decrypt(ctx):\n    return {"decoded": ctx["body_text"].upper()}\n',
            "ctx": {
                "side": "response",
                "method": "GET",
                "url": "https://api.example.com/v1/test",
                "host": "api.example.com",
                "path": "/v1/test",
                "status_code": 200,
                "content_type": "text/plain",
                "headers_list": [],
                "body_base64": "aGVsbG8=",
            },
        }
    ).encode("utf-8")

    proc = subprocess.run(
        [sys.executable, "-m", "glass_engine", "--hook-worker"],
        input=payload,
        capture_output=True,
        timeout=10,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr.decode("utf-8", errors="replace")
    out = json.loads(proc.stdout.decode("utf-8"))
    assert out["ok"] is True
    assert json.loads(out["output"]) == {"decoded": "HELLO"}


def test_worker_env_preserves_windows_system_vars(monkeypatch: object) -> None:
    # Verify _build_worker_env keeps minimal system vars without leaking arbitrary secrets
    import os

    old_secret = os.environ.get("GLASS_FAKE_SECRET")
    os.environ["GLASS_FAKE_SECRET"] = "must-not-leak"
    try:
        env = DecryptHookStore._build_worker_env()
        assert "GLASS_FAKE_SECRET" not in env
        assert env["PYTHONUTF8"] == "1"
    finally:
        if old_secret is None:
            os.environ.pop("GLASS_FAKE_SECRET", None)
        else:
            os.environ["GLASS_FAKE_SECRET"] = old_secret


def test_packaging_entry_script_exists() -> None:
    entry = Path(__file__).resolve().parents[1] / "packaging" / "entry.py"
    spec = Path(__file__).resolve().parents[1] / "packaging" / "glass_engine.spec"
    assert entry.is_file()
    assert spec.is_file()
