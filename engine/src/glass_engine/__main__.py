"""Sidecar CLI entrypoint for `python -m glass_engine`.

Protocol:
  - Reads single-line JSON config (containing session_token) from stdin (unless --dev).
  - Emits single-line JSON `{"event":"ready",...}` to stdout when control plane and proxy are listening.
  - Keeps stdin open as parent-liveness watchdog; all diagnostic logs go strictly to stderr.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import logging
import secrets
import sys
from typing import Any

from .config import EngineConfig


def _emit_stdout_json(payload: dict[str, Any]) -> None:
    sys.stdout.write(json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def _configure_logging() -> None:
    logging.basicConfig(
        level=logging.WARNING,
        stream=sys.stderr,
        format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    )


def _load_config(args: argparse.Namespace) -> EngineConfig:
    if args.dev:
        token = args.token or secrets.token_hex(32)
        return EngineConfig(
            session_token=token,
            proxy_host=args.proxy_host,
            proxy_port=args.proxy_port,
            control_port=args.control_port,
            enable_stdin_watchdog=False,
        )

    raw_line = sys.stdin.readline()
    if not raw_line:
        raise RuntimeError("Expected JSON config handshake on stdin, got EOF")
    data = json.loads(raw_line)
    if not isinstance(data, dict) or not data.get("session_token"):
        raise RuntimeError("Invalid handshake JSON: missing non-empty 'session_token'")
    return EngineConfig.from_dict(data)


def main(argv: list[str] | None = None) -> int:
    # Fast-path dispatch for frozen Decrypt Hook worker subprocesses BEFORE importing mitmproxy
    raw_argv = sys.argv[1:] if argv is None else argv
    if raw_argv == ["--hook-worker"]:
        from .hook_worker import main as hook_worker_main

        hook_worker_main()
        return 0

    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass
    _configure_logging()
    parser = argparse.ArgumentParser(prog="glass_engine", description="GlassProxy mitmproxy sidecar engine")
    parser.add_argument("--dev", action="store_true", help="Run standalone without stdin handshake")
    parser.add_argument("--token", type=str, default="", help="Session token for --dev mode")
    parser.add_argument("--proxy-host", type=str, default="127.0.0.1")
    parser.add_argument("--proxy-port", type=int, default=8888)
    parser.add_argument("--control-port", type=int, default=0)
    args = parser.parse_args(argv)

    ready_emitted = False

    def _on_ready(payload: dict[str, Any]) -> None:
        nonlocal ready_emitted
        ready_emitted = True
        _emit_stdout_json(payload)

    try:
        from .runner import EngineRunner

        config = _load_config(args)
        runner = EngineRunner(config)
        asyncio.run(runner.run(on_ready=_on_ready))
        return 0
    except KeyboardInterrupt:
        return 0
    except SystemExit as exc:
        code_val = exc.code if isinstance(exc.code, int) else 1
        if code_val != 0 and not ready_emitted:
            _emit_stdout_json(
                {
                    "event": "error",
                    "code": "ENGINE_EXIT",
                    "message": f"Sidecar exited unexpectedly with code {exc.code}",
                }
            )
        return code_val
    except OSError as exc:
        if not ready_emitted:
            code = "PROXY_PORT_IN_USE" if getattr(exc, "errno", None) in (48, 98, 10048) else "OS_ERROR"
            _emit_stdout_json({"event": "error", "code": code, "message": str(exc)})
        return 1
    except Exception as exc:  # noqa: BLE001
        if not ready_emitted:
            _emit_stdout_json({"event": "error", "code": "ENGINE_ERROR", "message": str(exc)})
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
