"""Unit tests for mitmproxy local transparent capture filter builder."""

import socket as _stdlib_socket
import sys

import pytest

from glass_engine.runner import DEFAULT_LOCAL_EXCLUDES, build_local_mode_spec

_HAS_POSIX_AF_UNIX = sys.platform != "win32" and hasattr(_stdlib_socket, "AF_UNIX")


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


def test_default_local_excludes_protect_macos_dns_and_system_daemons() -> None:
    spec = build_local_mode_spec("")
    for proc in (
        "!mDNSResponder",
        "!usbmuxd",
        "!AMPDeviceDiscoveryAgent",
        "!timed",
        "!trustd",
        "!ocspd",
        "!apsd",
        "!AdGuard",
        "!CloudflareWARP",
        "!glass-engine",
    ):
        assert proc in DEFAULT_LOCAL_EXCLUDES
        assert proc in spec


@pytest.mark.skipif(not _HAS_POSIX_AF_UNIX, reason="AF_UNIX socket lifecycle test requires POSIX")
@pytest.mark.asyncio
async def test_set_local_capture_false_silences_closes_unlinks_and_allows_same_pid_reenable(
    tmp_path, monkeypatch
) -> None:
    import os
    import socket as stdlib_socket
    import tempfile
    from pathlib import Path
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _MACOS_NOOP_INTERCEPT_SPEC

    # macOS AF_UNIX sun_path is capped at 104 bytes; use a short temp dir under /tmp.
    with tempfile.TemporaryDirectory(dir="/tmp", prefix="gp-sock-") as short_tmp:
        sock_dir = Path(short_tmp)
        sock_path = sock_dir / f"mitmproxy-{os.getpid()}"
        events_log: list[str] = []

        class FakeUnixRedirectorServer:
            def __init__(self, path) -> None:
                # Emulate mitmproxy-rs `MacosConf::build` binding `/tmp/mitmproxy-<pid>` without unlinking on close
                self._sock = stdlib_socket.socket(stdlib_socket.AF_UNIX, stdlib_socket.SOCK_STREAM)
                self._sock.bind(str(path))
                self._sock.listen(1)
                self.closed = False
                self.waited = False

            def set_intercept(self, spec: str) -> None:
                events_log.append(f"intercept:{spec}")

            def close(self) -> None:
                events_log.append("close")
                self.closed = True
                self._sock.close()

            async def wait_closed(self) -> None:
                events_log.append("wait_closed")
                self.waited = True

        monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
        monkeypatch.setattr(runner_mod, "_LOCAL_REDIRECTOR_SOCKET_DIR", sock_dir)
        monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
        monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", None)
        monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", None)

        runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
        runner._master = object()  # type: ignore[assignment]
        runner._base_mode_obj = mode_specs.ProxyMode.parse("regular@127.0.0.1:8888")

        created_servers: list[FakeUnixRedirectorServer] = []

        async def fake_apply(modes):
            has_local = any(isinstance(m, mode_specs.LocalMode) for m in modes)
            if has_local and mode_servers.LocalRedirectorInstance._server is None:
                srv = FakeUnixRedirectorServer(sock_path)
                created_servers.append(srv)
                mode_servers.LocalRedirectorInstance._server = srv
                mode_servers.LocalRedirectorInstance._instance = object()
            elif not has_local:
                # Simulate mitmproxy leaving _server open after _stop
                mode_servers.LocalRedirectorInstance._instance = None
            return True, []

        monkeypatch.setattr(runner, "_apply_modes", fake_apply)

        try:
            # 1. ON
            res_on_1 = await runner.set_local_capture(True)
            assert res_on_1["enabled"] is True
            assert sock_path.exists()

            # 2. OFF -> must silence with non-empty noop spec BEFORE close, then wait_closed and unlink socket
            res_off = await runner.set_local_capture(False)
            assert res_off["enabled"] is False
            assert created_servers[0].closed is True
            assert created_servers[0].waited is True
            assert mode_servers.LocalRedirectorInstance._server is None
            assert not sock_path.exists()
            assert events_log.index(f"intercept:{_MACOS_NOOP_INTERCEPT_SPEC}") < events_log.index("close")
            assert "intercept:" not in events_log

            # 3. ON again in the SAME PID -> must bind cleanly without EADDRINUSE
            res_on_2 = await runner.set_local_capture(True)
            assert res_on_2["enabled"] is True
            assert len(created_servers) == 2
            assert sock_path.exists()
        finally:
            for srv in created_servers:
                if not srv.closed:
                    srv.close()
            sock_path.unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_request_shutdown_silences_before_closing_and_second_signal_cancels_master(
    tmp_path, monkeypatch
) -> None:
    import asyncio
    from mitmproxy.proxy import mode_servers
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _MACOS_NOOP_INTERCEPT_SPEC

    events_log: list[str] = []

    class FakeServer:
        def __init__(self) -> None:
            self.closed = False

        def set_intercept(self, spec: str) -> None:
            events_log.append(f"intercept:{spec}")

        def close(self) -> None:
            events_log.append("close")
            self.closed = True

    class FakeMaster:
        def __init__(self) -> None:
            self.shutdown_called = 0

        def shutdown(self) -> None:
            self.shutdown_called += 1

    fake_server = FakeServer()
    monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
    monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.01)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", fake_server)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", object())

    runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
    master = FakeMaster()
    runner._master = master  # type: ignore[assignment]
    runner.local_capture = True
    stuck_task = asyncio.create_task(asyncio.sleep(30))
    runner._master_task = stuck_task

    try:
        # First shutdown request immediately silences NE, then closes IPC after the brief flush window
        runner.request_shutdown()
        assert events_log == [f"intercept:{_MACOS_NOOP_INTERCEPT_SPEC}"]
        assert fake_server.closed is False
        assert mode_servers.LocalRedirectorInstance._instance is None
        assert master.shutdown_called == 1
        assert not stuck_task.cancelling()

        await asyncio.sleep(0.03)
        assert fake_server.closed is True
        assert events_log == [f"intercept:{_MACOS_NOOP_INTERCEPT_SPEC}", "close"]

        # Second shutdown request (e.g. SIGTERM escalation) cancels stuck master_task
        runner.request_shutdown()
        assert stuck_task.cancelling() > 0
    finally:
        stuck_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await stuck_task


@pytest.mark.skipif(not _HAS_POSIX_AF_UNIX, reason="AF_UNIX socket lifecycle test requires POSIX")
@pytest.mark.asyncio
async def test_local_stop_guard_silences_closes_unlinks_and_is_idempotent(
    monkeypatch,
) -> None:
    import os
    import socket as stdlib_socket
    import tempfile
    from pathlib import Path
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.runner import (
        _MACOS_NOOP_INTERCEPT_SPEC,
        _install_mitmproxy_local_stop_guard,
    )

    _install_mitmproxy_local_stop_guard()

    with tempfile.TemporaryDirectory(dir="/tmp", prefix="gp-sock-") as short_tmp:
        sock_dir = Path(short_tmp)
        sock_path = sock_dir / f"mitmproxy-{os.getpid()}"
        sock = stdlib_socket.socket(stdlib_socket.AF_UNIX, stdlib_socket.SOCK_STREAM)
        sock.bind(str(sock_path))
        sock.listen(1)

        events_log: list[str] = []

        class FakeServer:
            def set_intercept(self, spec: str) -> None:
                events_log.append(f"intercept:{spec}")

            def close(self) -> None:
                events_log.append("close")
                sock.close()

            async def wait_closed(self) -> None:
                events_log.append("wait_closed")

        monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
        monkeypatch.setattr(runner_mod, "_LOCAL_REDIRECTOR_SOCKET_DIR", sock_dir)
        monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
        monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", FakeServer())

        inst = mode_servers.LocalRedirectorInstance(
            mode_specs.ProxyMode.parse("local:!Surge"),
            manager=object(),  # type: ignore[arg-type]
        )
        monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", inst)

        try:
            await inst._stop()
            assert events_log == [f"intercept:{_MACOS_NOOP_INTERCEPT_SPEC}", "close", "wait_closed"]
            assert mode_servers.LocalRedirectorInstance._server is None
            assert mode_servers.LocalRedirectorInstance._instance is None
            assert not sock_path.exists()

            # Idempotent: calling _stop() again after shutdown already cleared state must not raise AssertionError
            await inst._stop()
        finally:
            sock.close()
            sock_path.unlink(missing_ok=True)


@pytest.mark.asyncio
async def test_updating_local_capture_filter_reuses_live_redirector_without_closing(
    tmp_path, monkeypatch
) -> None:
    """Updating Local Capture filter while enabled on macOS must reuse `_server` without dropping connections."""
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _install_mitmproxy_local_stop_guard

    _install_mitmproxy_local_stop_guard()

    events_log: list[str] = []

    class FakeLiveServer:
        def __init__(self) -> None:
            self.closed = False

        def set_intercept(self, spec: str) -> None:
            events_log.append(f"intercept:{spec}")

        def close(self) -> None:
            events_log.append("close")
            self.closed = True

        async def wait_closed(self) -> None:
            events_log.append("wait_closed")

    live_server = FakeLiveServer()
    monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
    monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", live_server)

    old_mode = mode_specs.ProxyMode.parse("local:!Surge")
    old_inst = mode_servers.LocalRedirectorInstance(old_mode, manager=object())  # type: ignore[arg-type]
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", old_inst)

    runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
    runner._master = object()  # type: ignore[assignment]
    runner._base_mode_obj = mode_specs.ProxyMode.parse("regular@127.0.0.1:8888")
    runner._local_mode_obj = old_mode
    runner.local_capture = True

    async def fake_apply(modes):
        # Emulate mitmproxy Servers.update(): stop old LocalMode instance, then start new one
        local_modes = [m for m in modes if isinstance(m, mode_specs.LocalMode)]
        await old_inst._stop()
        if local_modes:
            new_inst = mode_servers.LocalRedirectorInstance(local_modes[0], manager=object())  # type: ignore[arg-type]
            # Existing live `_server` is reused in-place and updated with new spec
            assert mode_servers.LocalRedirectorInstance._server is live_server
            mode_servers.LocalRedirectorInstance._instance = new_inst
            live_server.set_intercept(local_modes[0].data)
        return True, []

    monkeypatch.setattr(runner, "_apply_modes", fake_apply)

    res = await runner.set_local_capture(True, "Arc, Chrome")
    assert res == {"enabled": True, "app_filter": "Arc, Chrome"}
    assert live_server.closed is False
    assert mode_servers.LocalRedirectorInstance._server is live_server
    assert events_log == ["intercept:Arc,Chrome"]


@pytest.mark.asyncio
async def test_manual_disable_surfaces_redirector_teardown_failure(
    tmp_path, monkeypatch
) -> None:
    """Manual `set_local_capture(False)` must raise instead of silently reporting success if teardown fails."""
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _install_mitmproxy_local_stop_guard

    _install_mitmproxy_local_stop_guard()

    class BrokenServer:
        def __init__(self) -> None:
            self.closed = False

        def set_intercept(self, _spec: str) -> None:
            raise OSError("control channel broken")

        def close(self) -> None:
            self.closed = True

        async def wait_closed(self) -> None:
            return None

    broken = BrokenServer()
    monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
    monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", broken)

    old_mode = mode_specs.ProxyMode.parse("local:!Surge")
    old_inst = mode_servers.LocalRedirectorInstance(old_mode, manager=object())  # type: ignore[arg-type]
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", old_inst)

    runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
    runner._master = object()  # type: ignore[assignment]
    runner._base_mode_obj = mode_specs.ProxyMode.parse("regular@127.0.0.1:8888")
    runner._local_mode_obj = old_mode
    runner.local_capture = True

    async def fake_apply(_modes):
        await old_inst._stop()
        return True, []

    monkeypatch.setattr(runner, "_apply_modes", fake_apply)

    with pytest.raises(RuntimeError, match="set_intercept: control channel broken"):
        await runner.set_local_capture(False)
    # Even when silencing fails, IPC close still ran so the extension tears down via EOF
    assert broken.closed is True
    assert mode_servers.LocalRedirectorInstance._server is None


@pytest.mark.asyncio
async def test_repeated_toggle_without_retaining_old_server_resets_lifecycle_sentinels(
    tmp_path, monkeypatch
) -> None:
    """Dropping old server references (allowing CPython id() reuse) must never skip silencing/closing the new server."""
    import gc
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _MACOS_NOOP_INTERCEPT_SPEC, _install_mitmproxy_local_stop_guard

    _install_mitmproxy_local_stop_guard()

    cycle_log: list[tuple[int, str]] = []
    counter = 0

    class EphemeralServer:
        def __init__(self, idx: int) -> None:
            self.idx = idx

        def set_intercept(self, spec: str) -> None:
            cycle_log.append((self.idx, f"intercept:{spec}"))

        def close(self) -> None:
            cycle_log.append((self.idx, "close"))

        async def wait_closed(self) -> None:
            cycle_log.append((self.idx, "wait_closed"))

    monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
    monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
    monkeypatch.setattr(runner_mod, "_cleanup_own_local_redirector_socket", lambda *a, **k: False)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", None)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", None)

    runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
    runner._master = object()  # type: ignore[assignment]
    runner._base_mode_obj = mode_specs.ProxyMode.parse("regular@127.0.0.1:8888")

    async def fake_apply(modes):
        nonlocal counter
        has_local = any(isinstance(m, mode_specs.LocalMode) for m in modes)
        if has_local and mode_servers.LocalRedirectorInstance._server is None:
            counter += 1
            mode_servers.LocalRedirectorInstance._server = EphemeralServer(counter)
            mode_servers.LocalRedirectorInstance._instance = object()
        elif not has_local:
            mode_servers.LocalRedirectorInstance._instance = None
        return True, []

    monkeypatch.setattr(runner, "_apply_modes", fake_apply)

    for i in (1, 2, 3):
        await runner.set_local_capture(True)
        await runner.set_local_capture(False)
        gc.collect()
        assert (i, f"intercept:{_MACOS_NOOP_INTERCEPT_SPEC}") in cycle_log
        assert (i, "close") in cycle_log
        assert (i, "wait_closed") in cycle_log


@pytest.mark.asyncio
async def test_wait_closed_timeout_preserves_server_handle_for_retry(
    tmp_path, monkeypatch
) -> None:
    """If `wait_closed()` times out on manual disable, `_server` must remain intact so a retry can finish."""
    import asyncio
    from mitmproxy.proxy import mode_servers, mode_specs
    from glass_engine import runner as runner_mod
    from glass_engine.config import EngineConfig
    from glass_engine.runner import EngineRunner, _install_mitmproxy_local_stop_guard

    _install_mitmproxy_local_stop_guard()

    unlinked: list[bool] = []

    class SlowThenFastServer:
        def __init__(self) -> None:
            self.wait_attempts = 0

        def set_intercept(self, _spec: str) -> None:
            pass

        def close(self) -> None:
            pass

        async def wait_closed(self) -> None:
            self.wait_attempts += 1
            if self.wait_attempts == 1:
                raise asyncio.TimeoutError("still draining")

    srv = SlowThenFastServer()
    monkeypatch.setattr("glass_engine.runner.sys.platform", "darwin")
    monkeypatch.setattr(runner_mod, "_MACOS_SILENCE_FLUSH_SECONDS", 0.0)
    monkeypatch.setattr(
        runner_mod,
        "_cleanup_own_local_redirector_socket",
        lambda *a, **k: (unlinked.append(True) or True),
    )
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_server", srv)
    monkeypatch.setattr(mode_servers.LocalRedirectorInstance, "_instance", object())

    runner = EngineRunner(EngineConfig(data_dir=tmp_path / "data", certs_dir=tmp_path / "certs"))
    runner._master = object()  # type: ignore[assignment]
    runner._base_mode_obj = mode_specs.ProxyMode.parse("regular@127.0.0.1:8888")
    runner._local_mode_obj = mode_specs.ProxyMode.parse("local:!Surge")
    runner.local_capture = True

    async def fake_apply(_modes):
        mode_servers.LocalRedirectorInstance._instance = None
        return True, []

    monkeypatch.setattr(runner, "_apply_modes", fake_apply)

    with pytest.raises(RuntimeError, match="wait_closed"):
        await runner.set_local_capture(False)

    # Server handle MUST be preserved and socket MUST NOT be unlinked yet
    assert mode_servers.LocalRedirectorInstance._server is srv
    assert unlinked == []

    # Second disable retries wait_closed(), succeeds, clears _server, and unlinks socket
    res = await runner.set_local_capture(False)
    assert res["enabled"] is False
    assert srv.wait_attempts == 2
    assert mode_servers.LocalRedirectorInstance._server is None
    assert unlinked == [True]

