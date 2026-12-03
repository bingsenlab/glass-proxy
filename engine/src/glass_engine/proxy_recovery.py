"""Emergency OS system-proxy restoration when the parent Rust shell crashes (e.g. SIGKILL/OOM).

Reads the exact `proxy_guard_state.json` written atomically by Rust's ProxyGuard and restores
macOS (`networksetup`) or Windows (`winreg` + WinInet refresh) settings before the sidecar exits.
"""

from __future__ import annotations

import contextlib
import json
import logging
import os
import subprocess
import sys
from pathlib import Path
from typing import Any, Iterator

logger = logging.getLogger("glass_engine.recovery")

_MACOS_SOFT_ERROR_NEEDLES = (
    "authorizationcreate() failed",
    "** error:",
    "is not a recognized network service",
    "you need to be an administrator",
    "permission denied",
    "not authorized",
)


def _is_pid_alive(pid: int) -> bool:
    if pid <= 0:
        return False
    if os.name == "posix":
        try:
            os.kill(pid, 0)
            return True
        except ProcessLookupError:
            return False
        except PermissionError:
            return True
    if sys.platform == "win32":
        try:
            import ctypes

            kernel32 = ctypes.windll.kernel32
            PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
            STILL_ACTIVE = 259
            handle = kernel32.OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, False, int(pid))
            if not handle:
                return False
            try:
                exit_code = ctypes.c_ulong(0)
                ok = kernel32.GetExitCodeProcess(handle, ctypes.byref(exit_code))
                return bool(ok) and exit_code.value == STILL_ACTIVE
            finally:
                kernel32.CloseHandle(handle)
        except Exception:  # noqa: BLE001
            return False
    return False


@contextlib.contextmanager
def _acquire_state_file_lock(state_path: Path) -> Iterator[None]:
    """Acquire the exact `<state_path>.lock` cross-process exclusive lock shared with Rust ProxyGuard."""
    lock_path = Path(f"{state_path}.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    fh = lock_path.open("a+b")
    try:
        if os.name == "posix":
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)
        elif sys.platform == "win32":
            import ctypes
            import msvcrt

            class _Overlapped(ctypes.Structure):
                _fields_ = [
                    ("Internal", ctypes.c_void_p),
                    ("InternalHigh", ctypes.c_void_p),
                    ("Offset", ctypes.c_uint32),
                    ("OffsetHigh", ctypes.c_uint32),
                    ("hEvent", ctypes.c_void_p),
                ]

            kernel32 = ctypes.windll.kernel32
            handle = msvcrt.get_osfhandle(fh.fileno())
            overlapped = _Overlapped()
            LOCKFILE_EXCLUSIVE_LOCK = 0x00000002
            ok = kernel32.LockFileEx(
                ctypes.c_void_p(handle),
                LOCKFILE_EXCLUSIVE_LOCK,
                0,
                0xFFFFFFFF,
                0xFFFFFFFF,
                ctypes.byref(overlapped),
            )
            if not ok:
                raise OSError("Failed to lock proxy_guard_state lock file")
            try:
                yield
            finally:
                kernel32.UnlockFileEx(
                    ctypes.c_void_p(handle),
                    0,
                    0xFFFFFFFF,
                    0xFFFFFFFF,
                    ctypes.byref(overlapped),
                )
        else:
            yield
    finally:
        fh.close()


def restore_system_proxy_if_dirty(
    state_path: Path | None,
    *,
    expected_owner_pid: int | None = None,
) -> bool:
    """Restore OS proxy from `proxy_guard_state.json` if `active == True`.

    Holds the shared cross-process lock across reading, verifying ownership, restoring
    OS settings, and deleting the journal. When `expected_owner_pid` is provided, ONLY
    restores a snapshot belonging to that exact parent PID so a stale sidecar can never
    overwrite or delete a newer GlassProxy instance's active proxy snapshot.
    """
    if state_path is None:
        return False

    try:
        lock_ctx = _acquire_state_file_lock(state_path)
    except OSError as exc:
        logger.warning("Failed to acquire proxy recovery lock: %s", exc)
        return False

    with lock_ctx:
        if not state_path.exists():
            return False

        try:
            raw = state_path.read_text(encoding="utf-8").strip()
            if not raw:
                return False
            data = json.loads(raw)
        except Exception as exc:  # noqa: BLE001
            logger.warning("Failed to parse proxy_guard_state.json during emergency recovery: %s", exc)
            return False

        if not isinstance(data, dict) or not data.get("active"):
            return False

        owner_pid = data.get("ownerPid")
        if expected_owner_pid is not None:
            if not isinstance(owner_pid, int) or isinstance(owner_pid, bool) or owner_pid != expected_owner_pid:
                logger.info(
                    "Skipping emergency proxy recovery: state file ownerPid=%s does not match expected parent PID %s",
                    owner_pid,
                    expected_owner_pid,
                )
                return False
        elif isinstance(owner_pid, int) and not isinstance(owner_pid, bool) and _is_pid_alive(owner_pid):
            logger.info("Skipping emergency proxy recovery: owner PID %s is still alive", owner_pid)
            return False

        backup = data.get("backup")
        if not isinstance(backup, dict):
            return False

        platform = backup.get("platform")
        restored = False
        if platform == "macos" and sys.platform == "darwin":
            restored = _restore_macos(backup)
        elif platform == "windows" and sys.platform == "win32":
            restored = _restore_windows(backup)

        if restored:
            try:
                state_path.unlink(missing_ok=True)
            except OSError:
                pass
        return restored


def _run_networksetup(args: list[str]) -> bool:
    try:
        res = subprocess.run(
            ["/usr/sbin/networksetup", *args],
            cwd="/tmp",
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=5.0,
            check=False,
        )
        if res.returncode != 0:
            return False
        combined = (
            res.stdout.decode("utf-8", errors="replace") + "\n" + res.stderr.decode("utf-8", errors="replace")
        ).lower()
        if any(needle in combined for needle in _MACOS_SOFT_ERROR_NEEDLES):
            logger.warning("Emergency networksetup %s soft-failed: %s", args, combined.strip())
            return False
        return True
    except Exception as exc:  # noqa: BLE001
        logger.warning("Emergency networksetup %s failed: %s", args, exc)
        return False


def _restore_macos(backup: dict[str, Any]) -> bool:
    services = backup.get("services")
    if not isinstance(services, list):
        return False

    all_ok = True
    for svc in services:
        if not isinstance(svc, dict):
            continue
        name = str(svc.get("serviceName", "")).strip()
        if not name:
            continue

        http_ep = svc.get("http") or {}
        want_http_on = bool(http_ep.get("enabled") and http_ep.get("server") and http_ep.get("port"))
        if want_http_on:
            all_ok &= _run_networksetup(
                ["-setwebproxy", name, str(http_ep["server"]), str(int(http_ep["port"]))]
            )
            all_ok &= _run_networksetup(["-setwebproxystate", name, "on"])
        else:
            # Best-effort pre-disable so a mid-exit interruption never leaves GlassProxy enabled;
            # final success is determined by endpoint restoration + trailing `off`.
            if not _run_networksetup(["-setwebproxystate", name, "off"]):
                logger.warning("Pre-disable HTTP proxy state failed for %s; continuing restore", name)
            if http_ep.get("server") and http_ep.get("port"):
                all_ok &= _run_networksetup(
                    ["-setwebproxy", name, str(http_ep["server"]), str(int(http_ep["port"]))]
                )
            else:
                all_ok &= _run_networksetup(["-setwebproxy", name, "", "0"])
            all_ok &= _run_networksetup(["-setwebproxystate", name, "off"])

        https_ep = svc.get("https") or {}
        want_https_on = bool(https_ep.get("enabled") and https_ep.get("server") and https_ep.get("port"))
        if want_https_on:
            all_ok &= _run_networksetup(
                ["-setsecurewebproxy", name, str(https_ep["server"]), str(int(https_ep["port"]))]
            )
            all_ok &= _run_networksetup(["-setsecurewebproxystate", name, "on"])
        else:
            if not _run_networksetup(["-setsecurewebproxystate", name, "off"]):
                logger.warning("Pre-disable HTTPS proxy state failed for %s; continuing restore", name)
            if https_ep.get("server") and https_ep.get("port"):
                all_ok &= _run_networksetup(
                    ["-setsecurewebproxy", name, str(https_ep["server"]), str(int(https_ep["port"]))]
                )
            else:
                all_ok &= _run_networksetup(["-setsecurewebproxy", name, "", "0"])
            all_ok &= _run_networksetup(["-setsecurewebproxystate", name, "off"])

        bypass = svc.get("bypassDomains")
        if isinstance(bypass, list) and bypass:
            all_ok &= _run_networksetup(["-setproxybypassdomains", name, *[str(d) for d in bypass]])
        else:
            all_ok &= _run_networksetup(["-setproxybypassdomains", name, "Empty"])

    return all_ok


def _restore_windows(backup: dict[str, Any]) -> bool:
    try:
        import ctypes
        import winreg

        path = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, path, 0, winreg.KEY_SET_VALUE) as key:
            proxy_enable = backup.get("proxyEnable")
            if proxy_enable is not None:
                winreg.SetValueEx(key, "ProxyEnable", 0, winreg.REG_DWORD, int(proxy_enable))
            else:
                try:
                    winreg.DeleteValue(key, "ProxyEnable")
                except FileNotFoundError:
                    pass

            # Do not touch AutoConfigURL since GlassProxy never modifies PAC configuration.
            for reg_name, field in (
                ("ProxyServer", "proxyServer"),
                ("ProxyOverride", "proxyOverride"),
            ):
                val = backup.get(field)
                if val is not None:
                    winreg.SetValueEx(key, reg_name, 0, winreg.REG_SZ, str(val))
                else:
                    try:
                        winreg.DeleteValue(key, reg_name)
                    except FileNotFoundError:
                        pass

        wininet = ctypes.windll.wininet
        ok1 = wininet.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        ok2 = wininet.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
        return bool(ok1) and bool(ok2)
    except Exception as exc:  # noqa: BLE001
        logger.warning("Emergency Windows proxy restore failed: %s", exc)
        return False
