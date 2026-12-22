"""Managed custom Python decrypt hook plugin slots with subprocess isolation and timeout guardrails."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import signal
import sys
import threading
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from .rewrite_rules import url_matches_rule

HookSide = Literal["both", "request", "response"]
_HOOK_CONCURRENCY_LIMIT = 4
_HOOK_SEMAPHORE = asyncio.Semaphore(_HOOK_CONCURRENCY_LIMIT)
_MAX_WORKER_STDOUT_BYTES = 4 * 1024 * 1024  # 4 MiB hard IPC stdout cap
_MAX_WORKER_STDERR_BYTES = 64 * 1024        # 64 KiB hard IPC stderr cap

BUILTIN_HOOK_TEMPLATES: list[dict[str, str]] = [
    {
        "id": "aes-cbc-json",
        "name": "AES-CBC (PKCS7) JSON Field Decrypt",
        "description": "Decrypts a Base64-encoded AES-CBC ciphertext stored inside a JSON envelope field (e.g. {\"data\": \"...\"}).",
        "code": '''import base64
import json
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

KEY = b"0123456789abcdef"  # 16 / 24 / 32 bytes
IV  = b"abcdef0123456789"  # 16 bytes

def decrypt(ctx):
    payload = json.loads(ctx["body_text"])
    cipher_b64 = payload.get("data")
    if not cipher_b64:
        return None
    raw = base64.b64decode(cipher_b64)
    cipher = Cipher(algorithms.AES(KEY), modes.CBC(IV))
    decryptor = cipher.decryptor()
    padded = decryptor.update(raw) + decryptor.finalize()
    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return json.loads(plaintext.decode("utf-8"))
''',
    },
    {
        "id": "aes-gcm-raw",
        "name": "AES-GCM Authenticated Decrypt",
        "description": "Decrypts Base64/binary payload formatted as [12-byte nonce][ciphertext + 16-byte tag].",
        "code": '''import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY = b"0123456789abcdef0123456789abcdef"  # 32-byte AES-256 key

def decrypt(ctx):
    raw = ctx["body_bytes"]
    # Auto-detect Base64 wrapper if body is ASCII text
    try:
        raw = base64.b64decode(ctx["body_text"].strip(), validate=True)
    except Exception:
        pass
    if len(raw) < 28:
        return None
    nonce, ct = raw[:12], raw[12:]
    return AESGCM(KEY).decrypt(nonce, ct, None).decode("utf-8")
''',
    },
    {
        "id": "b64-gzip-xor",
        "name": "Base64 + Gzip / XOR Unwrap",
        "description": "Unwraps custom Base64 + Gzip (or simple XOR) encoded request/response envelopes.",
        "code": '''import base64
import gzip
import json

def decrypt(ctx):
    text = ctx["body_text"].strip()
    if not text:
        return None
    raw = base64.b64decode(text)
    if raw[:2] == b"\\x1f\\x8b":
        raw = gzip.decompress(raw)
    return json.loads(raw.decode("utf-8"))
''',
    },
]


@dataclass(slots=True)
class DecryptHook:
    id: str
    name: str
    url_pattern: str
    code: str
    enabled: bool = True
    is_regex: bool = False
    side: HookSide = "both"
    timeout_ms: int = 2000

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "url_pattern": self.url_pattern,
            "code": self.code,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
            "side": self.side,
            "timeout_ms": self.timeout_ms,
        }

    @classmethod
    def from_dict(cls, raw: Any, *, strict: bool = False) -> DecryptHook | None:
        if not isinstance(raw, dict):
            return None
        pat = str(raw.get("url_pattern", "")).strip()
        if not pat:
            if strict:
                raise ValueError("Decrypt hook url_pattern cannot be empty (use '*' explicitly to match all URLs)")
            pat = "*"
        code = str(raw.get("code", ""))
        if not code.strip():
            if strict:
                raise ValueError("Decrypt hook script code cannot be empty")
            return None
        is_regex = bool(raw.get("is_regex", False))
        if strict and is_regex:
            try:
                re.compile(pat)
            except re.error as exc:
                raise ValueError(f"Invalid decrypt hook regex '{pat}': {exc}") from exc
        side_raw = str(raw.get("side", "both")).lower()
        side: HookSide = side_raw if side_raw in ("both", "request", "response") else "both"  # type: ignore[assignment]
        timeout_ms = int(raw.get("timeout_ms", 2000))
        timeout_ms = max(200, min(timeout_ms, 5000))
        return cls(
            id=str(raw.get("id") or f"hook-{uuid.uuid4().hex[:10]}"),
            name=str(raw.get("name") or pat).strip() or pat,
            url_pattern=pat,
            code=code,
            enabled=bool(raw.get("enabled", True)),
            is_regex=is_regex,
            side=side,
            timeout_ms=timeout_ms,
        )


class DecryptHookStore:
    """Persists custom Python decrypt hooks and executes them safely in isolated subprocesses."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._enabled: bool = True
        self._hooks: list[DecryptHook] = []
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
        except Exception:  # noqa: BLE001
            return
        if not isinstance(data, dict):
            return
        self._enabled = bool(data.get("enabled", True))
        self._hooks = [h for item in data.get("hooks", []) if (h := DecryptHook.from_dict(item)) is not None]

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "enabled": self._enabled,
            "hooks": [h.to_dict() for h in self._hooks],
        }
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
        os.replace(tmp, self._path)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "hooks": [h.to_dict() for h in self._hooks],
                "templates": BUILTIN_HOOK_TEMPLATES,
            }

    def _parse_hooks(self, hooks: list[Any]) -> list[DecryptHook]:
        parsed: list[DecryptHook] = []
        for idx, item in enumerate(hooks):
            h = DecryptHook.from_dict(item, strict=True)
            if h is None:
                raise ValueError(f"Decrypt hook #{idx + 1} is invalid")
            parsed.append(h)
        return parsed

    def validate_replace(self, *, enabled: bool, hooks: list[Any]) -> None:
        self._parse_hooks(hooks)

    def replace(self, *, enabled: bool, hooks: list[Any]) -> dict[str, Any]:
        parsed = self._parse_hooks(hooks)
        with self._lock:
            self._enabled = bool(enabled)
            self._hooks = parsed
            self._save_locked()
            return self.snapshot()

    def get_hook(self, hook_id: str) -> DecryptHook | None:
        with self._lock:
            for h in self._hooks:
                if h.id == hook_id:
                    return h
            return None

    def find_matching_hook(
        self,
        *,
        side: str,
        method: str,
        url: str,
        host: str,
        path: str,
    ) -> DecryptHook | None:
        with self._lock:
            if not self._enabled:
                return None
            for h in self._hooks:
                if not h.enabled:
                    continue
                if h.side != "both" and h.side != side:
                    continue
                if url_matches_rule(
                    pattern=h.url_pattern,
                    is_regex=h.is_regex,
                    methods=[],
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return h
            return None

    @staticmethod
    def _build_worker_env() -> dict[str, str]:
        """Build a minimal environment for hook workers without exposing parent secrets/tokens."""
        env: dict[str, str] = {
            "PYTHONUTF8": "1",
            "PYTHONIOENCODING": "utf-8",
            "PYTHONDONTWRITEBYTECODE": "1",
        }
        for key in ("PATH", "PYTHONPATH", "SYSTEMROOT", "WINDIR", "COMSPEC", "TMPDIR", "TEMP", "TMP"):
            val = os.environ.get(key)
            if val is not None:
                env[key] = val
        return env

    @staticmethod
    async def _read_bounded(stream: asyncio.StreamReader | None, max_bytes: int) -> tuple[bytes, bool]:
        if stream is None:
            return b"", False
        chunks: list[bytes] = []
        total = 0
        exceeded = False
        while True:
            chunk = await stream.read(65536)
            if not chunk:
                break
            if total + len(chunk) > max_bytes:
                keep = max_bytes - total
                if keep > 0:
                    chunks.append(chunk[:keep])
                    total += keep
                exceeded = True
                break
            chunks.append(chunk)
            total += len(chunk)
        return b"".join(chunks), exceeded

    @staticmethod
    async def _terminate_proc_tree(proc: asyncio.subprocess.Process) -> None:
        # On POSIX with `start_new_session=True`, ALWAYS signal the whole process group even if the
        # main worker process already exited, so any descendant still holding IPC pipes open is killed.
        try:
            if os.name == "posix" and proc.pid:
                os.killpg(proc.pid, signal.SIGKILL)
            elif proc.returncode is None:
                proc.kill()
        except ProcessLookupError:
            pass
        except Exception:  # noqa: BLE001
            if proc.returncode is None:
                try:
                    proc.kill()
                except Exception:  # noqa: BLE001
                    pass
        if proc.returncode is None:
            try:
                await proc.wait()
            except Exception:  # noqa: BLE001
                pass

    @staticmethod
    async def run_code(
        *,
        code: str,
        ctx_payload: dict[str, Any],
        timeout_ms: int = 2000,
    ) -> dict[str, Any]:
        """Run `code` in a fresh isolated Python worker subprocess with hard timeout and bounded IPC."""
        timeout_s = max(0.2, min(timeout_ms / 1000.0, 5.0))
        input_bytes = json.dumps({"code": code, "ctx": ctx_payload}, ensure_ascii=False).encode("utf-8")

        async with _HOOK_SEMAPHORE:
            popen_kwargs: dict[str, Any] = {
                "stdin": asyncio.subprocess.PIPE,
                "stdout": asyncio.subprocess.PIPE,
                "stderr": asyncio.subprocess.PIPE,
                "env": DecryptHookStore._build_worker_env(),
            }
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True
            elif os.name == "nt":
                popen_kwargs["creationflags"] = 0x08000000  # CREATE_NO_WINDOW

            if getattr(sys, "frozen", False):
                worker_cmd = [sys.executable, "--hook-worker"]
            else:
                worker_cmd = [sys.executable, "-m", "glass_engine.hook_worker"]

            proc = await asyncio.create_subprocess_exec(
                *worker_cmd,
                **popen_kwargs,
            )
            timed_out = False
            stdout_exceeded = False

            async def _communicate_bounded() -> tuple[bytes, bytes, bool]:
                async def _write_stdin() -> None:
                    if proc.stdin is None:
                        return
                    try:
                        proc.stdin.write(input_bytes)
                        await proc.stdin.drain()
                    except (BrokenPipeError, ConnectionResetError):
                        pass
                    finally:
                        try:
                            proc.stdin.close()
                        except Exception:  # noqa: BLE001
                            pass

                _, (out_b, out_over), (err_b, _err_over) = await asyncio.gather(
                    _write_stdin(),
                    DecryptHookStore._read_bounded(proc.stdout, _MAX_WORKER_STDOUT_BYTES),
                    DecryptHookStore._read_bounded(proc.stderr, _MAX_WORKER_STDERR_BYTES),
                )
                if out_over:
                    return out_b, err_b, True
                await proc.wait()
                return out_b, err_b, False

            try:
                stdout, stderr, stdout_exceeded = await asyncio.wait_for(_communicate_bounded(), timeout=timeout_s)
                if stdout_exceeded:
                    await DecryptHookStore._terminate_proc_tree(proc)
            except asyncio.TimeoutError:
                timed_out = True
                stdout, stderr = b"", b""
                await DecryptHookStore._terminate_proc_tree(proc)
            except BaseException:
                await DecryptHookStore._terminate_proc_tree(proc)
                raise

        if timed_out:
            return {
                "ok": False,
                "matched": True,
                "format": "text",
                "output": "",
                "logs": "",
                "error": f"Hook execution timed out after {int(timeout_s * 1000)} ms (process terminated).",
                "duration_ms": int(timeout_s * 1000),
            }

        if stdout_exceeded:
            return {
                "ok": False,
                "matched": True,
                "format": "text",
                "output": "",
                "logs": "",
                "error": f"Hook worker output exceeded {_MAX_WORKER_STDOUT_BYTES // (1024 * 1024)} MiB IPC limit.",
                "duration_ms": 0,
            }

        if not stdout:
            err_text = stderr.decode("utf-8", errors="replace").strip() or f"Hook worker exited with code {proc.returncode}"
            return {
                "ok": False,
                "matched": False,
                "format": "text",
                "output": "",
                "logs": "",
                "error": err_text,
                "duration_ms": 0,
            }

        try:
            return json.loads(stdout.decode("utf-8", errors="replace"))
        except json.JSONDecodeError as exc:
            return {
                "ok": False,
                "matched": False,
                "format": "text",
                "output": "",
                "logs": "",
                "error": f"Invalid hook worker response: {exc}",
                "duration_ms": 0,
            }

    async def execute_for_body(
        self,
        *,
        hook: DecryptHook,
        side: str,
        method: str,
        url: str,
        host: str,
        path: str,
        status_code: int | None,
        content_type: str | None,
        headers_list: list[list[str]],
        body_bytes: bytes,
    ) -> dict[str, Any]:
        ctx_payload = {
            "side": side,
            "method": method,
            "url": url,
            "host": host,
            "path": path,
            "status_code": status_code,
            "content_type": content_type,
            "headers_list": headers_list,
            "body_base64": base64.b64encode(body_bytes).decode("ascii"),
        }
        res = await self.run_code(code=hook.code, ctx_payload=ctx_payload, timeout_ms=hook.timeout_ms)
        return {
            **res,
            "hook_id": hook.id,
            "hook_name": hook.name,
        }
