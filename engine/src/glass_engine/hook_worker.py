"""Isolated subprocess worker executing user-defined Python decrypt(ctx) hook scripts."""

from __future__ import annotations

import base64
import builtins
import io
import json
import sys
import time
import traceback
from contextlib import redirect_stdout
from typing import Any

# Pure computation, encoding, and cryptography modules safe for decrypt hook execution
ALLOWED_TOP_LEVEL_MODULES = frozenset({
    "abc",
    "array",
    "base64",
    "binascii",
    "bisect",
    "bz2",
    "codecs",
    "collections",
    "copy",
    "cryptography",
    "dataclasses",
    "datetime",
    "decimal",
    "encodings",
    "enum",
    "fractions",
    "functools",
    "gzip",
    "hashlib",
    "heapq",
    "hmac",
    "io",
    "itertools",
    "json",
    "lzma",
    "math",
    "numbers",
    "operator",
    "re",
    "string",
    "struct",
    "time",
    "typing",
    "urllib",
    "zlib",
})

_SAFE_BUILTIN_NAMES = (
    "abs",
    "all",
    "any",
    "ascii",
    "bin",
    "bool",
    "bytearray",
    "bytes",
    "callable",
    "chr",
    "complex",
    "dict",
    "divmod",
    "enumerate",
    "filter",
    "float",
    "format",
    "frozenset",
    "getattr",
    "hasattr",
    "hash",
    "hex",
    "id",
    "int",
    "isinstance",
    "issubclass",
    "iter",
    "len",
    "list",
    "map",
    "max",
    "memoryview",
    "min",
    "next",
    "object",
    "oct",
    "ord",
    "pow",
    "print",
    "range",
    "repr",
    "reversed",
    "round",
    "set",
    "slice",
    "sorted",
    "str",
    "sum",
    "tuple",
    "type",
    "zip",
    "Exception",
    "ValueError",
    "TypeError",
    "KeyError",
    "IndexError",
    "RuntimeError",
    "AssertionError",
    "AttributeError",
    "ZeroDivisionError",
    "UnicodeDecodeError",
    "UnicodeEncodeError",
)


def _guarded_import(
    name: str,
    globals_: dict[str, Any] | None = None,
    locals_: dict[str, Any] | None = None,
    fromlist: tuple[str, ...] = (),
    level: int = 0,
) -> Any:
    if level != 0:
        raise ImportError("Relative imports are not allowed in decrypt hooks")
    top = name.split(".", 1)[0]
    if top == "urllib" and name not in ("urllib", "urllib.parse"):
        raise ImportError(f"Module '{name}' is restricted in decrypt hooks (only urllib.parse is allowed)")
    if top not in ALLOWED_TOP_LEVEL_MODULES:
        raise ImportError(
            f"Module '{name}' is blocked in decrypt hook sandbox. "
            f"Allowed modules include json, base64, hashlib, hmac, zlib, gzip, struct, cryptography, etc."
        )
    return builtins.__import__(name, globals_, locals_, fromlist, level)


def _build_safe_builtins() -> dict[str, Any]:
    safe: dict[str, Any] = {}
    for name in _SAFE_BUILTIN_NAMES:
        safe[name] = getattr(builtins, name)
    safe["__import__"] = _guarded_import
    return safe


_MAX_LOG_CHARS = 16_384
_MAX_ERROR_CHARS = 16_384


def _bounded_traceback() -> str:
    tb = traceback.format_exc()
    if len(tb) > _MAX_ERROR_CHARS:
        return tb[:_MAX_ERROR_CHARS] + "\n... [traceback truncated]"
    return tb


class _BoundedLogBuffer(io.TextIOBase):
    """Captures up to `_MAX_LOG_CHARS` of stdout without unbounded memory growth."""

    def __init__(self, max_chars: int = _MAX_LOG_CHARS) -> None:
        self._max = max_chars
        self._parts: list[str] = []
        self._len = 0
        self._truncated = False

    def write(self, s: str) -> int:
        if not s:
            return 0
        if self._len < self._max:
            remaining = self._max - self._len
            chunk = s[:remaining]
            self._parts.append(chunk)
            self._len += len(chunk)
            if len(s) > remaining:
                self._truncated = True
        else:
            self._truncated = True
        return len(s)

    def getvalue(self) -> str:
        text = "".join(self._parts)
        return text + ("\n... [logs truncated]" if self._truncated else "")


def _run_payload(payload: dict[str, Any]) -> dict[str, Any]:
    t0 = time.monotonic()
    code = str(payload.get("code") or "")
    raw_ctx = payload.get("ctx") or {}
    body_b64 = raw_ctx.get("body_base64") or ""
    body_bytes = base64.b64decode(body_b64) if body_b64 else b""
    body_text = body_bytes.decode("utf-8", errors="replace")

    headers_list = raw_ctx.get("headers_list") or []
    headers_map: dict[str, str] = {}
    for pair in headers_list:
        if isinstance(pair, (list, tuple)) and len(pair) >= 2:
            headers_map[str(pair[0]).lower()] = str(pair[1])

    ctx = {
        "side": raw_ctx.get("side", "response"),
        "method": raw_ctx.get("method", "GET"),
        "url": raw_ctx.get("url", ""),
        "host": raw_ctx.get("host", ""),
        "path": raw_ctx.get("path", "/"),
        "status_code": raw_ctx.get("status_code"),
        "content_type": raw_ctx.get("content_type"),
        "headers": headers_map,
        "headers_list": headers_list,
        "body_bytes": body_bytes,
        "body_text": body_text,
    }

    stdout_buf = _BoundedLogBuffer()
    exec_globals: dict[str, Any] = {
        "__builtins__": _build_safe_builtins(),
        "__name__": "glass_hook",
    }

    try:
        with redirect_stdout(stdout_buf):
            compiled = compile(code, "<glass_decrypt_hook>", "exec")
            exec(compiled, exec_globals, exec_globals)  # noqa: S102
            fn = exec_globals.get("decrypt")
            if not callable(fn):
                raise RuntimeError("Hook script must define a callable function: def decrypt(ctx): ...")
            result = fn(ctx)
    except Exception:  # noqa: BLE001
        return {
            "ok": False,
            "matched": True,
            "format": "text",
            "output": "",
            "logs": stdout_buf.getvalue(),
            "error": _bounded_traceback(),
            "duration_ms": max(0, int((time.monotonic() - t0) * 1000)),
        }

    logs = stdout_buf.getvalue()
    duration_ms = max(0, int((time.monotonic() - t0) * 1000))

    if result is None:
        return {
            "ok": True,
            "matched": False,
            "format": "text",
            "output": "",
            "logs": logs,
            "error": None,
            "duration_ms": duration_ms,
        }

    if isinstance(result, (dict, list)):
        out_str = json.dumps(result, indent=2, ensure_ascii=False)
        fmt = "json"
    elif isinstance(result, (bytes, bytearray)):
        raw_out = bytes(result)
        if b"\x00" in raw_out:
            out_str = raw_out.hex()
            fmt = "hex"
        else:
            try:
                out_str = raw_out.decode("utf-8", errors="strict")
                try:
                    parsed = json.loads(out_str)
                    out_str = json.dumps(parsed, indent=2, ensure_ascii=False)
                    fmt = "json"
                except Exception:  # noqa: BLE001
                    fmt = "text"
            except UnicodeDecodeError:
                out_str = raw_out.hex()
                fmt = "hex"
    else:
        out_str = str(result)
        try:
            parsed = json.loads(out_str)
            out_str = json.dumps(parsed, indent=2, ensure_ascii=False)
            fmt = "json"
        except Exception:  # noqa: BLE001
            fmt = "text"

    # Cap output at 2 MiB
    if len(out_str) > 2 * 1024 * 1024:
        out_str = out_str[: 2 * 1024 * 1024] + "\n... [output truncated at 2 MiB]"

    return {
        "ok": True,
        "matched": True,
        "format": fmt,
        "output": out_str,
        "logs": logs,
        "error": None,
        "duration_ms": duration_ms,
    }


def main() -> None:
    for stream in (sys.stdin, sys.stdout):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            try:
                reconfigure(encoding="utf-8", errors="replace")
            except Exception:  # noqa: BLE001
                pass
    raw = sys.stdin.read()
    try:
        payload = json.loads(raw)
        res = _run_payload(payload)
    except Exception:  # noqa: BLE001
        res = {
            "ok": False,
            "matched": False,
            "format": "text",
            "output": "",
            "logs": "",
            "error": _bounded_traceback(),
            "duration_ms": 0,
        }
    sys.stdout.write(json.dumps(res, ensure_ascii=False))
    sys.stdout.flush()


if __name__ == "__main__":
    main()
