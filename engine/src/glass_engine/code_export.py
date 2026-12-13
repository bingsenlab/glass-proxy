"""Multi-language HTTP request code snippet exporter (cURL, fetch, axios, Python, Dart Dio, Go, HTTPie)."""

from __future__ import annotations

import base64
import json
import shlex
from typing import Any

from .redaction import is_binary_for_redaction, redact_body_text, redact_header_value, redact_url
from .storage.reader import StorageReader

SUPPORTED_CODE_LANGUAGES = (
    "curl",
    "fetch",
    "axios",
    "python_requests",
    "dart_dio",
    "go_http",
    "httpie",
)

_SKIP_HEADERS = frozenset(
    {
        "host",
        "content-length",
        "content-encoding",
        "transfer-encoding",
        "proxy-authorization",
        "proxy-authenticate",
        ":authority",
        ":method",
        ":path",
        ":scheme",
    }
)


def _filtered_headers(raw_headers: list[list[str]]) -> list[tuple[str, str]]:
    out: list[tuple[str, str]] = []
    for pair in raw_headers:
        if len(pair) < 2:
            continue
        k, v = str(pair[0]), str(pair[1])
        if k.lower() in _SKIP_HEADERS:
            continue
        out.append((k, v))
    return out


def _headers_dict(headers: list[tuple[str, str]]) -> dict[str, str]:
    d: dict[str, str] = {}
    for k, v in headers:
        if k in d:
            d[k] = f"{d[k]}, {v}"
        else:
            d[k] = v
    return d


def _try_parse_json(data: bytes, content_type: str | None) -> Any | None:
    ct = (content_type or "").lower()
    if "json" not in ct:
        stripped = data.lstrip()
        if not stripped.startswith((b"{", b"[")):
            return None
    try:
        return json.loads(data.decode("utf-8"))
    except Exception:  # noqa: BLE001
        return None


def _export_fetch(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, ct: str | None) -> str:
    hdrs = _headers_dict(headers)
    opts: list[str] = [f"  method: {json.dumps(method)},"]
    if hdrs:
        hdr_json = json.dumps(hdrs, indent=4, ensure_ascii=False).replace("\n", "\n  ")
        opts.append(f"  headers: {hdr_json},")
    if body:
        if is_binary:
            b64 = base64.b64encode(body).decode("ascii")
            opts.append(f"  body: Uint8Array.from(atob({json.dumps(b64)}), (c) => c.charCodeAt(0)),")
        else:
            parsed = _try_parse_json(body, ct)
            if parsed is not None:
                body_json = json.dumps(parsed, indent=4, ensure_ascii=False).replace("\n", "\n  ")
                opts.append(f"  body: JSON.stringify({body_json}),")
            else:
                opts.append(f"  body: {json.dumps(body.decode('utf-8', errors='replace'), ensure_ascii=False)},")
    joined = "\n".join(opts)
    return f"const response = await fetch({json.dumps(url)}, {{\n{joined}\n}});\nconst data = await response.text();\nconsole.log(response.status, data);"


def _export_axios(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, ct: str | None) -> str:
    hdrs = _headers_dict(headers)
    opts: list[str] = [
        f"  method: {json.dumps(method.lower())},",
        f"  url: {json.dumps(url)},",
    ]
    if hdrs:
        hdr_json = json.dumps(hdrs, indent=4, ensure_ascii=False).replace("\n", "\n  ")
        opts.append(f"  headers: {hdr_json},")
    if body:
        if is_binary:
            b64 = base64.b64encode(body).decode("ascii")
            opts.append(f"  data: Buffer.from({json.dumps(b64)}, 'base64'),")
        else:
            parsed = _try_parse_json(body, ct)
            if parsed is not None:
                body_json = json.dumps(parsed, indent=4, ensure_ascii=False).replace("\n", "\n  ")
                opts.append(f"  data: {body_json},")
            else:
                opts.append(f"  data: {json.dumps(body.decode('utf-8', errors='replace'), ensure_ascii=False)},")
    joined = "\n".join(opts)
    return f"import axios from 'axios';\n\nconst response = await axios({{\n{joined}\n}});\nconsole.log(response.status, response.data);"


def _export_python_requests(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, ct: str | None) -> str:
    hdrs = _headers_dict(headers)
    lines: list[str] = ["import requests"]
    if body and is_binary:
        lines.append("import base64")
    lines.append("")
    lines.append(f"url = {url!r}")
    if hdrs:
        lines.append(f"headers = {json.dumps(hdrs, indent=4, ensure_ascii=False)}")
    call_args = [f"{method!r}", "url"]
    if hdrs:
        call_args.append("headers=headers")
    if body:
        if is_binary:
            b64 = base64.b64encode(body).decode("ascii")
            lines.append(f"payload = base64.b64decode({b64!r})")
            call_args.append("data=payload")
        else:
            parsed = _try_parse_json(body, ct)
            if parsed is not None:
                lines.append(f"payload = {repr(parsed)}")
                call_args.append("json=payload")
            else:
                text = body.decode("utf-8", errors="replace")
                lines.append(f"payload = {text!r}")
                call_args.append("data=payload.encode('utf-8')")
    lines.append(f"response = requests.request({', '.join(call_args)}, timeout=30)")
    lines.append("print(response.status_code, response.text)")
    return "\n".join(lines)


def _dart_escape(s: str) -> str:
    return json.dumps(s, ensure_ascii=False).replace("$", r"\$")


def _export_dart_dio(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, ct: str | None) -> str:
    hdrs = _headers_dict(headers)
    lines: list[str] = ["import 'package:dio/dio.dart';"]
    if body and is_binary:
        lines.append("import 'dart:convert';")
    lines.append("")
    lines.append("final dio = Dio();")
    lines.append("final response = await dio.request(")
    lines.append(f"  {_dart_escape(url)},")
    lines.append("  options: Options(")
    lines.append(f"    method: {_dart_escape(method)},")
    if hdrs:
        lines.append("    headers: {")
        for k, v in hdrs.items():
            lines.append(f"      {_dart_escape(k)}: {_dart_escape(v)},")
        lines.append("    },")
    lines.append("  ),")
    if body:
        if is_binary:
            b64 = base64.b64encode(body).decode("ascii")
            lines.append(f"  data: base64Decode({_dart_escape(b64)}),")
        else:
            text = body.decode("utf-8", errors="replace")
            lines.append(f"  data: {_dart_escape(text)},")
    lines.append(");")
    lines.append("print('${response.statusCode} ${response.data}');")
    return "\n".join(lines)


def _export_go_http(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, _ct: str | None) -> str:
    imports = ['"fmt"', '"io"', '"net/http"']
    body_setup = "var body io.Reader = nil"
    if body:
        if is_binary:
            imports.extend(['"bytes"', '"encoding/base64"'])
            b64 = base64.b64encode(body).decode("ascii")
            body_setup = f'raw, _ := base64.StdEncoding.DecodeString({json.dumps(b64)})\n\tbody := bytes.NewReader(raw)'
        else:
            imports.append('"strings"')
            text = body.decode("utf-8", errors="replace")
            body_setup = f"body := strings.NewReader({json.dumps(text, ensure_ascii=False)})"
    imports_sorted = "\n".join(f"\t{imp}" for imp in sorted(imports))
    hdr_lines = "\n".join(
        f"\treq.Header.Add({json.dumps(k)}, {json.dumps(v, ensure_ascii=False)})" for k, v in headers
    )
    return (
        "package main\n\n"
        f"import (\n{imports_sorted}\n)\n\n"
        "func main() {\n"
        f"\t{body_setup}\n"
        f"\treq, err := http.NewRequest({json.dumps(method)}, {json.dumps(url)}, body)\n"
        "\tif err != nil {\n\t\tpanic(err)\n\t}\n"
        + (f"{hdr_lines}\n" if hdr_lines else "")
        + "\tresp, err := http.DefaultClient.Do(req)\n"
        "\tif err != nil {\n\t\tpanic(err)\n\t}\n"
        "\tdefer resp.Body.Close()\n"
        "\trespBytes, _ := io.ReadAll(resp.Body)\n"
        "\tfmt.Println(resp.StatusCode, string(respBytes))\n"
        "}"
    )


def _export_httpie(method: str, url: str, headers: list[tuple[str, str]], body: bytes, is_binary: bool, _ct: str | None) -> str:
    parts = ["http", shlex.quote(method), shlex.quote(url)]
    for k, v in headers:
        parts.append(shlex.quote(f"{k}:{v}"))
    cmd = " ".join(parts)
    if body:
        if is_binary:
            b64 = base64.b64encode(body).decode("ascii")
            return f"printf %s {shlex.quote(b64)} | base64 -d | {cmd}"
        text = body.decode("utf-8", errors="replace")
        return f"printf %s {shlex.quote(text)} | {cmd}"
    return cmd


def export_flow_code(
    reader: StorageReader,
    flow_id: str,
    lang: str,
    *,
    sanitize: bool = False,
    reveal_headers: set[str] | None = None,
) -> str | None:
    normalized = lang.strip().lower()
    if normalized not in SUPPORTED_CODE_LANGUAGES:
        raise ValueError(
            f"Unsupported export language '{lang}'. Supported: {', '.join(SUPPORTED_CODE_LANGUAGES)}."
        )
    if normalized == "curl":
        return reader.export_curl(flow_id, sanitize=sanitize, reveal_headers=reveal_headers)

    detail = reader.get_flow_detail(flow_id)
    if detail is None:
        return None

    if detail.get("is_req_streamed"):
        raise ValueError("Cannot export complete snippet for a streamed request (>5 MiB) whose body was not buffered.")

    raw_body = reader.get_flow_body_raw(flow_id=flow_id, side="request", max_bytes=10 * 1024 * 1024)
    if raw_body and raw_body.get("is_truncated"):
        raise ValueError("Cannot export complete snippet because the stored request body is truncated.")

    body_bytes = raw_body["data"] if raw_body else b""
    is_binary = bool(raw_body["is_binary"]) if raw_body else False
    ct = (raw_body.get("content_type") if raw_body else None) or detail.get("req_content_type")
    if sanitize and body_bytes:
        if is_binary_for_redaction(is_binary, ct):
            body_bytes = f"<REDACTED_BINARY len={len(body_bytes)} bytes>".encode("utf-8")
            is_binary = False
        else:
            redacted_text = redact_body_text(body_bytes.decode("utf-8", errors="replace"), ct)
            body_bytes = redacted_text.encode("utf-8")
    revealed = {h.strip().lower() for h in reveal_headers} if reveal_headers else None
    headers = [
        (k, redact_header_value(k, v, reveal_headers=revealed) if sanitize else v)
        for k, v in _filtered_headers(detail.get("req_headers", []))
    ]
    method = str(detail.get("method") or "GET")
    url = redact_url(str(detail.get("url") or "")) if sanitize else str(detail.get("url") or "")

    if normalized == "fetch":
        return _export_fetch(method, url, headers, body_bytes, is_binary, ct)
    if normalized == "axios":
        return _export_axios(method, url, headers, body_bytes, is_binary, ct)
    if normalized == "python_requests":
        return _export_python_requests(method, url, headers, body_bytes, is_binary, ct)
    if normalized == "dart_dio":
        return _export_dart_dio(method, url, headers, body_bytes, is_binary, ct)
    if normalized == "go_http":
        return _export_go_http(method, url, headers, body_bytes, is_binary, ct)
    return _export_httpie(method, url, headers, body_bytes, is_binary, ct)
