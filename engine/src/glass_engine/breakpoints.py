"""Real-time request/response Breakpoints manager with per-flow async pause/resume queue."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import re
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal

from mitmproxy.net.http import url as mitm_url

from .rewrite_rules import url_matches_rule

BreakpointPhase = Literal["request", "response"]


class PauseIdMismatchError(ValueError):
    """Raised when a breakpoint resolve targets a stale pause_id (e.g. request vs response phase)."""


def validate_breakpoint_modifications(
    phase: BreakpointPhase,
    mods: dict[str, Any],
    *,
    body_is_truncated: bool = False,
) -> None:
    if phase == "request":
        if "url" in mods and mods["url"] is not None:
            if not isinstance(mods["url"], str) or not mods["url"].strip():
                raise ValueError("Modified request URL must be a non-empty string")
            raw_url = mods["url"].strip()
            try:
                scheme_b, host_b, port, _path_b = mitm_url.parse(raw_url)
            except ValueError as exc:
                raise ValueError(f"Invalid modified request URL: {exc}") from exc
            scheme = scheme_b.decode("ascii", errors="ignore").lower()
            if scheme not in ("http", "https") or not host_b or not (1 <= port <= 65535):
                raise ValueError("Modified request URL must be a valid http:// or https:// URL with valid host and port")
        if "method" in mods and mods["method"] is not None:
            if not isinstance(mods["method"], str) or not mods["method"].strip():
                raise ValueError("Modified request method must be a non-empty string")
    else:
        if "status_code" in mods and mods["status_code"] is not None:
            sc = mods["status_code"]
            if isinstance(sc, bool) or not isinstance(sc, int) or not (100 <= sc <= 599):
                raise ValueError("Modified response status_code must be an integer between 100 and 599")

    if "headers" in mods and mods["headers"] is not None:
        if not isinstance(mods["headers"], list):
            raise ValueError("Modified headers must be an array of [name, value] pairs")
        for pair in mods["headers"]:
            if not isinstance(pair, (list, tuple)) or len(pair) < 2:
                raise ValueError("Each modified header must be a [name, value] pair")

    if body_is_truncated and (
        ("body_text" in mods and mods["body_text"] is not None)
        or ("body_base64" in mods and mods["body_base64"] is not None)
    ):
        raise ValueError("Cannot modify a truncated or streamed body at a breakpoint (body is read-only)")

    if "body_base64" in mods and mods["body_base64"] is not None:
        if not isinstance(mods["body_base64"], str):
            raise ValueError("Modified body_base64 must be a base64 string")
        try:
            base64.b64decode(mods["body_base64"], validate=True)
        except Exception as exc:  # noqa: BLE001
            raise ValueError(f"Invalid body_base64 payload: {exc}") from exc


@dataclass(slots=True)
class BreakpointRule:
    id: str
    name: str
    url_pattern: str
    enabled: bool = True
    is_regex: bool = False
    methods: list[str] = field(default_factory=list)
    break_request: bool = True
    break_response: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "id": self.id,
            "name": self.name,
            "url_pattern": self.url_pattern,
            "enabled": self.enabled,
            "is_regex": self.is_regex,
            "methods": list(self.methods),
            "break_request": self.break_request,
            "break_response": self.break_response,
        }

    @classmethod
    def from_dict(cls, raw: Any) -> BreakpointRule | None:
        if not isinstance(raw, dict):
            return None
        pat = str(raw.get("url_pattern", "")).strip()
        if not pat:
            return None
        rid = str(raw.get("id") or f"bp-{uuid.uuid4().hex[:10]}")
        name = str(raw.get("name") or pat).strip() or pat
        methods = [str(m).strip().upper() for m in raw.get("methods", []) if str(m).strip()]
        break_req = bool(raw.get("break_request", True))
        break_res = bool(raw.get("break_response", False))
        if not break_req and not break_res:
            break_req = True
        return cls(
            id=rid,
            name=name,
            url_pattern=pat,
            enabled=bool(raw.get("enabled", True)),
            is_regex=bool(raw.get("is_regex", False)),
            methods=methods,
            break_request=break_req,
            break_response=break_res,
        )


@dataclass
class PausedBreakpoint:
    flow_id: str
    seq_id: int
    phase: BreakpointPhase
    rule_id: str
    rule_name: str
    created_at_ms: int
    method: str
    url: str
    host: str
    path: str
    status_code: int | None
    reason: str | None
    headers: list[list[str]]
    body_text: str
    body_is_binary: bool
    body_base64: str | None
    content_type: str | None
    body_is_truncated: bool = False
    pause_id: str = field(default_factory=lambda: uuid.uuid4().hex[:12])
    event: asyncio.Event = field(default_factory=asyncio.Event)
    decision: dict[str, Any] = field(default_factory=lambda: {"action": "resume", "modifications": None})

    def to_summary(self) -> dict[str, Any]:
        return {
            "pause_id": self.pause_id,
            "flow_id": self.flow_id,
            "seq_id": self.seq_id,
            "phase": self.phase,
            "rule_id": self.rule_id,
            "rule_name": self.rule_name,
            "created_at_ms": self.created_at_ms,
            "method": self.method,
            "url": self.url,
            "host": self.host,
            "path": self.path,
            "status_code": self.status_code,
        }

    def to_detail(self) -> dict[str, Any]:
        return {
            **self.to_summary(),
            "reason": self.reason,
            "headers": self.headers,
            "body_text": self.body_text,
            "body_is_binary": self.body_is_binary,
            "body_is_truncated": self.body_is_truncated,
            "body_base64": self.body_base64,
            "content_type": self.content_type,
        }


class BreakpointManager:
    """Manages persistent breakpoint rules and live paused HTTP flows."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._enabled: bool = True
        self._rules: list[BreakpointRule] = []
        self._paused: dict[str, PausedBreakpoint] = {}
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
        self._rules = [
            r for item in data.get("rules", []) if (r := BreakpointRule.from_dict(item)) is not None
        ]

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".json.tmp")
        tmp.write_text(
            json.dumps(
                {"enabled": self._enabled, "rules": [r.to_dict() for r in self._rules]},
                indent=2,
                ensure_ascii=False,
            ),
            encoding="utf-8",
        )
        os.replace(tmp, self._path)

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                "enabled": self._enabled,
                "rules": [r.to_dict() for r in self._rules],
                "paused_count": len(self._paused),
            }

    def _parse_rules(self, rules: list[Any]) -> list[BreakpointRule]:
        parsed: list[BreakpointRule] = []
        for idx, item in enumerate(rules):
            rule = BreakpointRule.from_dict(item)
            if rule is None:
                raise ValueError(f"Breakpoint rule #{idx + 1} requires a non-empty url_pattern")
            if rule.is_regex:
                try:
                    re.compile(rule.url_pattern)
                except re.error as exc:
                    raise ValueError(f"Breakpoint rule '{rule.name}' has invalid regex: {exc}") from exc
            parsed.append(rule)
        return parsed

    def validate_replace(self, *, enabled: bool, rules: list[Any]) -> None:
        self._parse_rules(rules)

    def replace(self, *, enabled: bool, rules: list[Any]) -> dict[str, Any]:
        parsed = self._parse_rules(rules)
        with self._lock:
            self._enabled = bool(enabled)
            self._rules = parsed
            self._save_locked()
            return self.snapshot()

    def match_rule(
        self,
        *,
        phase: BreakpointPhase,
        method: str,
        url: str,
        host: str,
        path: str,
    ) -> BreakpointRule | None:
        with self._lock:
            if not self._enabled:
                return None
            for rule in self._rules:
                if not rule.enabled:
                    continue
                if phase == "request" and not rule.break_request:
                    continue
                if phase == "response" and not rule.break_response:
                    continue
                if url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods,
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    return rule
            return None

    def register_paused(
        self,
        *,
        flow_id: str,
        seq_id: int,
        phase: BreakpointPhase,
        rule: BreakpointRule,
        method: str,
        url: str,
        host: str,
        path: str,
        status_code: int | None,
        reason: str | None,
        headers: list[list[str]],
        body_text: str,
        body_is_binary: bool,
        body_base64: str | None,
        content_type: str | None,
        body_is_truncated: bool = False,
    ) -> PausedBreakpoint:
        entry = PausedBreakpoint(
            flow_id=flow_id,
            seq_id=seq_id,
            phase=phase,
            rule_id=rule.id,
            rule_name=rule.name,
            created_at_ms=int(time.time() * 1000),
            method=method,
            url=url,
            host=host,
            path=path,
            status_code=status_code,
            reason=reason,
            headers=headers,
            body_text=body_text,
            body_is_binary=body_is_binary,
            body_is_truncated=body_is_truncated,
            body_base64=body_base64,
            content_type=content_type,
        )
        with self._lock:
            self._paused[flow_id] = entry
        return entry

    def unregister_paused(self, flow_id: str, *, entry: PausedBreakpoint | None = None) -> None:
        with self._lock:
            if entry is None or self._paused.get(flow_id) is entry:
                self._paused.pop(flow_id, None)

    def list_paused(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self._paused.values(), key=lambda x: x.created_at_ms)
            return [item.to_summary() for item in items]

    def get_paused(self, flow_id: str) -> dict[str, Any] | None:
        with self._lock:
            item = self._paused.get(flow_id)
            return item.to_detail() if item is not None else None

    def resolve(
        self,
        flow_id: str,
        *,
        action: Literal["resume", "abort"] = "resume",
        modifications: dict[str, Any] | None = None,
        pause_id: str | None = None,
    ) -> dict[str, Any] | None:
        with self._lock:
            entry = self._paused.get(flow_id)
            if entry is None:
                return None
            if pause_id is not None and entry.pause_id != pause_id:
                raise PauseIdMismatchError(
                    f"Breakpoint pause_id mismatch for flow '{flow_id}' (expected '{entry.pause_id}', got '{pause_id}')"
                )
            if action == "resume" and modifications:
                validate_breakpoint_modifications(
                    entry.phase,
                    modifications,
                    body_is_truncated=entry.body_is_truncated,
                )
            self._paused.pop(flow_id, None)
            entry.decision = {"action": action, "modifications": modifications}
            summary = entry.to_summary()
        entry.event.set()
        return summary

    def resume_all(self, *, action: Literal["resume", "abort"] = "resume") -> list[dict[str, Any]]:
        with self._lock:
            entries = list(self._paused.values())
            self._paused.clear()
        summaries: list[dict[str, Any]] = []
        for entry in entries:
            entry.decision = {"action": action, "modifications": None}
            summaries.append(entry.to_summary())
            entry.event.set()
        return summaries
