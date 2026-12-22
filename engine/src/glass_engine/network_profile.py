"""Network Throttling presets & targeted Chaos fault-injection store."""

from __future__ import annotations

import json
import os
import random
import tempfile
import threading
import uuid
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from .rewrite_rules import url_matches_rule

MAX_PACING_DELAY_S = 15.0

THROTTLE_PRESETS: dict[str, dict[str, Any]] = {
    "normal": {
        "label": "Normal (No Throttling)",
        "latency_ms": 0,
        "jitter_ms": 0,
        "down_kbps": 0,
        "up_kbps": 0,
        "packet_loss_pct": 0.0,
        "offline": False,
    },
    "fast_4g": {
        "label": "Fast 4G",
        "latency_ms": 40,
        "jitter_ms": 10,
        "down_kbps": 15000,
        "up_kbps": 5000,
        "packet_loss_pct": 0.0,
        "offline": False,
    },
    "slow_3g": {
        "label": "Slow 3G",
        "latency_ms": 300,
        "jitter_ms": 80,
        "down_kbps": 400,
        "up_kbps": 200,
        "packet_loss_pct": 1.0,
        "offline": False,
    },
    "edge_2g": {
        "label": "2G / Edge",
        "latency_ms": 800,
        "jitter_ms": 200,
        "down_kbps": 120,
        "up_kbps": 60,
        "packet_loss_pct": 2.5,
        "offline": False,
    },
    "high_latency": {
        "label": "High Latency (1.5s)",
        "latency_ms": 1500,
        "jitter_ms": 400,
        "down_kbps": 0,
        "up_kbps": 0,
        "packet_loss_pct": 0.0,
        "offline": False,
    },
    "offline": {
        "label": "Offline",
        "latency_ms": 0,
        "jitter_ms": 0,
        "down_kbps": 0,
        "up_kbps": 0,
        "packet_loss_pct": 0.0,
        "offline": True,
    },
}

VALID_CHAOS_ACTIONS = frozenset({"delay", "status", "reset", "timeout"})


@dataclass(slots=True)
class ChaosRule:
    id: str
    name: str
    url_pattern: str
    enabled: bool = True
    is_regex: bool = False
    methods: list[str] | None = None
    probability: float = 1.0
    action: str = "delay"  # delay | status | reset | timeout
    delay_ms: int = 1000
    status_code: int = 503
    body_text: str = '{"error":"Injected by GlassProxy Chaos"}'

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        d["methods"] = list(self.methods or [])
        return d

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> ChaosRule:
        url_pattern = str(raw.get("url_pattern") or "").strip()
        if not url_pattern:
            raise ValueError("Chaos rule requires a non-empty 'url_pattern'.")
        action = str(raw.get("action") or "delay").strip().lower()
        if action not in VALID_CHAOS_ACTIONS:
            raise ValueError(f"Unsupported chaos action '{action}'. Expected one of {sorted(VALID_CHAOS_ACTIONS)}.")
        prob = float(raw.get("probability", 1.0))
        prob = max(0.0, min(1.0, prob))
        delay_ms = max(0, min(int(raw.get("delay_ms", 1000)), 60000))
        status_code = max(400, min(int(raw.get("status_code", 503)), 599))
        methods_raw = raw.get("methods")
        methods = [str(m).strip().upper() for m in methods_raw if str(m).strip()] if isinstance(methods_raw, list) else []
        return cls(
            id=str(raw.get("id") or f"ch-{uuid.uuid4().hex[:10]}"),
            name=str(raw.get("name") or f"{action}: {url_pattern}").strip()[:120],
            url_pattern=url_pattern,
            enabled=bool(raw.get("enabled", True)),
            is_regex=bool(raw.get("is_regex", False)),
            methods=methods,
            probability=prob,
            action=action,
            delay_ms=delay_ms,
            status_code=status_code,
            body_text=str(raw.get("body_text", '{"error":"Injected by GlassProxy Chaos"}')),
        )


class NetworkProfileStore:
    """Thread-safe persisted global network throttling + chaos fault injection profile."""

    def __init__(self, path: Path) -> None:
        self._path = path
        self._lock = threading.RLock()
        self._throttle_enabled: bool = False
        self._preset: str = "normal"
        self._latency_ms: int = 0
        self._jitter_ms: int = 0
        self._down_kbps: int = 0
        self._up_kbps: int = 0
        self._packet_loss_pct: float = 0.0
        self._offline: bool = False
        self._chaos_enabled: bool = False
        self._chaos_rules: list[ChaosRule] = []
        self._load()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            data = json.loads(self._path.read_text(encoding="utf-8"))
            if isinstance(data, dict):
                self._apply_dict_locked(data)
        except Exception:  # noqa: BLE001
            pass

    def _parse_dict(self, data: dict[str, Any], *, current_chaos: list[ChaosRule] | None = None) -> dict[str, Any]:
        if not isinstance(data, dict):
            raise ValueError("network_profile must be a JSON object.")
        preset_raw = str(data.get("preset") or "normal").strip().lower()
        throttle_enabled = bool(data.get("throttle_enabled", False))
        if preset_raw in THROTTLE_PRESETS and preset_raw != "custom":
            p = THROTTLE_PRESETS[preset_raw]
            preset = preset_raw
            latency_ms = int(p["latency_ms"])
            jitter_ms = int(p["jitter_ms"])
            down_kbps = int(p["down_kbps"])
            up_kbps = int(p["up_kbps"])
            packet_loss_pct = float(p["packet_loss_pct"])
            offline = bool(p["offline"])
        else:
            preset = "custom"
            latency_ms = max(0, min(int(data.get("latency_ms", 0)), 30000))
            jitter_ms = max(0, min(int(data.get("jitter_ms", 0)), 10000))
            down_kbps = max(0, min(int(data.get("down_kbps", 0)), 1_000_000))
            up_kbps = max(0, min(int(data.get("up_kbps", 0)), 1_000_000))
            packet_loss_pct = max(0.0, min(float(data.get("packet_loss_pct", 0.0)), 100.0))
            offline = bool(data.get("offline", False))

        chaos_enabled = bool(data.get("chaos_enabled", False))
        raw_rules = data.get("chaos_rules")
        if raw_rules is None:
            parsed_rules = list(current_chaos) if current_chaos is not None else []
        elif isinstance(raw_rules, list):
            parsed_rules = []
            for idx, item in enumerate(raw_rules):
                if not isinstance(item, dict):
                    raise ValueError(f"Chaos rule #{idx + 1} must be a JSON object.")
                parsed_rules.append(ChaosRule.from_dict(item))
        else:
            raise ValueError("network_profile.chaos_rules must be an array.")

        return {
            "throttle_enabled": throttle_enabled,
            "preset": preset,
            "latency_ms": latency_ms,
            "jitter_ms": jitter_ms,
            "down_kbps": down_kbps,
            "up_kbps": up_kbps,
            "packet_loss_pct": packet_loss_pct,
            "offline": offline,
            "chaos_enabled": chaos_enabled,
            "chaos_rules": parsed_rules,
        }

    def _validate_utf8_parsed(self, parsed: dict[str, Any]) -> None:
        serializable = {
            **parsed,
            "chaos_rules": [r.to_dict() for r in parsed["chaos_rules"]],
        }
        try:
            json.dumps(serializable, ensure_ascii=False).encode("utf-8", errors="strict")
        except (TypeError, ValueError, UnicodeEncodeError) as exc:
            raise ValueError(f"network_profile contains invalid UTF-8 characters: {exc}") from exc

    def validate_replace(self, data: dict[str, Any]) -> None:
        with self._lock:
            parsed = self._parse_dict(data, current_chaos=self._chaos_rules)
            self._validate_utf8_parsed(parsed)

    def _apply_dict_locked(self, data: dict[str, Any]) -> None:
        # Parse & validate ALL fields, chaos_rules, and UTF-8 persistence encodability upfront
        # before mutating any attribute so an invalid payload can never leave offline half-applied.
        parsed = self._parse_dict(data, current_chaos=self._chaos_rules)
        self._validate_utf8_parsed(parsed)
        self._throttle_enabled = parsed["throttle_enabled"]
        self._preset = parsed["preset"]
        self._latency_ms = parsed["latency_ms"]
        self._jitter_ms = parsed["jitter_ms"]
        self._down_kbps = parsed["down_kbps"]
        self._up_kbps = parsed["up_kbps"]
        self._packet_loss_pct = parsed["packet_loss_pct"]
        self._offline = parsed["offline"]
        self._chaos_enabled = parsed["chaos_enabled"]
        self._chaos_rules = parsed["chaos_rules"]

    def _save_locked(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = json.dumps(self._to_persisted_dict_locked(), indent=2, ensure_ascii=False)
        fd, tmp = tempfile.mkstemp(prefix=".network_profile_", suffix=".tmp", dir=str(self._path.parent))
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(payload)
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path)
        except Exception:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            raise

    def _to_persisted_dict_locked(self) -> dict[str, Any]:
        return {
            "throttle_enabled": self._throttle_enabled,
            "preset": self._preset,
            "latency_ms": self._latency_ms,
            "jitter_ms": self._jitter_ms,
            "down_kbps": self._down_kbps,
            "up_kbps": self._up_kbps,
            "packet_loss_pct": self._packet_loss_pct,
            "offline": self._offline,
            "chaos_enabled": self._chaos_enabled,
            "chaos_rules": [r.to_dict() for r in self._chaos_rules],
        }

    def snapshot(self) -> dict[str, Any]:
        with self._lock:
            return {
                **self._to_persisted_dict_locked(),
                "presets": THROTTLE_PRESETS,
                "active": self._is_active_locked(),
            }

    def _is_active_locked(self) -> bool:
        throttle_on = self._throttle_enabled and (
            self._offline
            or self._latency_ms > 0
            or self._down_kbps > 0
            or self._up_kbps > 0
            or self._packet_loss_pct > 0
        )
        chaos_on = self._chaos_enabled and any(r.enabled for r in self._chaos_rules)
        return throttle_on or chaos_on

    def replace(self, data: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self._apply_dict_locked(data)
            self._save_locked()
            return self.snapshot()

    def should_drop_offline_or_loss(self) -> str | None:
        with self._lock:
            if not self._throttle_enabled:
                return None
            if self._offline:
                return "Simulated Offline Mode"
            if self._packet_loss_pct > 0.0 and random.random() * 100.0 < self._packet_loss_pct:
                return f"Simulated packet loss ({self._packet_loss_pct:.1f}%)"
            return None

    def compute_request_delay_s(self, req_bytes: int) -> float:
        with self._lock:
            if not self._throttle_enabled:
                return 0.0
            delay = 0.0
            if self._latency_ms > 0:
                jitter = random.uniform(-self._jitter_ms, self._jitter_ms) if self._jitter_ms > 0 else 0.0
                delay += max(0.0, (self._latency_ms + jitter) / 1000.0)
            if self._up_kbps > 0 and req_bytes > 0:
                delay += (req_bytes * 8.0) / (self._up_kbps * 1000.0)
            return min(delay, MAX_PACING_DELAY_S)

    def compute_response_delay_s(self, res_bytes: int) -> float:
        with self._lock:
            if not self._throttle_enabled or self._down_kbps <= 0 or res_bytes <= 0:
                return 0.0
            delay = (res_bytes * 8.0) / (self._down_kbps * 1000.0)
            return min(delay, MAX_PACING_DELAY_S)

    def match_chaos(self, *, method: str, url: str, host: str, path: str) -> ChaosRule | None:
        with self._lock:
            if not self._chaos_enabled or not self._chaos_rules:
                return None
            for rule in self._chaos_rules:
                if not rule.enabled:
                    continue
                if url_matches_rule(
                    pattern=rule.url_pattern,
                    is_regex=rule.is_regex,
                    methods=rule.methods or [],
                    method=method,
                    url=url,
                    host=host,
                    path=path,
                ):
                    if rule.probability >= 1.0 or random.random() <= rule.probability:
                        return rule
            return None
