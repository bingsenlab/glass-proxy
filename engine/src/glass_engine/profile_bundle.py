"""Versioned JSON Rule Bundle export & import across all rule stores."""

from __future__ import annotations

import json
import time
from typing import Any

BUNDLE_SCHEMA_VERSION = 1

DEFAULT_SECTIONS = (
    "ssl_rules",
    "rewrite_rules",
    "breakpoints",
    "host_mapping",
    "network_profile",
)
ALL_SECTIONS = (*DEFAULT_SECTIONS, "decrypt_hooks")


def _merge_by_key(existing: list[dict[str, Any]], incoming: list[dict[str, Any]], key: str) -> list[dict[str, Any]]:
    result = [dict(item) for item in existing]
    index: dict[str, int] = {}
    for idx, item in enumerate(result):
        k = str(item.get(key) or "")
        if k:
            index[k] = idx
    for item in incoming:
        if not isinstance(item, dict):
            continue
        k = str(item.get(key) or "")
        if k and k in index:
            result[index[k]] = dict(item)
        else:
            if k:
                index[k] = len(result)
            result.append(dict(item))
    return result


def export_rule_bundle(
    controller: Any,
    *,
    sections: list[str] | None = None,
    include_hooks: bool = False,
) -> dict[str, Any]:
    wanted = set(sections) if sections else set(DEFAULT_SECTIONS)
    if include_hooks:
        wanted.add("decrypt_hooks")
    else:
        wanted.discard("decrypt_hooks")

    payload_sections: dict[str, Any] = {}
    if "ssl_rules" in wanted:
        ssl_snap = controller.ssl_rules.snapshot()
        payload_sections["ssl_rules"] = {
            "mode": ssl_snap["mode"],
            "include_rules": ssl_snap["include_rules"],
            "exclude_rules": ssl_snap["exclude_rules"],
        }
    if "rewrite_rules" in wanted:
        rw_snap = controller.rewrite_rules.snapshot()
        payload_sections["rewrite_rules"] = {
            "map_local_enabled": rw_snap["map_local_enabled"],
            "map_remote_enabled": rw_snap["map_remote_enabled"],
            "modify_enabled": rw_snap.get("modify_enabled", True),
            "map_local_rules": [
                r for r in rw_snap.get("map_local_rules", [])
                if not (isinstance(r, dict) and r.get("ephemeral") is True)
            ],
            "map_remote_rules": [
                r for r in rw_snap.get("map_remote_rules", [])
                if not (isinstance(r, dict) and r.get("ephemeral") is True)
            ],
            "modify_rules": [dict(r) for r in rw_snap.get("modify_rules", [])],
            "no_caching": dict(rw_snap.get("no_caching") or {"enabled": False, "scope": "all", "patterns": []}),
        }
    if "breakpoints" in wanted:
        bp = controller.breakpoints.snapshot()
        payload_sections["breakpoints"] = {"enabled": bp["enabled"], "rules": bp["rules"]}
    if "host_mapping" in wanted:
        payload_sections["host_mapping"] = controller.host_mapping.snapshot()
    if "network_profile" in wanted:
        np = controller.network_profile.snapshot()
        payload_sections["network_profile"] = {
            k: v for k, v in np.items() if k not in ("presets", "active")
        }
    if "decrypt_hooks" in wanted:
        dh = controller.decrypt_hooks.snapshot()
        payload_sections["decrypt_hooks"] = {"enabled": dh["enabled"], "hooks": dh["hooks"]}

    return {
        "app": "GlassProxy",
        "schema_version": BUNDLE_SCHEMA_VERSION,
        "exported_at_ms": int(time.time() * 1000),
        "sections": payload_sections,
    }


def import_rule_bundle(
    controller: Any,
    bundle: dict[str, Any],
    *,
    mode: str = "merge",
    allow_hooks: bool = False,
) -> dict[str, Any]:
    if mode not in ("merge", "replace"):
        raise ValueError("Import mode must be 'merge' or 'replace'.")
    if not isinstance(bundle, dict):
        raise ValueError("Rule bundle must be a JSON object.")
    version = bundle.get("schema_version")
    if version != BUNDLE_SCHEMA_VERSION:
        raise ValueError(f"Unsupported bundle schema_version '{version}'; expected {BUNDLE_SCHEMA_VERSION}.")
    sections = bundle.get("sections")
    if not isinstance(sections, dict) or not sections:
        raise ValueError("Rule bundle 'sections' must be a non-empty object.")

    # Validate UTF-8 serializability upfront (e.g. reject lone UTF-16 surrogates like "\ud800")
    # so disk persistence in later sections cannot fail after earlier sections have committed.
    try:
        json.dumps(sections, ensure_ascii=False).encode("utf-8", errors="strict")
    except (TypeError, ValueError, UnicodeEncodeError) as exc:
        raise ValueError(f"Rule bundle contains non-UTF-8 or unserializable data: {exc}") from exc

    # Validate and prepare ALL sections upfront before mutating any store so a failed import
    # never leaves partial changes persisted on disk without a WebSocket broadcast.
    for sec_name, sec_val in sections.items():
        if sec_name not in ALL_SECTIONS:
            continue
        if not isinstance(sec_val, dict):
            raise ValueError(f"Section '{sec_name}' must be a JSON object.")

    def _require_bool(sec_obj: dict[str, Any], field: str, default: bool, label: str) -> bool:
        if field not in sec_obj:
            return default
        val = sec_obj[field]
        if not isinstance(val, bool):
            raise ValueError(f"Section '{label}.{field}' must be a boolean.")
        return val

    prepared_ssl: dict[str, Any] | None = None
    if "ssl_rules" in sections:
        sec = sections["ssl_rules"]
        cur = controller.ssl_rules.snapshot()
        inc = sec.get("include_rules", [])
        exc = sec.get("exclude_rules", [])
        if not isinstance(inc, list) or not isinstance(exc, list):
            raise ValueError("Section 'ssl_rules' include_rules/exclude_rules must be arrays.")
        if mode == "merge":
            inc = _merge_by_key(cur["include_rules"], inc, "pattern")
            exc = _merge_by_key(cur["exclude_rules"], exc, "pattern")
            next_mode = sec.get("mode", cur["mode"])
        else:
            next_mode = sec.get("mode", "allowlist")
        if next_mode not in ("allowlist", "all"):
            raise ValueError(f"Section 'ssl_rules.mode' has invalid value '{next_mode}'.")
        prepared_ssl = {"mode": next_mode, "include_rules": inc, "exclude_rules": exc}
        controller.ssl_rules.validate_replace(**prepared_ssl)

    prepared_rewrite: dict[str, Any] | None = None
    if "rewrite_rules" in sections:
        sec = sections["rewrite_rules"]
        cur = controller.rewrite_rules.snapshot()
        ml = sec.get("map_local_rules", [])
        mr = sec.get("map_remote_rules", [])
        mod = sec.get("modify_rules", [])
        if not isinstance(ml, list):
            raise ValueError("Section 'rewrite_rules.map_local_rules' must be an array.")
        if not isinstance(mr, list):
            raise ValueError("Section 'rewrite_rules.map_remote_rules' must be an array.")
        if not isinstance(mod, list):
            raise ValueError("Section 'rewrite_rules.modify_rules' must be an array.")
        cur_nc = cur.get("no_caching") or {"enabled": False, "scope": "all", "patterns": []}
        incoming_nc = sec.get("no_caching")
        if "no_caching" in sec and not isinstance(incoming_nc, dict):
            raise ValueError("Section 'rewrite_rules.no_caching' must be a JSON object.")

        next_ml_enabled = _require_bool(sec, "map_local_enabled", cur["map_local_enabled"], "rewrite_rules")
        next_mr_enabled = _require_bool(sec, "map_remote_enabled", cur["map_remote_enabled"], "rewrite_rules")

        if mode == "merge":
            ml = _merge_by_key(cur["map_local_rules"], ml, "id")
            mr = _merge_by_key(cur["map_remote_rules"], mr, "id")
            mod = _merge_by_key(cur.get("modify_rules", []), mod, "id")
            next_modify_enabled = _require_bool(
                sec, "modify_enabled", cur.get("modify_enabled", True), "rewrite_rules"
            )
            if incoming_nc is not None:
                incoming_patterns = incoming_nc.get("patterns", [])
                if not isinstance(incoming_patterns, list):
                    raise ValueError("Section 'rewrite_rules.no_caching.patterns' must be an array.")
                for p in incoming_patterns:
                    if not isinstance(p, str):
                        raise ValueError("Section 'rewrite_rules.no_caching.patterns' entries must be strings.")
                merged_patterns: list[str] = []
                seen_p: set[str] = set()
                for p in [*(cur_nc.get("patterns") or []), *incoming_patterns]:
                    s = str(p).strip()
                    if s and s not in seen_p:
                        seen_p.add(s)
                        merged_patterns.append(s)
                next_no_caching: dict[str, Any] = {
                    "enabled": _require_bool(
                        incoming_nc, "enabled", bool(cur_nc.get("enabled", False)), "rewrite_rules.no_caching"
                    ),
                    "scope": incoming_nc["scope"] if "scope" in incoming_nc else cur_nc.get("scope", "all"),
                    "patterns": merged_patterns,
                }
            else:
                next_no_caching = dict(cur_nc)
        else:
            next_modify_enabled = _require_bool(sec, "modify_enabled", True, "rewrite_rules")
            next_no_caching = (
                dict(incoming_nc)
                if incoming_nc is not None
                else {"enabled": False, "scope": "all", "patterns": []}
            )

        controller.rewrite_rules.validate_replace(
            map_local_rules=ml,
            map_remote_rules=mr,
            modify_rules=mod,
            no_caching=next_no_caching,
        )
        prepared_rewrite = {
            "map_local_enabled": next_ml_enabled,
            "map_remote_enabled": next_mr_enabled,
            "map_local_rules": ml,
            "map_remote_rules": mr,
            "modify_enabled": next_modify_enabled,
            "modify_rules": mod,
            "no_caching": next_no_caching,
        }

    prepared_bp: dict[str, Any] | None = None
    if "breakpoints" in sections:
        sec = sections["breakpoints"]
        cur = controller.breakpoints.snapshot()
        rules = sec.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("Section 'breakpoints.rules' must be an array.")
        if mode == "merge":
            rules = _merge_by_key(cur["rules"], rules, "id")
        prepared_bp = {
            "enabled": _require_bool(sec, "enabled", cur["enabled"], "breakpoints"),
            "rules": rules,
        }
        controller.breakpoints.validate_replace(**prepared_bp)

    prepared_hm: dict[str, Any] | None = None
    if "host_mapping" in sections:
        sec = sections["host_mapping"]
        cur = controller.host_mapping.snapshot()
        rules = sec.get("rules", [])
        if not isinstance(rules, list):
            raise ValueError("Section 'host_mapping.rules' must be an array.")
        if mode == "merge":
            rules = _merge_by_key(cur["rules"], rules, "id")
        prepared_hm = {
            "enabled": _require_bool(sec, "enabled", cur["enabled"], "host_mapping"),
            "rules": rules,
        }
        controller.host_mapping.validate_replace(**prepared_hm)

    prepared_np: dict[str, Any] | None = None
    if "network_profile" in sections:
        sec = dict(sections["network_profile"])
        if mode == "merge":
            cur = controller.network_profile.snapshot()
            incoming_chaos = sec.get("chaos_rules", [])
            if not isinstance(incoming_chaos, list):
                raise ValueError("Section 'network_profile.chaos_rules' must be an array.")
            sec["chaos_rules"] = _merge_by_key(cur.get("chaos_rules", []), incoming_chaos, "id")
        controller.network_profile.validate_replace(sec)
        prepared_np = sec

    prepared_hooks: dict[str, Any] | None = None
    skipped_hooks = False
    if "decrypt_hooks" in sections:
        if not allow_hooks:
            skipped_hooks = True
        else:
            sec = sections["decrypt_hooks"]
            cur = controller.decrypt_hooks.snapshot()
            hooks = sec.get("hooks", [])
            if not isinstance(hooks, list):
                raise ValueError("Section 'decrypt_hooks.hooks' must be an array.")
            if mode == "merge":
                hooks = _merge_by_key(cur["hooks"], hooks, "id")
            prepared_hooks = {
                "enabled": _require_bool(sec, "enabled", cur["enabled"], "decrypt_hooks"),
                "hooks": hooks,
            }
            controller.decrypt_hooks.validate_replace(**prepared_hooks)

    imported: list[str] = []
    snapshots: dict[str, Any] = {}

    if prepared_ssl is not None:
        snapshots["ssl_rules"] = controller.ssl_rules.replace(**prepared_ssl)
        imported.append("ssl_rules")
    if prepared_rewrite is not None:
        snapshots["rewrite_rules"] = controller.rewrite_rules.replace(**prepared_rewrite)
        imported.append("rewrite_rules")
    if prepared_bp is not None:
        snapshots["breakpoints"] = controller.breakpoints.replace(**prepared_bp)
        imported.append("breakpoints")
    if prepared_hm is not None:
        snapshots["host_mapping"] = controller.host_mapping.replace(**prepared_hm)
        imported.append("host_mapping")
    if prepared_np is not None:
        snapshots["network_profile"] = controller.network_profile.replace(prepared_np)
        imported.append("network_profile")
    if prepared_hooks is not None:
        snapshots["decrypt_hooks"] = controller.decrypt_hooks.replace(**prepared_hooks)
        imported.append("decrypt_hooks")

    return {
        "imported_sections": imported,
        "skipped_hooks": skipped_hooks,
        "snapshots": snapshots,
    }
