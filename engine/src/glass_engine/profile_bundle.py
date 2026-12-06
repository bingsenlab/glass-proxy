"""Versioned JSON Rule Bundle export & import across all rule stores."""

from __future__ import annotations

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
            "map_local_rules": [
                r for r in rw_snap.get("map_local_rules", [])
                if not (isinstance(r, dict) and r.get("ephemeral") is True)
            ],
            "map_remote_rules": [
                r for r in rw_snap.get("map_remote_rules", [])
                if not (isinstance(r, dict) and r.get("ephemeral") is True)
            ],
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

    # Validate upfront before mutating any store
    for sec_name, sec_val in sections.items():
        if sec_name not in ALL_SECTIONS:
            continue
        if not isinstance(sec_val, dict):
            raise ValueError(f"Section '{sec_name}' must be a JSON object.")

    imported: list[str] = []
    skipped_hooks = False
    snapshots: dict[str, Any] = {}

    if "ssl_rules" in sections:
        sec = sections["ssl_rules"]
        cur = controller.ssl_rules.snapshot()
        inc = sec.get("include_rules", [])
        exc = sec.get("exclude_rules", [])
        if mode == "merge":
            inc = _merge_by_key(cur["include_rules"], inc, "pattern")
            exc = _merge_by_key(cur["exclude_rules"], exc, "pattern")
            next_mode = sec.get("mode", cur["mode"])
        else:
            next_mode = sec.get("mode", "allowlist")
        snapshots["ssl_rules"] = controller.ssl_rules.replace(
            mode=next_mode,
            include_rules=inc,
            exclude_rules=exc,
        )
        imported.append("ssl_rules")

    if "rewrite_rules" in sections:
        sec = sections["rewrite_rules"]
        cur = controller.rewrite_rules.snapshot()
        ml = sec.get("map_local_rules", [])
        mr = sec.get("map_remote_rules", [])
        if mode == "merge":
            ml = _merge_by_key(cur["map_local_rules"], ml, "id")
            mr = _merge_by_key(cur["map_remote_rules"], mr, "id")
        snapshots["rewrite_rules"] = controller.rewrite_rules.replace(
            map_local_enabled=bool(sec.get("map_local_enabled", cur["map_local_enabled"])),
            map_remote_enabled=bool(sec.get("map_remote_enabled", cur["map_remote_enabled"])),
            map_local_rules=ml,
            map_remote_rules=mr,
        )
        imported.append("rewrite_rules")

    if "breakpoints" in sections:
        sec = sections["breakpoints"]
        cur = controller.breakpoints.snapshot()
        rules = sec.get("rules", [])
        if mode == "merge":
            rules = _merge_by_key(cur["rules"], rules, "id")
        snapshots["breakpoints"] = controller.breakpoints.replace(
            enabled=bool(sec.get("enabled", cur["enabled"])),
            rules=rules,
        )
        imported.append("breakpoints")

    if "host_mapping" in sections:
        sec = sections["host_mapping"]
        cur = controller.host_mapping.snapshot()
        rules = sec.get("rules", [])
        if mode == "merge":
            rules = _merge_by_key(cur["rules"], rules, "id")
        snapshots["host_mapping"] = controller.host_mapping.replace(
            enabled=bool(sec.get("enabled", cur["enabled"])),
            rules=rules,
        )
        imported.append("host_mapping")

    if "network_profile" in sections:
        sec = dict(sections["network_profile"])
        if mode == "merge":
            cur = controller.network_profile.snapshot()
            sec["chaos_rules"] = _merge_by_key(cur.get("chaos_rules", []), sec.get("chaos_rules", []), "id")
        snapshots["network_profile"] = controller.network_profile.replace(sec)
        imported.append("network_profile")

    if "decrypt_hooks" in sections:
        if not allow_hooks:
            skipped_hooks = True
        else:
            sec = sections["decrypt_hooks"]
            cur = controller.decrypt_hooks.snapshot()
            hooks = sec.get("hooks", [])
            if mode == "merge":
                hooks = _merge_by_key(cur["hooks"], hooks, "id")
            snapshots["decrypt_hooks"] = controller.decrypt_hooks.replace(
                enabled=bool(sec.get("enabled", cur["enabled"])),
                hooks=hooks,
            )
            imported.append("decrypt_hooks")

    return {
        "imported_sections": imported,
        "skipped_hooks": skipped_hooks,
        "snapshots": snapshots,
    }
