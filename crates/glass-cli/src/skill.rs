use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use glass_core::error::AppError;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/glass-proxy/SKILL.md");

const SKILL_NAME: &str = "glass-proxy";
const SKILL_FILENAME: &str = "SKILL.md";
const SKILL_META_FILENAME: &str = ".glassproxy-skill.json";
const SKILL_META_SCHEMA_VERSION: u32 = 1;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct SkillInstallMeta {
    schema_version: u32,
    skill: String,
    version: String,
    sha256: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SkillSyncState {
    NotInstalled,
    UpToDate,
    Outdated,
    Modified,
    Unmanaged,
}

impl SkillSyncState {
    fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::UpToDate => "up_to_date",
            Self::Outdated => "outdated",
            Self::Modified => "modified",
            Self::Unmanaged => "unmanaged",
        }
    }
}

#[derive(Debug, Clone)]
struct InspectedSkillTarget {
    target: String,
    skill_file: PathBuf,
    meta_file: PathBuf,
    state: SkillSyncState,
    managed: bool,
    installed_version: Option<String>,
    meta_version_stale: bool,
}

impl InspectedSkillTarget {
    fn to_json(&self) -> Value {
        json!({
            "target": self.target,
            "path": self.skill_file.to_string_lossy(),
            "status": self.state.as_str(),
            "managed": self.managed,
            "installed_version": self.installed_version,
            "bundled_version": bundled_skill_version(),
            "needs_update": matches!(
                self.state,
                SkillSyncState::Outdated | SkillSyncState::Modified | SkillSyncState::Unmanaged
            ),
            "auto_updatable": self.state == SkillSyncState::Outdated,
        })
    }
}

pub fn bundled_skill_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hex::encode(hasher.finalize())
}

pub fn bundled_skill_sha256() -> String {
    sha256_hex(EMBEDDED_SKILL_MD.as_bytes())
}

fn user_home_dir() -> Result<PathBuf, AppError> {
    if let Ok(home) = std::env::var("HOME") {
        let trimmed = home.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    #[cfg(windows)]
    if let Ok(profile) = std::env::var("USERPROFILE") {
        let trimmed = profile.trim();
        if !trimmed.is_empty() {
            return Ok(PathBuf::from(trimmed));
        }
    }
    Err(AppError::Config(
        "Unable to determine user home directory; specify `--dir` explicitly.".into(),
    ))
}

fn known_targets_in_home(home: &Path) -> Vec<(String, PathBuf)> {
    vec![
        (
            "agents".to_string(),
            home.join(".agents").join("skills").join(SKILL_NAME),
        ),
        (
            "claude".to_string(),
            home.join(".claude").join("skills").join(SKILL_NAME),
        ),
        (
            "cursor".to_string(),
            home.join(".cursor").join("skills").join(SKILL_NAME),
        ),
        (
            "codex".to_string(),
            home.join(".codex").join("skills").join(SKILL_NAME),
        ),
    ]
}

fn target_dirs(target: &str, custom_dir: Option<&Path>) -> Result<Vec<(String, PathBuf)>, AppError> {
    if let Some(dir) = custom_dir {
        return Ok(vec![("custom".to_string(), dir.to_path_buf())]);
    }
    let home = user_home_dir()?;
    let all_targets = known_targets_in_home(&home);
    let norm = target.trim().to_ascii_lowercase();
    if norm == "all" {
        return Ok(all_targets);
    }
    for (k, p) in all_targets {
        if k == norm {
            return Ok(vec![(k, p)]);
        }
    }
    Err(AppError::coded(
        "INVALID_ARGUMENTS",
        format!("Unsupported skill target '{target}'. Use agents, claude, cursor, codex, or all."),
        None,
    ))
}

fn read_meta(meta_file: &Path) -> Option<SkillInstallMeta> {
    let raw = fs::read_to_string(meta_file).ok()?;
    let meta: SkillInstallMeta = serde_json::from_str(&raw).ok()?;
    if meta.skill != SKILL_NAME || meta.sha256.trim().is_empty() {
        return None;
    }
    Some(meta)
}

fn write_meta(meta_file: &Path, bundled_hash: &str) -> Result<(), AppError> {
    let meta = SkillInstallMeta {
        schema_version: SKILL_META_SCHEMA_VERSION,
        skill: SKILL_NAME.to_string(),
        version: bundled_skill_version().to_string(),
        sha256: bundled_hash.to_string(),
    };
    let serialized = serde_json::to_string_pretty(&meta)
        .map_err(|e| AppError::Config(format!("Failed to serialize skill metadata: {e}")))?;
    fs::write(meta_file, format!("{serialized}\n"))?;
    Ok(())
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

fn inspect_target(label: &str, dir: &Path, bundled_hash: &str) -> InspectedSkillTarget {
    let skill_file = dir.join(SKILL_FILENAME);
    let meta_file = dir.join(SKILL_META_FILENAME);

    if !skill_file.exists() {
        return InspectedSkillTarget {
            target: label.to_string(),
            skill_file,
            meta_file,
            state: SkillSyncState::NotInstalled,
            managed: false,
            installed_version: None,
            meta_version_stale: false,
        };
    }

    let current_bytes = fs::read(&skill_file).unwrap_or_default();
    let current_hash = sha256_hex(&current_bytes);
    let meta = read_meta(&meta_file);
    let managed = meta.is_some();

    if current_hash == bundled_hash {
        let installed_version = meta
            .as_ref()
            .map(|m| m.version.clone())
            .or_else(|| Some(bundled_skill_version().to_string()));
        let meta_version_stale = meta
            .as_ref()
            .is_some_and(|m| m.version != bundled_skill_version() || m.sha256 != bundled_hash);
        return InspectedSkillTarget {
            target: label.to_string(),
            skill_file,
            meta_file,
            state: SkillSyncState::UpToDate,
            managed,
            installed_version,
            meta_version_stale,
        };
    }

    match meta {
        Some(m) if m.sha256 == current_hash => InspectedSkillTarget {
            target: label.to_string(),
            skill_file,
            meta_file,
            state: SkillSyncState::Outdated,
            managed: true,
            installed_version: Some(m.version),
            meta_version_stale: true,
        },
        Some(m) => InspectedSkillTarget {
            target: label.to_string(),
            skill_file,
            meta_file,
            state: SkillSyncState::Modified,
            managed: true,
            installed_version: Some(m.version),
            meta_version_stale: false,
        },
        None => InspectedSkillTarget {
            target: label.to_string(),
            skill_file,
            meta_file,
            state: SkillSyncState::Unmanaged,
            managed: false,
            installed_version: None,
            meta_version_stale: false,
        },
    }
}

fn warning_for_item(item: &InspectedSkillTarget) -> Option<String> {
    let cur = bundled_skill_version();
    match item.state {
        SkillSyncState::Outdated => {
            let old = item.installed_version.as_deref().unwrap_or("unknown");
            Some(format!(
                "Installed skill at {} is v{old} (CLI is v{cur}); run `glassproxy skill update`.",
                item.skill_file.display()
            ))
        }
        SkillSyncState::Modified => {
            let old = item.installed_version.as_deref().unwrap_or("unknown");
            Some(format!(
                "Installed skill at {} was locally modified (installed v{old}, CLI is v{cur}); pass `--force` to `glassproxy skill update` to reset.",
                item.skill_file.display()
            ))
        }
        SkillSyncState::Unmanaged => Some(format!(
            "Skill at {} differs from bundled v{cur} (unmanaged); pass `--force` to `glassproxy skill update` to sync.",
            item.skill_file.display()
        )),
        SkillSyncState::NotInstalled | SkillSyncState::UpToDate => None,
    }
}

fn dedupe_destinations(destinations: Vec<(String, PathBuf)>) -> Vec<(String, PathBuf)> {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(destinations.len());
    for (label, dir) in destinations {
        let key = fs::canonicalize(&dir).unwrap_or_else(|_| dir.clone());
        if seen.insert(key) {
            out.push((label, dir));
        }
    }
    out
}

fn install_destinations(
    destinations: Vec<(String, PathBuf)>,
    force: bool,
) -> Result<Value, AppError> {
    let bundled_hash = bundled_skill_sha256();
    let mut installed = Vec::new();

    for (label, dir) in dedupe_destinations(destinations) {
        let inspected = inspect_target(&label, &dir, &bundled_hash);
        match inspected.state {
            SkillSyncState::NotInstalled => {
                fs::create_dir_all(&dir)?;
                fs::write(&inspected.skill_file, EMBEDDED_SKILL_MD)?;
                write_meta(&inspected.meta_file, &bundled_hash)?;
                installed.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "installed",
                    "version": bundled_skill_version(),
                }));
            }
            SkillSyncState::UpToDate => {
                // Adopt/refresh metadata for real directories so future upgrades remain seamless.
                if (!inspected.managed || inspected.meta_version_stale)
                    && !is_symlink_path(&dir)
                    && !is_symlink_path(&inspected.skill_file)
                {
                    let _ = write_meta(&inspected.meta_file, &bundled_hash);
                }
                installed.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "up_to_date",
                    "version": bundled_skill_version(),
                }));
            }
            SkillSyncState::Outdated => {
                // Managed unmodified older version: upgrade in-place without requiring --force.
                fs::write(&inspected.skill_file, EMBEDDED_SKILL_MD)?;
                write_meta(&inspected.meta_file, &bundled_hash)?;
                installed.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "updated",
                    "previous_version": inspected.installed_version,
                    "version": bundled_skill_version(),
                }));
            }
            SkillSyncState::Modified | SkillSyncState::Unmanaged => {
                if !force {
                    let detail = if inspected.state == SkillSyncState::Modified {
                        format!(
                            "Skill file at {} was locally modified since GlassProxy installed it.",
                            inspected.skill_file.display()
                        )
                    } else {
                        format!(
                            "Skill file already exists with different content at {}.",
                            inspected.skill_file.display()
                        )
                    };
                    return Err(AppError::coded(
                        "ALREADY_EXISTS",
                        detail,
                        Some(
                            "Pass `--force` to overwrite it with the bundled GlassProxy SKILL.md."
                                .into(),
                        ),
                    ));
                }
                fs::create_dir_all(&dir)?;
                fs::write(&inspected.skill_file, EMBEDDED_SKILL_MD)?;
                write_meta(&inspected.meta_file, &bundled_hash)?;
                installed.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "updated",
                    "previous_version": inspected.installed_version,
                    "version": bundled_skill_version(),
                }));
            }
        }
    }

    Ok(json!({
        "skill": SKILL_NAME,
        "version": bundled_skill_version(),
        "sha256": bundled_hash,
        "installed": installed,
    }))
}

pub fn install_skill(
    target: &str,
    custom_dir: Option<&Path>,
    force: bool,
) -> Result<Value, AppError> {
    let destinations = target_dirs(target, custom_dir)?;
    install_destinations(destinations, force)
}

fn inspect_destinations(destinations: Vec<(String, PathBuf)>) -> Value {
    let bundled_hash = bundled_skill_sha256();
    let inspected: Vec<InspectedSkillTarget> = destinations
        .into_iter()
        .map(|(label, dir)| inspect_target(&label, &dir, &bundled_hash))
        .collect();

    let installed_count = inspected
        .iter()
        .filter(|i| i.state != SkillSyncState::NotInstalled)
        .count();
    let outdated_count = inspected
        .iter()
        .filter(|i| i.state == SkillSyncState::Outdated)
        .count();
    let modified_count = inspected
        .iter()
        .filter(|i| matches!(i.state, SkillSyncState::Modified | SkillSyncState::Unmanaged))
        .count();
    let warnings: Vec<String> = inspected.iter().filter_map(warning_for_item).collect();

    json!({
        "skill": SKILL_NAME,
        "bundled_version": bundled_skill_version(),
        "bundled_sha256": bundled_hash,
        "installed_count": installed_count,
        "outdated_count": outdated_count,
        "modified_count": modified_count,
        "targets": inspected.iter().map(InspectedSkillTarget::to_json).collect::<Vec<_>>(),
        "warnings": warnings,
    })
}

pub fn skill_status(
    target: Option<&str>,
    custom_dir: Option<&Path>,
) -> Result<Value, AppError> {
    let destinations = match (target, custom_dir) {
        (_, Some(dir)) => vec![("custom".to_string(), dir.to_path_buf())],
        (Some(t), None) => target_dirs(t, None)?,
        (None, None) => target_dirs("all", None)?,
    };
    Ok(inspect_destinations(destinations))
}

fn update_destinations(
    destinations: Vec<(String, PathBuf)>,
    only_existing: bool,
    force: bool,
) -> Result<Value, AppError> {
    let bundled_hash = bundled_skill_sha256();
    let candidate_dirs = if only_existing {
        let existing: Vec<(String, PathBuf)> = destinations
            .into_iter()
            .filter(|(_, dir)| dir.join(SKILL_FILENAME).exists())
            .collect();
        dedupe_destinations(existing)
    } else {
        dedupe_destinations(destinations)
    };

    let mut results = Vec::new();
    let mut warnings = Vec::new();
    let mut updated_count = 0usize;
    let mut up_to_date_count = 0usize;
    let mut skipped_count = 0usize;

    for (label, dir) in candidate_dirs {
        let inspected = inspect_target(&label, &dir, &bundled_hash);
        match inspected.state {
            SkillSyncState::NotInstalled => {
                results.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "not_installed",
                }));
            }
            SkillSyncState::UpToDate => {
                if inspected.managed
                    && inspected.meta_version_stale
                    && !is_symlink_path(&dir)
                    && !is_symlink_path(&inspected.skill_file)
                {
                    let _ = write_meta(&inspected.meta_file, &bundled_hash);
                }
                up_to_date_count += 1;
                results.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "up_to_date",
                    "version": bundled_skill_version(),
                }));
            }
            SkillSyncState::Outdated => {
                fs::write(&inspected.skill_file, EMBEDDED_SKILL_MD)?;
                write_meta(&inspected.meta_file, &bundled_hash)?;
                updated_count += 1;
                results.push(json!({
                    "target": label,
                    "path": inspected.skill_file.to_string_lossy(),
                    "status": "updated",
                    "previous_version": inspected.installed_version,
                    "version": bundled_skill_version(),
                }));
            }
            SkillSyncState::Modified | SkillSyncState::Unmanaged => {
                if force {
                    fs::write(&inspected.skill_file, EMBEDDED_SKILL_MD)?;
                    write_meta(&inspected.meta_file, &bundled_hash)?;
                    updated_count += 1;
                    results.push(json!({
                        "target": label,
                        "path": inspected.skill_file.to_string_lossy(),
                        "status": "updated",
                        "previous_version": inspected.installed_version,
                        "version": bundled_skill_version(),
                    }));
                } else {
                    skipped_count += 1;
                    let skipped_status = if inspected.state == SkillSyncState::Modified {
                        "skipped_modified"
                    } else {
                        "skipped_unmanaged"
                    };
                    if let Some(w) = warning_for_item(&inspected) {
                        warnings.push(w);
                    }
                    results.push(json!({
                        "target": label,
                        "path": inspected.skill_file.to_string_lossy(),
                        "status": skipped_status,
                        "installed_version": inspected.installed_version,
                        "version": bundled_skill_version(),
                        "hint": "Pass `--force` to overwrite local changes with the bundled SKILL.md.",
                    }));
                }
            }
        }
    }

    Ok(json!({
        "skill": SKILL_NAME,
        "version": bundled_skill_version(),
        "updated_count": updated_count,
        "up_to_date_count": up_to_date_count,
        "skipped_count": skipped_count,
        "results": results,
        "warnings": warnings,
    }))
}

pub fn update_skill(
    target: Option<&str>,
    custom_dir: Option<&Path>,
    force: bool,
) -> Result<Value, AppError> {
    match (target, custom_dir) {
        (_, Some(dir)) => {
            update_destinations(vec![("custom".to_string(), dir.to_path_buf())], false, force)
        }
        (Some(t), None) => {
            let only_existing = t.trim().eq_ignore_ascii_case("all");
            update_destinations(target_dirs(t, None)?, only_existing, force)
        }
        (None, None) => update_destinations(target_dirs("all", None)?, true, force),
    }
}

fn doctor_summary_for_destinations(destinations: Vec<(String, PathBuf)>) -> Value {
    let bundled_hash = bundled_skill_sha256();
    let installed: Vec<InspectedSkillTarget> = dedupe_destinations(destinations)
        .into_iter()
        .map(|(label, dir)| inspect_target(&label, &dir, &bundled_hash))
        .filter(|item| item.state != SkillSyncState::NotInstalled)
        .collect();

    let outdated_count = installed
        .iter()
        .filter(|i| i.state == SkillSyncState::Outdated)
        .count();
    let modified_count = installed
        .iter()
        .filter(|i| matches!(i.state, SkillSyncState::Modified | SkillSyncState::Unmanaged))
        .count();
    let warnings: Vec<String> = installed.iter().filter_map(warning_for_item).collect();

    json!({
        "skill": SKILL_NAME,
        "bundled_version": bundled_skill_version(),
        "installed_count": installed.len(),
        "outdated_count": outdated_count,
        "modified_count": modified_count,
        "installations": installed.iter().map(InspectedSkillTarget::to_json).collect::<Vec<_>>(),
        "warnings": warnings,
    })
}

pub fn doctor_skill_summary() -> Value {
    match user_home_dir() {
        Ok(home) => doctor_summary_for_destinations(known_targets_in_home(&home)),
        Err(_) => json!({
            "skill": SKILL_NAME,
            "bundled_version": bundled_skill_version(),
            "installed_count": 0,
            "outdated_count": 0,
            "modified_count": 0,
            "installations": [],
            "warnings": [],
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "{prefix}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    fn write_simulated_managed_old_skill(dir: &Path, old_version: &str, old_content: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join(SKILL_FILENAME), old_content).unwrap();
        let meta = SkillInstallMeta {
            schema_version: SKILL_META_SCHEMA_VERSION,
            skill: SKILL_NAME.to_string(),
            version: old_version.to_string(),
            sha256: sha256_hex(old_content.as_bytes()),
        };
        fs::write(
            dir.join(SKILL_META_FILENAME),
            serde_json::to_string_pretty(&meta).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn skill_install_is_idempotent_protects_modified_and_supports_force() {
        let dir = unique_temp_dir("glassproxy-skill-unit");

        let first = install_skill("agents", Some(&dir), false).expect("initial install");
        assert_eq!(first["installed"][0]["status"], "installed");
        assert!(dir.join(SKILL_META_FILENAME).exists());

        let second = install_skill("agents", Some(&dir), false).expect("idempotent install");
        assert_eq!(second["installed"][0]["status"], "up_to_date");

        fs::write(dir.join(SKILL_FILENAME), "custom modified content").unwrap();
        let conflict =
            install_skill("agents", Some(&dir), false).expect_err("protect modified file");
        assert_eq!(conflict.code(), "ALREADY_EXISTS");

        let forced = install_skill("agents", Some(&dir), true).expect("force overwrite");
        assert_eq!(forced["installed"][0]["status"], "updated");
        assert_eq!(
            fs::read_to_string(dir.join(SKILL_FILENAME)).unwrap(),
            EMBEDDED_SKILL_MD
        );

        let bad = install_skill("unknown-agent", None, false).expect_err("invalid target");
        assert_eq!(bad.code(), "INVALID_ARGUMENTS");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn managed_outdated_skill_auto_upgrades_without_force() {
        let dir = unique_temp_dir("glassproxy-skill-outdated");
        write_simulated_managed_old_skill(&dir, "0.1.0", "# Old GlassProxy Skill v0.1.0\n");

        let status = skill_status(None, Some(&dir)).expect("status");
        assert_eq!(status["installed_count"], 1);
        assert_eq!(status["outdated_count"], 1);
        assert_eq!(status["targets"][0]["status"], "outdated");
        assert_eq!(status["targets"][0]["auto_updatable"], true);
        assert_eq!(status["targets"][0]["installed_version"], "0.1.0");
        assert_eq!(status["warnings"].as_array().unwrap().len(), 1);

        // `install` without `--force` upgrades unmodified older managed file seamlessly.
        let upgraded = install_skill("agents", Some(&dir), false).expect("auto upgrade on install");
        assert_eq!(upgraded["installed"][0]["status"], "updated");
        assert_eq!(upgraded["installed"][0]["previous_version"], "0.1.0");
        assert_eq!(
            fs::read_to_string(dir.join(SKILL_FILENAME)).unwrap(),
            EMBEDDED_SKILL_MD
        );

        let status_after = skill_status(None, Some(&dir)).expect("status after");
        assert_eq!(status_after["outdated_count"], 0);
        assert_eq!(status_after["targets"][0]["status"], "up_to_date");
        assert!(status_after["warnings"].as_array().unwrap().is_empty());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn update_scans_only_installed_targets_updates_outdated_and_protects_modified() {
        let root = unique_temp_dir("glassproxy-skill-multi");
        let agents_dir = root.join("agents");
        let claude_dir = root.join("claude");
        let cursor_dir = root.join("cursor"); // intentionally not installed
        let codex_dir = root.join("codex"); // unmanaged different content

        write_simulated_managed_old_skill(&agents_dir, "0.1.0", "# Old managed skill\n");
        write_simulated_managed_old_skill(&claude_dir, "0.1.0", "# Old managed skill\n");
        fs::write(claude_dir.join(SKILL_FILENAME), "# User customized skill\n").unwrap();
        fs::create_dir_all(&codex_dir).unwrap();
        fs::write(codex_dir.join(SKILL_FILENAME), "# External unmanaged skill\n").unwrap();

        let dests = vec![
            ("agents".to_string(), agents_dir.clone()),
            ("claude".to_string(), claude_dir.clone()),
            ("cursor".to_string(), cursor_dir.clone()),
            ("codex".to_string(), codex_dir.clone()),
        ];

        // Doctor summary reports all 3 installed targets and 3 actionable warnings.
        let doc = doctor_summary_for_destinations(dests.clone());
        assert_eq!(doc["installed_count"], 3);
        assert_eq!(doc["outdated_count"], 1);
        assert_eq!(doc["modified_count"], 2);
        assert_eq!(doc["warnings"].as_array().unwrap().len(), 3);

        // Update without --force: updates agents, skips claude & codex, never creates cursor.
        let upd = update_destinations(dests.clone(), true, false).expect("update non-force");
        assert_eq!(upd["updated_count"], 1);
        assert_eq!(upd["skipped_count"], 2);
        assert!(!cursor_dir.exists(), "update must not create uninstalled target dirs");
        assert_eq!(
            fs::read_to_string(agents_dir.join(SKILL_FILENAME)).unwrap(),
            EMBEDDED_SKILL_MD
        );
        assert_eq!(
            fs::read_to_string(claude_dir.join(SKILL_FILENAME)).unwrap(),
            "# User customized skill\n"
        );
        assert_eq!(
            fs::read_to_string(codex_dir.join(SKILL_FILENAME)).unwrap(),
            "# External unmanaged skill\n"
        );

        // Update with --force overwrites claude & codex while leaving cursor untouched.
        let forced = update_destinations(dests.clone(), true, true).expect("update force");
        assert_eq!(forced["updated_count"], 2);
        assert_eq!(forced["up_to_date_count"], 1);
        assert_eq!(forced["skipped_count"], 0);
        assert!(!cursor_dir.exists());
        assert_eq!(
            fs::read_to_string(claude_dir.join(SKILL_FILENAME)).unwrap(),
            EMBEDDED_SKILL_MD
        );
        assert_eq!(
            fs::read_to_string(codex_dir.join(SKILL_FILENAME)).unwrap(),
            EMBEDDED_SKILL_MD
        );

        let doc_after = doctor_summary_for_destinations(dests);
        assert_eq!(doc_after["installed_count"], 3);
        assert_eq!(doc_after["outdated_count"], 0);
        assert_eq!(doc_after["modified_count"], 0);
        assert!(doc_after["warnings"].as_array().unwrap().is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn legacy_matching_skill_is_adopted_into_managed_metadata_on_install() {
        let dir = unique_temp_dir("glassproxy-skill-legacy");
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join(SKILL_FILENAME), EMBEDDED_SKILL_MD).unwrap();
        assert!(!dir.join(SKILL_META_FILENAME).exists());

        let status = skill_status(None, Some(&dir)).expect("legacy status");
        assert_eq!(status["targets"][0]["status"], "up_to_date");
        assert_eq!(status["targets"][0]["managed"], false);

        let res = install_skill("agents", Some(&dir), false).expect("adopt metadata");
        assert_eq!(res["installed"][0]["status"], "up_to_date");
        assert!(dir.join(SKILL_META_FILENAME).exists());

        let status_after = skill_status(None, Some(&dir)).expect("managed status");
        assert_eq!(status_after["targets"][0]["managed"], true);

        let _ = fs::remove_dir_all(&dir);
    }
}
