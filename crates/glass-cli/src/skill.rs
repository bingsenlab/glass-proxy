use std::fs;
use std::path::{Path, PathBuf};

use glass_core::error::AppError;
use serde_json::{json, Value};

pub const EMBEDDED_SKILL_MD: &str = include_str!("../../../skills/glass-proxy/SKILL.md");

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

fn target_dirs(target: &str, custom_dir: Option<&Path>) -> Result<Vec<(String, PathBuf)>, AppError> {
    if let Some(dir) = custom_dir {
        return Ok(vec![("custom".to_string(), dir.to_path_buf())]);
    }
    let home = user_home_dir()?;
    let all_targets = vec![
        ("agents", home.join(".agents").join("skills").join("glass-proxy")),
        ("claude", home.join(".claude").join("skills").join("glass-proxy")),
        ("cursor", home.join(".cursor").join("skills").join("glass-proxy")),
        ("codex", home.join(".codex").join("skills").join("glass-proxy")),
    ];
    let norm = target.trim().to_ascii_lowercase();
    if norm == "all" {
        return Ok(all_targets
            .into_iter()
            .map(|(k, p)| (k.to_string(), p))
            .collect());
    }
    for (k, p) in all_targets {
        if k == norm {
            return Ok(vec![(k.to_string(), p)]);
        }
    }
    Err(AppError::coded(
        "INVALID_ARGUMENTS",
        format!("Unsupported skill target '{target}'. Use agents, claude, cursor, codex, or all."),
        None,
    ))
}

pub fn install_skill(
    target: &str,
    custom_dir: Option<&Path>,
    force: bool,
) -> Result<Value, AppError> {
    let destinations = target_dirs(target, custom_dir)?;
    let mut installed = Vec::new();

    for (label, dir) in destinations {
        fs::create_dir_all(&dir)?;
        let skill_file = dir.join("SKILL.md");
        let existed = skill_file.exists();
        if existed && !force {
            let existing = fs::read_to_string(&skill_file).unwrap_or_default();
            if existing == EMBEDDED_SKILL_MD {
                installed.push(json!({
                    "target": label,
                    "path": skill_file.to_string_lossy(),
                    "status": "up_to_date",
                }));
                continue;
            }
            return Err(AppError::coded(
                "ALREADY_EXISTS",
                format!(
                    "Skill file already exists with different content at {}.",
                    skill_file.display()
                ),
                Some("Pass `--force` to overwrite it with the bundled GlassProxy SKILL.md.".into()),
            ));
        }
        fs::write(&skill_file, EMBEDDED_SKILL_MD)?;
        installed.push(json!({
            "target": label,
            "path": skill_file.to_string_lossy(),
            "status": if existed { "updated" } else { "installed" },
        }));
    }

    Ok(json!({
        "skill": "glass-proxy",
        "version": env!("CARGO_PKG_VERSION"),
        "installed": installed,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn skill_install_is_idempotent_protects_modified_and_supports_force() {
        let dir = std::env::temp_dir().join(format!(
            "glassproxy-skill-unit-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);

        let first = install_skill("agents", Some(&dir), false).expect("initial install");
        assert_eq!(first["installed"][0]["status"], "installed");

        let second = install_skill("agents", Some(&dir), false).expect("idempotent install");
        assert_eq!(second["installed"][0]["status"], "up_to_date");

        fs::write(dir.join("SKILL.md"), "custom modified content").unwrap();
        let conflict = install_skill("agents", Some(&dir), false).expect_err("protect modified file");
        assert_eq!(conflict.code(), "ALREADY_EXISTS");

        let forced = install_skill("agents", Some(&dir), true).expect("force overwrite");
        assert_eq!(forced["installed"][0]["status"], "updated");
        assert_eq!(
            fs::read_to_string(dir.join("SKILL.md")).unwrap(),
            EMBEDDED_SKILL_MD
        );

        let bad = install_skill("unknown-agent", None, false).expect_err("invalid target");
        assert_eq!(bad.code(), "INVALID_ARGUMENTS");

        let _ = fs::remove_dir_all(&dir);
    }
}
