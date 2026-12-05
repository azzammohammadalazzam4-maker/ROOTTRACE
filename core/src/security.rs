//! Local security posture checks.
//!
//! This module does not replace the source scanners. It audits the
//! ROOTTRACE-side safety posture of a project: whether host execution is
//! enabled, whether secret-bearing files are tracked, whether package
//! lifecycle scripts are present, and whether sensitive paths escape the
//! project root. All checks are deterministic and file-system based.

use crate::error::{Result, RtError};
use crate::model::{FileEntry, ProjectSettings, Severity};
use crate::util::{is_secret_filename, now_rfc3339, secure_join};
use serde::{Deserialize, Serialize};
use std::path::Path;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityCheck {
    pub id: String,
    pub title: String,
    pub status: String,
    pub severity: Severity,
    pub detail: String,
    pub remediation: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityAudit {
    pub score: i32,
    pub checks: Vec<SecurityCheck>,
    pub notes: Vec<String>,
    pub generated_at: String,
}

fn check(
    id: &str,
    title: &str,
    status: &str,
    severity: Severity,
    detail: impl Into<String>,
    remediation: impl Into<String>,
) -> SecurityCheck {
    SecurityCheck {
        id: id.into(),
        title: title.into(),
        status: status.into(),
        severity,
        detail: detail.into(),
        remediation: remediation.into(),
    }
}

/// Resolve a project-relative path and refuse traversal outside the root.
pub fn resolve_in_project(root: &Path, relative: &str) -> Result<std::path::PathBuf> {
    let joined = secure_join(root, Path::new(relative))?;
    if !joined.starts_with(root) {
        return Err(RtError::Security(format!(
            "path escapes the project root: {relative}"
        )));
    }
    Ok(joined)
}

/// Audit a project using the already-scanned file inventory.
///
/// `files` is deliberately the scan result rather than a fresh walk so the
/// audit is consistent with the rest of ROOTTRACE and cannot be fooled by a
/// file changing between two independent walks.
pub fn audit_project(
    root: &Path,
    files: &[FileEntry],
    settings: &ProjectSettings,
) -> SecurityAudit {
    let mut checks: Vec<SecurityCheck> = Vec::new();
    let mut notes: Vec<String> = vec![
        "This audit reports configuration and repository-level signals. It is not a penetration test and does not prove that an application is secure."
            .into(),
    ];

    if settings.allow_host_execution {
        checks.push(check(
            "execution.host-approved",
            "Host execution is enabled",
            "warn",
            Severity::High,
            "Project settings allow running project commands as a normal host process. A host process is not sandboxed: it can read the user's files and use the network.",
            "Prefer Docker isolation. Disable host execution again after the diagnostic session.",
        ));
    } else {
        checks.push(check(
            "execution.host-approved",
            "Host execution is disabled",
            "pass",
            Severity::Info,
            "Project commands cannot run as a host process unless the user changes settings.",
            "No action needed.",
        ));
    }

    if settings.use_docker {
        let docker = crate::runtime::docker_available();
        checks.push(check(
            "execution.docker",
            "Docker requested",
            if docker { "pass" } else { "fail" },
            if docker { Severity::Info } else { Severity::Medium },
            if docker {
                "Docker is available. Containers are started with a memory limit, a CPU limit and network access disabled unless explicitly enabled."
                    .to_string()
            } else {
                "Docker is selected in project settings but was not found. ROOTTRACE will refuse to silently run the command on the host.".to_string()
            },
            if docker {
                "No action needed."
            } else {
                "Install Docker Desktop or switch to an explicitly approved host run."
            },
        ));
    }

    let secret_files: Vec<&FileEntry> = files
        .iter()
        .filter(|f| f.is_secret || is_secret_filename(f.path.rsplit('/').next().unwrap_or("")))
        .collect();
    if secret_files.is_empty() {
        checks.push(check(
            "repo.secret-files",
            "No secret-bearing file names in the scan",
            "pass",
            Severity::Info,
            "The inventory contains no common secret file names such as .env, private keys or credential stores.",
            "No action needed.",
        ));
    } else {
        let names: Vec<String> = secret_files
            .iter()
            .take(12)
            .map(|f| f.path.clone())
            .collect();
        checks.push(check(
            "repo.secret-files",
            "Secret-bearing files detected",
            "warn",
            Severity::High,
            format!(
                "{} secret-like file(s) are present: {}. Their contents were not parsed into the report.",
                secret_files.len(),
                names.join(", ")
            ),
            "Keep secret files outside the repository, add them to .gitignore, and rotate any value that may have been committed.",
        ));
    }

    let gitignore = root.join(".gitignore");
    if gitignore.exists() {
        match std::fs::read_to_string(&gitignore) {
            Ok(text) => {
                let lower = text.to_ascii_lowercase();
                let covers_env = lower.lines().any(|l| {
                    let l = l.trim();
                    l == ".env" || l == ".env*" || l.starts_with(".env") || l.contains("*.pem")
                });
                checks.push(check(
                    "repo.gitignore-secrets",
                    ".gitignore coverage for secrets",
                    if covers_env { "pass" } else { "warn" },
                    if covers_env { Severity::Info } else { Severity::Medium },
                    if covers_env {
                        ".gitignore appears to cover .env or key material."
                    } else {
                        ".gitignore exists but does not obviously ignore .env or key material."
                    },
                    "Add .env, .env.*, *.pem and local credential stores to .gitignore.",
                ));
            }
            Err(e) => notes.push(format!("could not read .gitignore: {e}")),
        }
    } else {
        checks.push(check(
            "repo.gitignore",
            "No .gitignore",
            "warn",
            Severity::Low,
            "No .gitignore was found at the project root.",
            "Add a .gitignore that excludes build output, local state and secret files.",
        ));
    }

    check_package_scripts(root, &mut checks);
    check_manifest_versions(files, &mut checks);
    check_path_safety(root, files, &mut checks);

    let mut score = 100i32;
    for c in &checks {
        match c.status.as_str() {
            "fail" => score -= c.severity.weight() * 2,
            "warn" => score -= c.severity.weight(),
            _ => {}
        }
    }
    score = score.clamp(0, 100);

    notes.push(format!(
        "Audited {} inventoried files. Secret values were never copied into this audit.",
        files.len()
    ));

    SecurityAudit {
        score,
        checks,
        notes,
        generated_at: now_rfc3339(),
    }
}

fn check_package_scripts(root: &Path, checks: &mut Vec<SecurityCheck>) {
    let manifest = root.join("package.json");
    if !manifest.exists() {
        return;
    }
    let result = std::fs::read_to_string(&manifest).and_then(|text| {
        serde_json::from_str::<serde_json::Value>(&text)
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
    });
    match result {
        Ok(value) => {
            let scripts = value.get("scripts").and_then(|v| v.as_object());
            let mut lifecycle = Vec::new();
            if let Some(scripts) = scripts {
                for name in ["preinstall", "install", "postinstall", "prepare"] {
                    if let Some(cmd) = scripts.get(name).and_then(|v| v.as_str()) {
                        lifecycle.push(format!("{name}: {cmd}"));
                    }
                }
            }
            if lifecycle.is_empty() {
                checks.push(check(
                    "supply-chain.package-scripts",
                    "No npm lifecycle scripts",
                    "pass",
                    Severity::Info,
                    "package.json has no preinstall, install, postinstall or prepare scripts.",
                    "No action needed.",
                ));
            } else {
                checks.push(check(
                    "supply-chain.package-scripts",
                    "npm lifecycle scripts execute automatically",
                    "warn",
                    Severity::Medium,
                    format!(
                        "package.json defines lifecycle scripts that run during dependency installation: {}",
                        lifecycle.join("; ")
                    ),
                    "Review these scripts before installing dependencies. Install with --ignore-scripts when they are not required.",
                ));
            }
        }
        Err(e) => checks.push(check(
            "supply-chain.package-scripts",
            "package.json could not be parsed",
            "warn",
            Severity::Low,
            format!("package.json could not be read as JSON: {e}"),
            "Fix package.json so dependency tooling can inspect it reliably.",
        )),
    }
}

fn check_manifest_versions(files: &[FileEntry], checks: &mut Vec<SecurityCheck>) {
    let lockfiles: Vec<&FileEntry> = files
        .iter()
        .filter(|f| {
            matches!(
                f.path.rsplit('/').next().unwrap_or(""),
                "package-lock.json"
                    | "yarn.lock"
                    | "pnpm-lock.yaml"
                    | "Cargo.lock"
                    | "poetry.lock"
                    | "Pipfile.lock"
                    | "go.sum"
            )
        })
        .collect();
    if lockfiles.is_empty() {
        checks.push(check(
            "supply-chain.lockfile",
            "No dependency lockfile",
            "warn",
            Severity::Low,
            "No common lockfile was found. Dependency versions may not be reproducible.",
            "Commit the ecosystem lockfile and use a frozen/locked install in CI.",
        ));
    } else {
        checks.push(check(
            "supply-chain.lockfile",
            "Dependency lockfile present",
            "pass",
            Severity::Info,
            format!(
                "Lockfile(s) found: {}",
                lockfiles
                    .iter()
                    .map(|f| f.path.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            "No action needed.",
        ));
    }
}

fn check_path_safety(root: &Path, files: &[FileEntry], checks: &mut Vec<SecurityCheck>) {
    let root = match root.canonicalize() {
        Ok(r) => r,
        Err(e) => {
            checks.push(check(
                "paths.root",
                "Project root could not be resolved",
                "fail",
                Severity::High,
                format!("The project root could not be canonicalized: {e}"),
                "Choose an existing local directory.",
            ));
            return;
        }
    };
    let mut bad = Vec::new();
    for f in files.iter().take(20_000) {
        if let Ok(p) = secure_join(&root, Path::new(&f.path)) {
            if !p.starts_with(&root) {
                bad.push(f.path.clone());
            }
        } else {
            bad.push(f.path.clone());
        }
    }
    if bad.is_empty() {
        checks.push(check(
            "paths.inventory",
            "Inventory paths stay inside the project",
            "pass",
            Severity::Info,
            "Every inventoried path resolves inside the project root.",
            "No action needed.",
        ));
    } else {
        checks.push(check(
            "paths.inventory",
            "Inventory contains unsafe paths",
            "fail",
            Severity::Critical,
            format!(
                "{} inventoried path(s) escaped the project root, for example: {}",
                bad.len(),
                bad.iter().take(5).cloned().collect::<Vec<_>>().join(", ")
            ),
            "Do not open or execute these files. Re-scan after removing the unsafe paths.",
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn rejects_traversal() {
        let dir = tempfile::tempdir().unwrap();
        assert!(resolve_in_project(dir.path(), "../outside.txt").is_err());
        assert!(resolve_in_project(dir.path(), "src/main.rs").is_ok());
    }

    #[test]
    fn audit_flags_host_execution() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join(".gitignore"), ".env\n").unwrap();
        let settings = ProjectSettings {
            allow_host_execution: true,
            ..Default::default()
        };
        let audit = audit_project(dir.path(), &[], &settings);
        assert!(audit.checks.iter().any(|c| c.id == "execution.host-approved" && c.status == "warn"));
        assert!(audit.score < 100);
    }
}
