//! Isolated verification of repair proposals.
//!
//! Verification never patches the original project. It makes a temporary copy,
//! patches the copy, runs the project's test command on an unpatched baseline
//! copy and on the patched copy, and records exactly what happened. A test
//! that passed before the patch does not prove causation; that case is labelled
//! `partially_verified` rather than `verified`.

use crate::error::{Result, RtError};
use crate::model::{Check, RepairProposal, RunSession, Verification, VerificationStatus};
use crate::runtime::{run_profile, RunRequest};
use crate::util::{now_rfc3339, truncate};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Debug, Clone)]
pub struct VerifyOptions {
    pub command: String,
    pub timeout_secs: u64,
    pub use_docker: bool,
    pub docker_image: String,
    pub docker_network: bool,
    pub allow_host: bool,
    pub allow_shell: bool,
    pub include_dependencies: bool,
    pub max_copy_bytes: u64,
    pub keep_temp: bool,
}

impl Default for VerifyOptions {
    fn default() -> Self {
        Self {
            command: String::new(),
            timeout_secs: 120,
            use_docker: false,
            docker_image: "node:20-alpine".into(),
            docker_network: false,
            allow_host: false,
            allow_shell: false,
            include_dependencies: false,
            max_copy_bytes: 2_000_000_000,
            keep_temp: false,
        }
    }
}

fn heavy_dir(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        ".git"
            | "node_modules"
            | "target"
            | "dist"
            | "build"
            | "out"
            | "coverage"
            | ".next"
            | ".nuxt"
            | ".svelte-kit"
            | ".venv"
            | "venv"
            | "env"
            | "__pycache__"
            | ".pytest_cache"
            | ".mypy_cache"
            | ".ruff_cache"
            | ".gradle"
            | ".turbo"
            | ".cache"
            | "bin"
            | "obj"
            | ".roottrace-backups"
    )
}

fn copy_project(src: &Path, dst: &Path, include_dependencies: bool) -> Result<u64> {
    std::fs::create_dir_all(dst)?;
    let walker = walkdir::WalkDir::new(src)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            if e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if !include_dependencies && heavy_dir(&name) {
                    return false;
                }
                if include_dependencies
                    && matches!(
                        name.to_ascii_lowercase().as_str(),
                        ".git" | "target" | ".roottrace-backups"
                    )
                {
                    return false;
                }
            }
            true
        });
    let mut total = 0u64;
    for entry in walker {
        let entry = entry.map_err(|e| RtError::Io(std::io::Error::other(e.to_string())))?;
        if entry.path() == src {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(src)
            .map_err(|_| RtError::Security("copy path escaped source".into()))?;
        let target = dst.join(rel);
        if entry.file_type().is_dir() {
            std::fs::create_dir_all(&target)?;
            continue;
        }
        if entry.file_type().is_symlink() {
            continue;
        }
        let meta = entry
            .metadata()
            .map_err(|e| RtError::Io(std::io::Error::other(e.to_string())))?;
        total = total.saturating_add(meta.len());
        if total > 2_500_000_000 {
            return Err(RtError::InvalidInput(
                "verification copy exceeded 2.5 GB safety limit".into(),
            ));
        }
        if let Some(parent) = target.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::copy(entry.path(), &target)?;
    }
    Ok(total)
}

fn session_check(name: &str, session: &RunSession) -> Check {
    let ok = matches!(session.status, crate::model::SessionStatus::Passed);
    Check {
        name: name.into(),
        status: if ok { "passed" } else { "failed" }.into(),
        detail: format!(
            "exit={:?}, status={}, duration={} ms, isolation={}{}",
            session.exit_code,
            session.status.as_str(),
            session.duration_ms,
            session.isolation,
            if session.timed_out { ", timed out" } else { "" }
        ),
    }
}

fn cleanup(root: &Path) {
    let _ = std::fs::remove_dir_all(root);
}

/// Copy, patch and execute in temporary directories. The original project
/// directory is only read, never written.
pub fn verify(
    root: &Path,
    proposal: &RepairProposal,
    options: &VerifyOptions,
) -> Result<Verification> {
    let started = Instant::now();
    let root = root
        .canonicalize()
        .map_err(|_| RtError::InvalidPath("project root not found".into()))?;
    if proposal.edits.is_empty() {
        return Ok(Verification {
            id: uuid::Uuid::new_v4().to_string(),
            status: VerificationStatus::NotTestable,
            checks: vec![Check {
                name: "repair".into(),
                status: "not_testable".into(),
                detail: "the proposal contains no executable edit".into(),
            }],
            notes: vec!["Nothing was executed.".into()],
            baseline_exit: None,
            patched_exit: None,
            baseline_output: String::new(),
            patched_output: String::new(),
            duration_ms: started.elapsed().as_millis() as u64,
            isolation: "none".into(),
            created_at: now_rfc3339(),
        });
    }

    let base = std::env::temp_dir().join(format!(
        "roottrace-verify-{}",
        uuid::Uuid::new_v4()
    ));
    let baseline_dir = base.join("baseline");
    let patched_dir = base.join("patched");
    let backup_dir = base.join("backups");
    let mut checks: Vec<Check> = Vec::new();
    let mut notes: Vec<String> = vec![
        "The original project was not modified. Both the baseline and patched trees are temporary copies."
            .into(),
        "A passing test after the patch is only evidence that the test suite passes; it proves the repair only when the same command failed on the baseline copy."
            .into(),
    ];

    let copy_result = (|| -> Result<u64> {
        let a = copy_project(&root, &baseline_dir, options.include_dependencies)?;
        let b = copy_project(&root, &patched_dir, options.include_dependencies)?;
        Ok(a.max(b))
    })();
    let copied = match copy_result {
        Ok(n) => {
            checks.push(Check {
                name: "temporary copies".into(),
                status: "passed".into(),
                detail: format!("{n} source bytes copied to temporary baseline and patched trees"),
            });
            true
        }
        Err(e) => {
            checks.push(Check {
                name: "temporary copies".into(),
                status: "failed".into(),
                detail: e.to_string(),
            });
            false
        }
    };

    let mut patched_proposal = proposal.clone();
    let patch_ok = if copied {
        let include_note = if !options.include_dependencies {
            " Heavy directories such as node_modules and target were excluded from the copies; tests that require installed dependencies may fail for that reason."
        } else {
            " Heavy dependency directories were included in the copies."
        };
        notes.push(include_note.into());
        match crate::repair::apply(&patched_dir, &mut patched_proposal, &backup_dir) {
            Ok(_) => {
                checks.push(Check {
                    name: "patch applied to copy".into(),
                    status: "passed".into(),
                    detail: "every edited line matched exactly".into(),
                });
                true
            }
            Err(e) => {
                checks.push(Check {
                    name: "patch applied to copy".into(),
                    status: "failed".into(),
                    detail: e.to_string(),
                });
                false
            }
        }
    } else {
        false
    };

    let mut baseline: Option<RunSession> = None;
    let mut patched: Option<RunSession> = None;
    let mut baseline_exit = None;
    let mut patched_exit = None;

    if patch_ok && !options.command.trim().is_empty() {
        let baseline_session = run_profile(RunRequest {
            project_id: &proposal.project_id,
            root: &baseline_dir,
            command: &options.command,
            timeout_secs: options.timeout_secs,
            cancel: None,
            on_chunk: None,
            use_docker: options.use_docker,
            docker_image: &options.docker_image,
            docker_network: options.docker_network,
            allow_host: options.allow_host,
            allow_shell: options.allow_shell,
        })?;
        checks.push(session_check("baseline command", &baseline_session));
        baseline_exit = baseline_session.exit_code;
        baseline = Some(baseline_session);

        let patched_session = run_profile(RunRequest {
            project_id: &proposal.project_id,
            root: &patched_dir,
            command: &options.command,
            timeout_secs: options.timeout_secs,
            cancel: None,
            on_chunk: None,
            use_docker: options.use_docker,
            docker_image: &options.docker_image,
            docker_network: options.docker_network,
            allow_host: options.allow_host,
            allow_shell: options.allow_shell,
        })?;
        checks.push(session_check("patched command", &patched_session));
        patched_exit = patched_session.exit_code;
        patched = Some(patched_session);
    } else if options.command.trim().is_empty() {
        checks.push(Check {
            name: "test command".into(),
            status: "not_testable".into(),
            detail: "no test command is configured for this project".into(),
        });
        notes.push(
            "Configure a test command to verify behavior; ROOTTRACE will not invent one or claim a verification without running it."
                .into(),
        );
    }

    let status = if !patch_ok || !copied {
        VerificationStatus::Failed
    } else if baseline.is_none() || patched.is_none() {
        VerificationStatus::NotTestable
    } else {
        let b_ok = baseline
            .as_ref()
            .map(|s| matches!(s.status, crate::model::SessionStatus::Passed))
            .unwrap_or(false);
        let p_ok = patched
            .as_ref()
            .map(|s| matches!(s.status, crate::model::SessionStatus::Passed))
            .unwrap_or(false);
        let p_err = patched
            .as_ref()
            .map(|s| matches!(s.status, crate::model::SessionStatus::Error))
            .unwrap_or(false);
        if p_err {
            VerificationStatus::NotTestable
        } else if p_ok && !b_ok {
            VerificationStatus::Verified
        } else if p_ok && b_ok {
            VerificationStatus::PartiallyVerified
        } else {
            VerificationStatus::Failed
        }
    };

    if status == VerificationStatus::PartiallyVerified {
        notes.push(
            "The baseline command already passed. The patch did not change the observed test outcome, so ROOTTRACE records partial verification only."
                .into(),
        );
    }
    if status == VerificationStatus::Failed && patch_ok && copied {
        notes.push("The patched command did not pass; the repair is not verified.".into());
    }

    let baseline_output = baseline
        .as_ref()
        .map(|s| {
            truncate(
                &format!(
                    "{}{}",
                    s.stdout,
                    if s.stderr.is_empty() {
                        String::new()
                    } else {
                        format!("\n[stderr]\n{}", s.stderr)
                    }
                ),
                20_000,
            )
        })
        .unwrap_or_default();
    let patched_output = patched
        .as_ref()
        .map(|s| {
            truncate(
                &format!(
                    "{}{}",
                    s.stdout,
                    if s.stderr.is_empty() {
                        String::new()
                    } else {
                        format!("\n[stderr]\n{}", s.stderr)
                    }
                ),
                20_000,
            )
        })
        .unwrap_or_default();
    let isolation = patched
        .as_ref()
        .map(|s| s.isolation.clone())
        .or_else(|| baseline.as_ref().map(|s| s.isolation.clone()))
        .unwrap_or_else(|| "none".into());

    if options.keep_temp {
        notes.push(format!(
            "Temporary verification tree retained at: {}",
            base.display()
        ));
    } else {
        cleanup(&base);
    }

    Ok(Verification {
        id: uuid::Uuid::new_v4().to_string(),
        status,
        checks,
        notes,
        baseline_exit,
        patched_exit,
        baseline_output,
        patched_output,
        duration_ms: started.elapsed().as_millis() as u64,
        isolation,
        created_at: now_rfc3339(),
    })
}

pub fn record(storage: &crate::storage::Storage, mut proposal: RepairProposal, verification: Verification) -> Result<RepairProposal> {
    proposal.verification = Some(verification.clone());
    proposal.status = match verification.status {
        VerificationStatus::Verified => crate::model::RepairStatus::TestedVerified,
        VerificationStatus::PartiallyVerified => crate::model::RepairStatus::TestedPartial,
        VerificationStatus::Failed => crate::model::RepairStatus::TestFailed,
        VerificationStatus::NotTestable => crate::model::RepairStatus::NotTestable,
    };
    storage.save_repair(&proposal)?;
    Ok(proposal)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Edit;

    #[test]
    fn excludes_heavy_directories() {
        let src = tempfile::tempdir().unwrap();
        let dst = tempfile::tempdir().unwrap();
        std::fs::write(src.path().join("a.txt"), "a").unwrap();
        std::fs::create_dir_all(src.path().join("node_modules/x")).unwrap();
        std::fs::write(src.path().join("node_modules/x/b.txt"), "b").unwrap();
        copy_project(src.path(), dst.path(), false).unwrap();
        assert!(dst.path().join("a.txt").exists());
        assert!(!dst.path().join("node_modules").exists());
    }

    #[test]
    fn refuses_empty_repair() {
        let dir = tempfile::tempdir().unwrap();
        let proposal = RepairProposal {
            id: "r".into(),
            project_id: "p".into(),
            finding_id: "f".into(),
            title: "x".into(),
            rationale: String::new(),
            risk: crate::model::Severity::Low,
            patch: String::new(),
            edits: Vec::<Edit>::new(),
            files: Vec::new(),
            side_effects: Vec::new(),
            status: crate::model::RepairStatus::Proposed,
            verification: None,
            backup_paths: Vec::new(),
            created_at: String::new(),
            applied_at: None,
        };
        let v = verify(dir.path(), &proposal, &VerifyOptions::default()).unwrap();
        assert_eq!(v.status, VerificationStatus::NotTestable);
    }
}
