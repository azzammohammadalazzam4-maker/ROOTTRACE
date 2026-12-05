//! Conservative, deterministic repair proposals.
//!
//! ROOTTRACE only proposes a repair when the edit is local, syntactically
//! recognizable and can be re-applied to the exact source line. It never
//! invents a refactor. The repair is applied to a backup-protected copy of the
//! file; the original is written only after every edit has been validated.

use crate::error::{Result, RtError};
use crate::model::{Edit, Finding, RepairProposal, RepairStatus, Severity};
use crate::util::{now_rfc3339, rt_id, secure_join};
use once_cell::sync::Lazy;
use regex::Regex;
use std::path::{Path, PathBuf};

static BARE_EXCEPT: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"^(\s*)except\s*:").expect("bare except"));

pub fn propose(root: &Path, finding: &Finding) -> Result<Option<RepairProposal>> {
    let rel = finding.file_path.trim_start_matches('/');
    if rel.is_empty() || rel.contains("..") {
        return Ok(None);
    }
    let path = secure_join(root, Path::new(rel))?;
    if !path.is_file() {
        return Ok(None);
    }
    let content = std::fs::read_to_string(&path)?;
    let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
    let lines: Vec<&str> = content
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .collect();
    let idx = finding.line.saturating_sub(1) as usize;
    if idx >= lines.len() {
        return Ok(None);
    }
    let original_line = lines[idx];
    let mut edit: Option<Edit> = None;
    let mut rationale = String::new();
    let mut side_effects: Vec<String> = Vec::new();
    let mut risk = finding.severity;

    match finding.rule_id.as_str() {
        "maintainability.debugger" => {
            if original_line.contains("debugger") {
                edit = Some(Edit {
                    file: rel.to_string(),
                    line: finding.line,
                    old: original_line.to_string(),
                    new: String::new(),
                });
                rationale = "Remove a standalone `debugger` statement. It only affects development tooling and is not required at runtime.".into();
                side_effects.push("The source line is deleted; surrounding indentation and line numbers below it shift by one.".into());
                risk = Severity::Low;
            }
        }
        "logic.bare-except" => {
            if let Some(cap) = BARE_EXCEPT.captures(original_line) {
                let indent = cap.get(1).map(|m| m.as_str()).unwrap_or("");
                let new_line = format!("{}except Exception:{}", indent, &original_line[cap.get(0).map(|m| m.end()).unwrap_or(0)..]);
                if new_line != original_line {
                    edit = Some(Edit {
                        file: rel.to_string(),
                        line: finding.line,
                        old: original_line.to_string(),
                        new: new_line,
                    });
                    rationale = "Replace a bare `except:` with `except Exception:` so process-control exceptions such as KeyboardInterrupt and SystemExit are not swallowed.".into();
                    side_effects.push("Exceptions that do not derive from Exception (for example KeyboardInterrupt) are now propagated.".into());
                    risk = Severity::Low;
                }
            }
        }
        "maintainability.unused-import" => {
            let name = finding
                .title
                .strip_prefix("Unused import: ")
                .unwrap_or("")
                .trim();
            if !name.is_empty() {
                if let Some(new_line) = remove_import_name(original_line, name) {
                    edit = Some(Edit {
                        file: rel.to_string(),
                        line: finding.line,
                        old: original_line.to_string(),
                        new: new_line,
                    });
                    rationale = format!(
                        "Remove the statically unused import `{name}`. The static analysis found no reference to it in this file."
                    );
                    side_effects.push(
                        "If the import existed only for a side effect, that side effect will no longer run. Review before applying."
                            .into(),
                    );
                    if finding.confidence < 0.8 {
                        risk = Severity::Medium;
                        side_effects.push(format!(
                            "Detection confidence is {:.0}%; verify that the name is not used dynamically.",
                            finding.confidence * 100.0
                        ));
                    }
                }
            }
        }
        "security.weak-hash" => {
            let mut new_line = original_line.to_string();
            for (old, new) in [
                ("hashlib.md5(", "hashlib.sha256("),
                ("hashlib.sha1(", "hashlib.sha256("),
                ("createHash('md5')", "createHash('sha256')"),
                ("createHash(\"md5\")", "createHash(\"sha256\")"),
                ("createHash('sha1')", "createHash('sha256')"),
                ("createHash(\"sha1\")", "createHash(\"sha256\")"),
                ("MessageDigest.getInstance(\"MD5\")", "MessageDigest.getInstance(\"SHA-256\")"),
                ("MessageDigest.getInstance(\"SHA-1\")", "MessageDigest.getInstance(\"SHA-256\")"),
                ("MD5.create()", "SHA256.create()"),
            ] {
                new_line = new_line.replace(old, new);
            }
            if new_line != original_line {
                edit = Some(Edit {
                    file: rel.to_string(),
                    line: finding.line,
                    old: original_line.to_string(),
                    new: new_line,
                });
                rationale = "Replace a weak hash algorithm with SHA-256 in a recognized hash-construction call.".into();
                side_effects.push(
                    "Existing stored hashes will not match the new algorithm. This is a compatibility change; migrate or re-hash data deliberately."
                        .into(),
                );
                risk = Severity::Medium;
            }
        }
        "security.insecure-http" => {
            if original_line.contains("http://")
                && !original_line.contains("localhost")
                && !original_line.contains("127.0.0.1")
                && !original_line.contains("0.0.0.0")
                && !original_line.contains("::1")
            {
                let new_line = original_line.replace("http://", "https://");
                edit = Some(Edit {
                    file: rel.to_string(),
                    line: finding.line,
                    old: original_line.to_string(),
                    new: new_line,
                });
                rationale = "Upgrade a non-local HTTP URL literal to HTTPS.".into();
                side_effects.push(
                    "The remote endpoint must actually support TLS, otherwise requests will fail or certificates may be rejected."
                        .into(),
                );
                risk = Severity::Medium;
            }
        }
        _ => {}
    }

    let Some(edit) = edit else {
        return Ok(None);
    };
    let patch = unified_patch(&edit);
    let id = rt_id(&[
        &finding.project_id,
        "repair",
        &finding.id,
        &edit.file,
        &edit.line.to_string(),
        &edit.old,
        &edit.new,
    ]);
    Ok(Some(RepairProposal {
        id,
        project_id: finding.project_id.clone(),
        finding_id: finding.id.clone(),
        title: format!("Repair: {}", finding.title),
        rationale: format!(
            "{rationale} Generated from a deterministic rule; no model or remote service was involved. Line ending style ({}) is preserved.",
            if eol == "\r\n" { "CRLF" } else { "LF" }
        ),
        risk,
        patch,
        files: vec![rel.to_string()],
        edits: vec![edit],
        side_effects,
        status: RepairStatus::Proposed,
        verification: None,
        backup_paths: Vec::new(),
        created_at: now_rfc3339(),
        applied_at: None,
    }))
}

fn remove_import_name(line: &str, name: &str) -> Option<String> {
    let trimmed = line.trim();
    if trimmed.is_empty() {
        return None;
    }
    // JavaScript / TypeScript named import: import { a, b } from "x";
    if let (Some(open), Some(close)) = (line.find('{'), line.find('}')) {
        if open < close && (trimmed.starts_with("import") || trimmed.starts_with("export")) {
            let inside = &line[open + 1..close];
            let mut names: Vec<String> = inside
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let before = names.len();
            names.retain(|n| {
                let base = n.strip_prefix("type ").unwrap_or(n).trim();
                let base = base.split_whitespace().next().unwrap_or(base);
                base != name
            });
            if names.len() == before {
                return None;
            }
            if names.is_empty() {
                return Some(String::new());
            }
            return Some(format!(
                "{}{{ {} }}{}",
                &line[..open],
                names.join(", "),
                &line[close + 1..]
            ));
        }
    }
    // Python: from module import a, b
    if trimmed.starts_with("from ") {
        if let Some(pos) = line.find(" import ") {
            let prefix = &line[..pos + " import ".len()];
            let rest = &line[pos + " import ".len()..];
            let mut names: Vec<String> = rest
                .split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect();
            let before = names.len();
            names.retain(|n| {
                let base = n.split_whitespace().next().unwrap_or(n);
                base != name
            });
            if names.len() == before {
                return None;
            }
            if names.is_empty() {
                return Some(String::new());
            }
            return Some(format!("{prefix}{}", names.join(", ")));
        }
    }
    // Python: import module
    if trimmed.starts_with("import ") {
        let module = trimmed["import ".len()..].trim();
        if module == name || module.split_whitespace().next() == Some(name) {
            return Some(String::new());
        }
    }
    // Simple JS default import or side-effect-free single named import.
    if (trimmed.starts_with("import ") || trimmed.starts_with("export ")) && !trimmed.contains('{') {
        let before_from = trimmed
            .split(" from ")
            .next()
            .unwrap_or(trimmed)
            .replace("import ", "")
            .replace("export ", "");
        let base = before_from.trim().split_whitespace().next().unwrap_or("");
        if base == name {
            return Some(String::new());
        }
    }
    None
}

fn unified_patch(edit: &Edit) -> String {
    format!(
        "--- a/{}\n+++ b/{}\n@@ -{},1 +{},1 @@\n-{}\n+{}\n",
        edit.file, edit.file, edit.line, edit.line, edit.old, edit.new
    )
}

/// Apply all edits in a proposal. Backups are written below `backup_root`.
/// All source lines are validated before the first file is touched.
pub fn apply(
    root: &Path,
    proposal: &mut RepairProposal,
    backup_root: &Path,
) -> Result<Vec<String>> {
    if proposal.edits.is_empty() {
        return Err(RtError::InvalidInput("repair has no edits".into()));
    }
    // Validate every edit first.
    let mut validated: Vec<(PathBuf, String, Vec<&Edit>)> = Vec::new();
    for file in &proposal.files {
        let path = secure_join(root, Path::new(file))?;
        if !path.is_file() {
            return Err(RtError::NotFound(format!(
                "repair target no longer exists: {file}"
            )));
        }
        let content = std::fs::read_to_string(&path)?;
        let mut file_edits: Vec<&Edit> = proposal
            .edits
            .iter()
            .filter(|e| e.file == *file)
            .collect();
        file_edits.sort_by(|a, b| a.line.cmp(&b.line));
        for edit in &file_edits {
            let lines: Vec<&str> = content
                .split('\n')
                .map(|l| l.strip_suffix('\r').unwrap_or(l))
                .collect();
            let idx = edit.line.saturating_sub(1) as usize;
            if idx >= lines.len() || lines[idx] != edit.old {
                return Err(RtError::Other(format!(
                    "repair is stale: {}:{} no longer matches the inspected source. Re-scan the project.",
                    edit.file, edit.line
                )));
            }
        }
        validated.push((path, content, file_edits));
    }

    let backup_dir = backup_root.join(&proposal.id);
    std::fs::create_dir_all(&backup_dir)?;
    let mut backups: Vec<String> = Vec::new();
    for (path, content, file_edits) in validated {
        let rel = path
            .strip_prefix(root)
            .map_err(|_| RtError::Security("repair target escaped the root".into()))?;
        let backup_path = backup_dir.join(rel);
        if let Some(parent) = backup_path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&backup_path, content.as_bytes())?;
        backups.push(backup_path.to_string_lossy().to_string());

        let eol = if content.contains("\r\n") { "\r\n" } else { "\n" };
        let mut lines: Vec<String> = content
            .split('\n')
            .map(|l| l.strip_suffix('\r').unwrap_or(l).to_string())
            .collect();
        // Apply from the bottom so earlier line numbers remain valid.
        for edit in file_edits.iter().rev() {
            let idx = edit.line.saturating_sub(1) as usize;
            if edit.new.is_empty() {
                lines.remove(idx);
            } else {
                lines[idx] = edit.new.clone();
            }
        }
        let new_content = lines.join(eol);
        std::fs::write(&path, new_content.as_bytes())?;
    }
    proposal.backup_paths = backups.clone();
    proposal.status = RepairStatus::Applied;
    proposal.applied_at = Some(now_rfc3339());
    Ok(backups)
}

/// Restore the backups created by `apply`, in the same file order.
pub fn rollback(root: &Path, proposal: &mut RepairProposal) -> Result<()> {
    if proposal.backup_paths.is_empty() {
        return Err(RtError::InvalidInput(
            "this repair has no backups recorded".into(),
        ));
    }
    if proposal.backup_paths.len() != proposal.files.len() {
        return Err(RtError::Other(
            "backup count does not match the repaired file count; refusing a partial rollback".into(),
        ));
    }
    for (file, backup) in proposal.files.iter().zip(proposal.backup_paths.iter()) {
        let backup = Path::new(backup);
        if !backup.is_file() {
            return Err(RtError::NotFound(format!(
                "backup is missing: {}",
                backup.display()
            )));
        }
        let target = secure_join(root, Path::new(file))?;
        std::fs::copy(backup, &target)?;
    }
    proposal.status = RepairStatus::RolledBack;
    Ok(())
}

#[cfg(feature = "native")]
pub fn list_repairs(storage: &crate::storage::Storage, project_id: &str) -> Result<Vec<RepairProposal>> {
    storage.list_repairs(project_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Category, Finding};
    use std::fs;

    fn finding(rule: &str, title: &str, line: u32) -> Finding {
        Finding {
            id: "f1".into(),
            project_id: "p".into(),
            file_path: "src/app.py".into(),
            line,
            column: 1,
            end_line: None,
            severity: Severity::Medium,
            category: Category::Logic,
            rule_id: rule.into(),
            title: title.into(),
            description: String::new(),
            evidence: String::new(),
            suggestion: String::new(),
            engine: "test".into(),
            confidence: 0.9,
            related: Vec::new(),
            created_at: now_rfc3339(),
        }
    }

    #[test]
    fn repairs_bare_except_and_rolls_back() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir_all(dir.path().join("src")).unwrap();
        let path = dir.path().join("src/app.py");
        fs::write(&path, "try:\n    x()\nexcept:\n    pass\n").unwrap();
        let f = finding("logic.bare-except", "Bare except", 3);
        let mut p = propose(dir.path(), &f).unwrap().unwrap();
        assert!(p.edits[0].new.contains("except Exception:"));
        apply(dir.path(), &mut p, &dir.path().join("backups")).unwrap();
        assert!(fs::read_to_string(&path).unwrap().contains("except Exception:"));
        rollback(dir.path(), &mut p).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "try:\n    x()\nexcept:\n    pass\n");
    }

    #[test]
    fn removes_unused_named_import() {
        let dir = tempfile::tempdir().unwrap();
        fs::write(dir.path().join("app.js"), "import { a, b } from './x';\nconsole.log(a);\n").unwrap();
        let mut f = finding("maintainability.unused-import", "Unused import: b", 1);
        f.file_path = "app.js".into();
        let p = propose(dir.path(), &f).unwrap().unwrap();
        assert_eq!(p.edits[0].new, "import { a } from './x';");
    }
}
