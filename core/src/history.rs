use crate::error::Result;
use crate::model::Commit;
use chrono::{DateTime, Utc};
use std::path::Path;
use std::process::Command;

fn run_git(root: &Path, args: &[&str]) -> Result<String> {
    let out = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| crate::RtError::ToolUnavailable(format!("git is not available: {e}")))?;
    if !out.status.success() {
        return Err(crate::RtError::Other(format!(
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(String::from_utf8_lossy(&out.stdout).to_string())
}

pub fn git_available(root: &Path) -> bool {
    run_git(root, &["rev-parse", "--is-inside-work-tree"])
        .map(|s| s.trim() == "true")
        .unwrap_or(false)
}

pub fn git_history(root: &Path, limit: u32) -> Result<Vec<Commit>> {
    let limit = limit.clamp(1, 500);
    let format = "%H%x1f%an%x1f%aI%x1f%s";
    let log = run_git(
        root,
        &[
            "log",
            &format!("-n{limit}"),
            &format!("--pretty=format:{format}"),
        ],
    )?;
    let mut commits = Vec::new();
    for line in log.lines() {
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\u{1f}').collect();
        if parts.len() < 4 {
            continue;
        }
        let hash = parts[0].trim().to_string();
        let files_out = run_git(root, &["show", "--pretty=format:", "--name-only", &hash])
            .unwrap_or_default();
        let files = files_out
            .lines()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.replace('\\', "/"))
            .collect();
        commits.push(Commit {
            hash,
            author: parts[1].to_string(),
            date: parts[2].to_string(),
            message: parts[3].to_string(),
            files,
        });
    }
    Ok(commits)
}

/// Returns the most recent commit touching a file, but only as evidence. The
/// caller must not present this as proof of causation.
pub fn latest_change_for_file<'a>(commits: &'a [Commit], file: &str, days: i64) -> Option<&'a Commit> {
    let now = Utc::now();
    for c in commits {
        if !c.files.iter().any(|f| f == file) {
            continue;
        }
        if let Ok(date) = DateTime::parse_from_rfc3339(&c.date) {
            let age = now.signed_duration_since(date.with_timezone(&Utc));
            if age.num_days() <= days {
                return Some(c);
            }
        } else {
            return Some(c);
        }
    }
    None
}

pub fn age_days(date: &str) -> Option<i64> {
    DateTime::parse_from_rfc3339(date)
        .ok()
        .map(|d| Utc::now().signed_duration_since(d.with_timezone(&Utc)).num_days())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn correlation_requires_touching_commit() {
        let commits = vec![
            Commit {
                hash: "a".into(),
                author: "x".into(),
                date: Utc::now().to_rfc3339(),
                message: "change b".into(),
                files: vec!["b.rs".into()],
            },
            Commit {
                hash: "b".into(),
                author: "x".into(),
                date: Utc::now().to_rfc3339(),
                message: "change a".into(),
                files: vec!["a.rs".into()],
            },
        ];
        assert_eq!(latest_change_for_file(&commits, "a.rs", 7).unwrap().hash, "b");
    }
}
