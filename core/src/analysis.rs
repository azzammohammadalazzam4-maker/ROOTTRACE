use crate::graph::{UnresolvedImport, file_node_id};
use crate::model::*;
use crate::util::{now_rfc3339, rt_id, truncate};
use std::collections::{BTreeMap, BTreeSet, HashMap};

#[derive(Debug, Clone, Default)]
pub struct AnalysisOutput {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub health: Option<HealthInfo>,
}

pub fn analyze(
    project_id: &str,
    files: &[FileEntry],
    facts: &HashMap<String, FileFacts>,
    graph: &GraphData,
    unresolved: &[UnresolvedImport],
    meta: &crate::lang::ProjectMetadata,
    warnings: &[String],
) -> AnalysisOutput {
    let mut out = AnalysisOutput::default();
    let mut findings: Vec<Finding> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();

    for f in facts.values() {
        for finding in &f.local_findings {
            if seen.insert(finding.id.clone()) {
                findings.push(finding.clone());
            }
        }
    }

    for cyc in &graph.cycles {
        let rels: Vec<String> = cyc
            .iter()
            .map(|id| id.strip_prefix("file:").unwrap_or(id).to_string())
            .collect();
        if rels.is_empty() {
            continue;
        }
        let first = &rels[0];
        let (line, column, evidence) = cycle_evidence(first, &rels, facts);
        let id = rt_id(&[project_id, "deps.circular-import", &rels.join(">")]);
        if seen.insert(id.clone()) {
            findings.push(Finding {
                id,
                project_id: project_id.to_string(),
                file_path: first.clone(),
                line,
                column,
                end_line: None,
                severity: Severity::High,
                category: Category::Dependency,
                rule_id: "deps.circular-import".into(),
                title: "Circular import cycle".into(),
                description: format!(
                    "{} files form an import cycle. Circular dependencies can produce partially initialized modules, undefined exports and initialization-order failures.",
                    rels.len()
                ),
                evidence,
                suggestion: "Break the cycle by moving shared types or utilities into a third module, or by using dependency inversion."
                    .into(),
                engine: "roottrace-graph".into(),
                confidence: 0.95,
                related: cyc.clone(),
                created_at: now_rfc3339(),
            });
        }
    }

    for u in unresolved {
        let id = rt_id(&[
            project_id,
            "deps.unresolved-import",
            &u.file,
            &u.specifier,
            &u.line.to_string(),
        ]);
        if !seen.insert(id.clone()) {
            continue;
        }
        let line_text = facts
            .get(&u.file)
            .and_then(|f| {
                f.imports
                    .iter()
                    .find(|i| i.line == u.line && i.specifier == u.specifier)
                    .map(|i| i.statement.clone())
            })
            .unwrap_or_default();
        findings.push(Finding {
            id,
            project_id: project_id.to_string(),
            file_path: u.file.clone(),
            line: u.line,
            column: u.column,
            end_line: None,
            severity: Severity::Medium,
            category: Category::Dependency,
            rule_id: "deps.unresolved-import".into(),
            title: format!("Unresolved import: {}", u.specifier),
            description: format!(
                "{} This is a static resolution result; dynamic resolution, aliases and workspace-level hoisting may not be visible.",
                u.reason
            ),
            evidence: truncate(&line_text, 300),
            suggestion: "Correct the import path, add the dependency to the manifest, or document the dynamic resolution mechanism."
                .into(),
            engine: "roottrace-graph".into(),
            confidence: 0.72,
            related: vec![file_node_id(&u.file)],
            created_at: now_rfc3339(),
        });
    }

    for (rel, kind, line, col, detail) in &meta.invalid_configs {
        let id = rt_id(&[project_id, "config.invalid-file", rel, &line.to_string()]);
        if !seen.insert(id.clone()) {
            continue;
        }
        findings.push(Finding {
            id,
            project_id: project_id.to_string(),
            file_path: rel.clone(),
            line: *line,
            column: *col,
            end_line: None,
            severity: Severity::High,
            category: Category::Configuration,
            rule_id: "config.invalid-file".into(),
            title: format!("Invalid {kind} configuration"),
            description: format!(
                "The configuration file could not be parsed: {detail}. The project toolchain may fail to start."
            ),
            evidence: detail.clone(),
            suggestion: "Fix the syntax at the reported location and re-run the scan.".into(),
            engine: "roottrace-config".into(),
            confidence: 0.95,
            related: vec![file_node_id(rel)],
            created_at: now_rfc3339(),
        });
    }

    // Cross-manifest dependency version conflicts (major-version divergence).
    let mut dep_ranges: BTreeMap<(String, String), Vec<(String, String, String)>> = BTreeMap::new();
    for m in &meta.manifests {
        for (dep, range, eco) in &m.dependencies {
            dep_ranges
                .entry((eco.clone(), dep.clone()))
                .or_default()
                .push((m.rel_path.clone(), range.clone(), m.kind.clone()));
        }
    }
    for ((eco, dep), entries) in &dep_ranges {
        let majors: BTreeSet<u64> = entries
            .iter()
            .filter_map(|(_, r, _)| major_version(r))
            .collect();
        if majors.len() > 1 {
            let rel = &entries[0].0;
            let id = rt_id(&[project_id, "deps.version-conflict", &format!("{eco}:{dep}")]);
            if seen.insert(id.clone()) {
                findings.push(Finding {
                    id,
                    project_id: project_id.to_string(),
                    file_path: rel.clone(),
                    line: 1,
                    column: 1,
                    end_line: None,
                    severity: Severity::Medium,
                    category: Category::Dependency,
                    rule_id: "deps.version-conflict".into(),
                    title: format!("Conflicting major versions for {dep}"),
                    description: format!(
                        "The same {eco} dependency is declared with different major versions across manifests. This can cause duplicate runtimes, incompatible types or lockfile ambiguity."
                    ),
                    evidence: truncate(
                        &entries
                            .iter()
                            .map(|(f, r, _)| format!("{f}: {dep} = {r}"))
                            .collect::<Vec<_>>()
                            .join("; "),
                        500,
                    ),
                    suggestion: "Align the dependency range across manifests or isolate the packages into separate workspaces."
                        .into(),
                    engine: "roottrace-graph".into(),
                    confidence: 0.7,
                    related: entries.iter().map(|(f, _, _)| file_node_id(f)).collect(),
                    created_at: now_rfc3339(),
                });
            }
        }
    }

    // Secret-like files: presence is reported, contents are never stored.
    for f in files.iter().filter(|f| f.is_secret) {
        let id = rt_id(&[project_id, "security.secret-file", &f.path]);
        if seen.insert(id.clone()) {
            findings.push(Finding {
                id,
                project_id: project_id.to_string(),
                file_path: f.path.clone(),
                line: 0,
                column: 0,
                end_line: None,
                severity: Severity::Info,
                category: Category::Security,
                rule_id: "security.secret-file".into(),
                title: "Secret-like file was not read".into(),
                description: "ROOTTRACE excluded this file from content scanning to avoid storing credentials. Its presence is recorded so you can review it manually."
                    .into(),
                evidence: "content intentionally not read".into(),
                suggestion: "Confirm this file is ignored by version control and that credentials are rotated if it was ever committed."
                    .into(),
                engine: "roottrace-security".into(),
                confidence: 1.0,
                related: vec![],
                created_at: now_rfc3339(),
            });
        }
    }

    // Missing lockfiles reduce reproducibility and can explain dependency drift.
    let names: BTreeSet<String> = files.iter().map(|f| f.path.rsplit('/').next().unwrap_or("").to_string()).collect();
    if names.contains("package.json")
        && !names.contains("package-lock.json")
        && !names.contains("pnpm-lock.yaml")
        && !names.contains("yarn.lock")
    {
        let id = rt_id(&[project_id, "deps.missing-lockfile", "npm"]);
        if seen.insert(id.clone()) {
            findings.push(Finding {
                id,
                project_id: project_id.to_string(),
                file_path: "package.json".into(),
                line: 1,
                column: 1,
                end_line: None,
                severity: Severity::Info,
                category: Category::Dependency,
                rule_id: "deps.missing-lockfile".into(),
                title: "No JavaScript lockfile detected".into(),
                description: "A package manifest exists without a lockfile. Resolved dependency versions may change between environments."
                    .into(),
                evidence: "package.json without package-lock.json / pnpm-lock.yaml / yarn.lock".into(),
                suggestion: "Commit a lockfile generated by the project's package manager.".into(),
                engine: "roottrace-graph".into(),
                confidence: 0.9,
                related: vec![],
                created_at: now_rfc3339(),
            });
        }
    }

    if meta.entry_points.is_empty() && !facts.is_empty() {
        let id = rt_id(&[project_id, "config.no-entry-point"]);
        if seen.insert(id.clone()) {
            findings.push(Finding {
                id,
                project_id: project_id.to_string(),
                file_path: ".".into(),
                line: 0,
                column: 0,
                end_line: None,
                severity: Severity::Info,
                category: Category::Configuration,
                rule_id: "config.no-entry-point".into(),
                title: "No conventional entry point detected".into(),
                description: "ROOTTRACE did not detect a conventional entry point. Runtime diagnostics require an explicit execution command."
                    .into(),
                evidence: "checked package scripts, main.py, src/main.rs, main.go, Program.cs and common index files".into(),
                suggestion: "Configure an execution profile in the Testing page.".into(),
                engine: "roottrace-scanner".into(),
                confidence: 0.8,
                related: vec![],
                created_at: now_rfc3339(),
            });
        }
    }

    for w in warnings {
        let id = rt_id(&[project_id, "scan.warning", w]);
        if seen.insert(id.clone()) {
            findings.push(Finding {
                id,
                project_id: project_id.to_string(),
                file_path: ".".into(),
                line: 0,
                column: 0,
                end_line: None,
                severity: Severity::Info,
                category: Category::Configuration,
                rule_id: "scan.warning".into(),
                title: "Scan warning".into(),
                description: w.clone(),
                evidence: w.clone(),
                suggestion: "Review the warning and adjust project exclusions or limits if needed.".into(),
                engine: "roottrace-scanner".into(),
                confidence: 1.0,
                related: vec![],
                created_at: now_rfc3339(),
            });
        }
    }

    findings.sort_by(|a, b| {
        b.severity
            .cmp(&a.severity)
            .then_with(|| a.file_path.cmp(&b.file_path))
            .then_with(|| a.line.cmp(&b.line))
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });

    let mut critical = 0;
    let mut high = 0;
    let mut medium = 0;
    let mut low = 0;
    for f in &findings {
        match f.severity {
            Severity::Critical => critical += 1,
            Severity::High => high += 1,
            Severity::Medium => medium += 1,
            Severity::Low => low += 1,
            Severity::Info => {}
        }
    }
    let mut score = 100 - (critical * 15 + high * 8 + medium * 3 + low);
    if score < 0 {
        score = 0;
    }
    if score > 100 {
        score = 100;
    }
    let label = if score >= 85 {
        "good"
    } else if score >= 65 {
        "fair"
    } else if score >= 40 {
        "weak"
    } else {
        "critical"
    };
    out.health = Some(HealthInfo {
        score,
        formula: format!(
            "100 - (critical×15 + high×8 + medium×3 + low×1), clamped to 0..100. Current counts: {critical} critical, {high} high, {medium} medium, {low} low."
        ),
        label: label.into(),
    });
    if graph.stats.truncated {
        out.notes.push("Graph was truncated for display safety; diagnostics still cover the complete indexed inventory.".into());
    }
    out.findings = findings;
    out
}

fn cycle_evidence(first: &str, rels: &[String], facts: &HashMap<String, FileFacts>) -> (u32, u32, String) {
    if let Some(f) = facts.get(first) {
        for imp in &f.imports {
            if let Some(target) = rels.iter().find(|r| {
                let spec = imp.specifier.trim_start_matches("./");
                r.ends_with(spec) || r.contains(spec)
            }) {
                let _ = target;
                return (
                    imp.line,
                    imp.column,
                    format!("cycle: {} -> {}", rels.join(" -> "), rels[0]),
                );
            }
        }
    }
    (1, 1, format!("cycle: {}", rels.join(" -> ")))
}

fn major_version(range: &str) -> Option<u64> {
    let mut digits = String::new();
    let mut started = false;
    for c in range.chars() {
        if c.is_ascii_digit() {
            started = true;
            digits.push(c);
        } else if started {
            break;
        }
    }
    digits.parse().ok()
}
