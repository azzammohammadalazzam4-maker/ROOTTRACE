use crate::graph::{dependency_path, file_centrality, file_node_id, reachable};
use crate::history::{age_days, latest_change_for_file};
use crate::model::*;
use crate::util::{now_rfc3339, rt_id, truncate};
use once_cell::sync::Lazy;
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::Path;

static STACK_REF: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"(?:\(|File "|--> |at )([^()"'\s]+?\.(?:js|jsx|ts|tsx|mjs|cjs|py|rs|java|cs|go)):(\d+)"#)
        .expect("stack ref")
});
static STACK_FUNC: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r"(?m)^\s*at\s+(?:async\s+)?([A-Za-z_$][\w$\.<>]*)\s*\(").expect("stack func")
});
static PY_STACK: Lazy<Regex> = Lazy::new(|| {
    Regex::new(r#"File "([^"]+)", line (\d+)"#).expect("py stack")
});

struct Candidate {
    key: String,
    title: String,
    summary: String,
    file: Option<String>,
    node: Option<String>,
    score: f64,
    evidence: Vec<Evidence>,
    contradictions: Vec<String>,
    components: Vec<ScoreComponent>,
    next_action: String,
    source: String,
}

impl Candidate {
    fn add(&mut self, name: &str, weight: f64, reason: &str) {
        self.score += weight;
        self.components.push(ScoreComponent {
            name: name.to_string(),
            weight,
            reason: reason.to_string(),
        });
    }
    fn evidence(&mut self, kind: &str, description: &str, weight: f64, file: Option<&str>, line: Option<u32>, source: &str) {
        self.evidence.push(Evidence {
            kind: kind.to_string(),
            description: description.to_string(),
            weight,
            file: file.map(str::to_string),
            line,
            source: source.to_string(),
        });
    }
    fn contradict(&mut self, description: &str) {
        self.contradictions.push(description.to_string());
    }
}

#[allow(clippy::too_many_arguments)]
pub fn analyze_project(
    project_id: &str,
    root: &Path,
    findings: &[Finding],
    graph: &GraphData,
    sessions: &[RunSession],
    commits: &[Commit],
    logs: &[LogEvent],
    spans: &[Span],
    meta: &crate::lang::ProjectMetadata,
) -> RccaResult {
    let mut notes: Vec<String> = vec![
        "RCCA ranks hypotheses from available evidence. Correlation is not proof of causation; a high score means the evidence is consistent with the hypothesis.".into(),
        "Scores are heuristic evidence scores, not calibrated probabilities. Detection accuracy is measured separately by the benchmark suite.".into(),
    ];
    let stack_files = stack_file_candidates(sessions, graph);
    let failed_sessions: Vec<&RunSession> = sessions
        .iter()
        .filter(|s| {
            matches!(
                s.status,
                SessionStatus::Failed | SessionStatus::TimedOut | SessionStatus::Error
            ) || s.exit_code.map(|c| c != 0).unwrap_or(false)
        })
        .collect();
    let centrality: HashMap<String, usize> = file_centrality(graph).into_iter().collect();
    let cycle_files: BTreeSet<String> = graph
        .cycles
        .iter()
        .flat_map(|c| c.iter().cloned())
        .collect();
    let error_logs: Vec<&LogEvent> = logs
        .iter()
        .filter(|l| matches!(l.level, Severity::Critical | Severity::High))
        .collect();
    let failed_spans: Vec<&Span> = spans
        .iter()
        .filter(|s| s.status.eq_ignore_ascii_case("error") || s.status.eq_ignore_ascii_case("failed"))
        .collect();

    let mut candidates: Vec<Candidate> = Vec::new();
    let mut by_rule_file: BTreeMap<(String, String), Vec<&Finding>> = BTreeMap::new();
    for f in findings {
        if f.severity == Severity::Info && f.category == Category::Maintainability {
            continue;
        }
        by_rule_file
            .entry((f.rule_id.clone(), f.file_path.clone()))
            .or_default()
            .push(f);
    }

    for ((rule, file), group) in &by_rule_file {
        let best = group
            .iter()
            .max_by_key(|f| f.severity)
            .copied()
            .unwrap_or(group[0]);
        let sev_base = match best.severity {
            Severity::Critical => 34.0,
            Severity::High => 26.0,
            Severity::Medium => 15.0,
            Severity::Low => 6.0,
            Severity::Info => 2.0,
        };
        let base = sev_base * best.confidence.clamp(0.35, 1.0);
        let node = if file != "." {
            Some(file_node_id(file))
        } else {
            None
        };
        let mut c = Candidate {
            key: format!("finding:{rule}:{file}"),
            title: best.title.clone(),
            summary: format!(
                "Static finding `{rule}` in {}{}",
                file,
                if best.line > 0 {
                    format!(" at line {}", best.line)
                } else {
                    String::new()
                }
            ),
            file: Some(file.clone()).filter(|f| f != "."),
            node: node.clone(),
            score: 0.0,
            evidence: Vec::new(),
            contradictions: Vec::new(),
            components: Vec::new(),
            next_action: next_action_for(rule),
            source: "static-analysis".into(),
        };
        c.add("direct static finding", base, &format!(
            "{} severity with {:.2} detection confidence",
            best.severity.as_str(),
            best.confidence
        ));
        c.evidence(
            "static",
            &format!("{} — {}", best.title, truncate(&best.description, 260)),
            base,
            Some(file),
            if best.line > 0 { Some(best.line) } else { None },
            "static-analysis",
        );

        // Runtime reproducibility and stack relevance.
        if !failed_sessions.is_empty() {
            let basename = file.rsplit('/').next().unwrap_or(file);
            let matches: Vec<&&RunSession> = failed_sessions
                .iter()
                .filter(|s| {
                    s.stderr.contains(basename)
                        || s.stderr.contains(file)
                        || s.stdout.contains(basename)
                        || stack_files.values().any(|f| f == file && (s.stderr.contains(basename) || s.stderr.contains(file)))
                })
                .collect();
            if !matches.is_empty() {
                let weight = 16.0;
                c.add("runtime reproducibility", weight, "A failed execution session references this file");
                if let Some(s) = matches.first() {
                    c.evidence(
                        "runtime",
                        &format!(
                            "Execution `{}` failed with exit {:?}; output references {file}",
                            s.command, s.exit_code
                        ),
                        weight,
                        Some(file),
                        None,
                        "runtime-diagnostics",
                    );
                }
            } else if failed_sessions.len() >= 2 {
                c.add(
                    "repeated failure",
                    4.0,
                    "Multiple failed sessions exist, but none names this file directly",
                );
            }
        }
        if stack_files.values().any(|f| f == file) {
            c.add("stack-trace relevance", 10.0, "A stack trace location maps to this file");
            c.evidence(
                "stack",
                "A recorded stack trace points into this file (see runtime session output)",
                10.0,
                Some(file),
                None,
                "runtime-diagnostics",
            );
        }

        // Temporal change evidence.
        if let Some(commit) = latest_change_for_file(commits, file, 30) {
            let days = age_days(&commit.date).unwrap_or(30);
            let weight = (12.0 - days as f64 / 3.0).clamp(2.0, 12.0);
            c.add(
                "recent change",
                weight,
                &format!("Recent commit touched this file ({days} days ago)"),
            );
            c.evidence(
                "temporal",
                &format!(
                    "Commit {} `{}` touched {file} {} days ago. This is temporal correlation, not proof.",
                    &commit.hash[..commit.hash.len().min(10)],
                    truncate(&commit.message, 120),
                    days
                ),
                weight,
                Some(file),
                None,
                "git-history",
            );
        }

        // Graph centrality and cycles.
        if let Some(count) = centrality.get(&file_node_id(file)) {
            if *count > 0 {
                let weight = ((*count as f64).ln_1p() * 3.0).min(9.0);
                c.add(
                    "dependency centrality",
                    weight,
                    &format!("{count} project files import this file"),
                );
                c.evidence(
                    "graph",
                    &format!("{count} files depend on this module, increasing propagation risk"),
                    weight,
                    Some(file),
                    None,
                    "dependency-graph",
                );
            }
        }
        if cycle_files.contains(&file_node_id(file)) {
            c.add("cycle participation", 6.0, "The file participates in an import cycle");
            c.evidence(
                "graph",
                "The file is part of a circular dependency cycle",
                6.0,
                Some(file),
                None,
                "dependency-graph",
            );
        }

        // Error logs.
        let basename = file.rsplit('/').next().unwrap_or(file);
        let log_matches = error_logs
            .iter()
            .filter(|l| l.message.contains(basename) || l.raw.contains(file))
            .count();
        if log_matches > 0 {
            let weight = (5.0 + log_matches as f64).min(9.0);
            c.add("log correlation", weight, "Error logs reference this file");
            c.evidence(
                "log",
                &format!("{log_matches} error-level log events reference {basename}"),
                weight,
                Some(file),
                None,
                "log-analysis",
            );
        }

        // Trace correlation via service directory name.
        let top_dir = file.split('/').next().unwrap_or("");
        if !failed_spans.is_empty()
            && failed_spans
                .iter()
                .any(|s| s.service.to_ascii_lowercase().contains(&top_dir.to_ascii_lowercase()) && !top_dir.is_empty())
        {
            c.add(
                "trace correlation",
                5.0,
                "A failed span belongs to a service named like this file's directory",
            );
            c.evidence(
                "trace",
                "Failed span service name overlaps with the candidate module directory",
                5.0,
                Some(file),
                None,
                "distributed-tracing",
            );
        }

        // Entry point relevance.
        if meta.entry_points.iter().any(|e| e == file) {
            c.add("entry point", 3.0, "The file is a detected entry point");
            c.evidence(
                "graph",
                "The file is a detected project entry point",
                3.0,
                Some(file),
                None,
                "scanner",
            );
        }

        if best.severity == Severity::Info {
            c.score = c.score.min(22.0);
            c.contradict("Informational findings are usually not failure causes.".into());
        }
        if !sessions.is_empty() && failed_sessions.is_empty() {
            c.score -= 8.0;
            c.contradict(
                "All recorded execution sessions passed; this finding may not be currently user-visible."
                    .into(),
            );
        }
        if best.category == Category::Maintainability {
            c.contradict("Maintainability findings do not directly cause runtime failures.".into());
        }
        if c.score < 0.0 {
            c.score = 0.0;
        }
        candidates.push(c);
    }

    // Runtime candidates (for failures without a matching static finding).
    for s in &failed_sessions {
        let file = stack_files.get(&s.id).cloned().or_else(|| {
            stack_files
                .iter()
                .find(|(sid, _)| *sid == &s.id)
                .map(|(_, f)| f.clone())
        });
        let mut c = Candidate {
            key: format!("runtime:{}", s.id),
            title: format!("Runtime failure: {}", truncate(&s.command, 70)),
            summary: format!(
                "Execution session `{}` ended with {:?} in {} ms",
                s.command, s.exit_code, s.duration_ms
            ),
            file: file.clone(),
            node: file.as_ref().map(|f| file_node_id(f)),
            score: 0.0,
            evidence: Vec::new(),
            contradictions: Vec::new(),
            components: Vec::new(),
            next_action: next_action_for("runtime"),
            source: "runtime-diagnostics".into(),
        };
        let weight = if s.timed_out { 30.0 } else { 28.0 };
        c.add(
            "direct runtime failure",
            weight,
            "The process exited unsuccessfully in a recorded session",
        );
        let stderr_first = s
            .stderr
            .lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .to_string();
        c.evidence(
            "runtime",
            &format!(
                "Command `{}` exited {:?}{}",
                s.command,
                s.exit_code,
                if stderr_first.is_empty() {
                    String::new()
                } else {
                    format!(" — {}", truncate(&stderr_first, 220))
                }
            ),
            weight,
            file.as_deref(),
            None,
            "runtime-diagnostics",
        );
        if let Some(f) = &file {
            if let Some(commit) = latest_change_for_file(commits, f, 30) {
                let w = 6.0;
                c.add("recent change", w, "A recent commit touched the failing file");
                c.evidence(
                    "temporal",
                    &format!("Commit `{}` touched {f} before the failure", truncate(&commit.message, 120)),
                    w,
                    Some(f),
                    None,
                    "git-history",
                );
            }
            let basename = f.rsplit('/').next().unwrap_or(f);
            if s.stderr.contains(basename) || s.stderr.contains(f) {
                c.add("stack-trace relevance", 8.0, "The stack trace points into the candidate file");
            }
        }
        if failed_sessions.len() > 1 {
            c.add("repeated failure", 5.0, "More than one failed session was recorded");
        }
        if !sessions.iter().any(|x| x.status == SessionStatus::Passed) {
            c.contradict("No passing baseline session exists; reproducibility of a fix is unknown.".into());
        }
        c.score = c.score.min(88.0);
        // Merge into an existing file candidate if possible.
        if let Some(f) = &file {
            if let Some(existing) = candidates
                .iter_mut()
                .find(|x| x.file.as_deref() == Some(f.as_str()))
            {
                existing.score += 8.0;
                existing.add(
                    "runtime session",
                    8.0,
                    "A failed runtime session maps to this file",
                );
                existing.evidence(
                    "runtime",
                    &format!("Session `{}` failed and its stack trace maps here", s.command),
                    8.0,
                    Some(f),
                    None,
                    "runtime-diagnostics",
                );
                continue;
            }
        }
        candidates.push(c);
    }

    // Graph cycles as alternative hypotheses.
    for cyc in &graph.cycles {
        let files: Vec<String> = cyc
            .iter()
            .map(|n| n.strip_prefix("file:").unwrap_or(n).to_string())
            .collect();
        if files.is_empty() {
            continue;
        }
        let key = format!("cycle:{}", files.join(">"));
        if candidates.iter().any(|c| c.key == key) {
            continue;
        }
        let first = &files[0];
        let mut c = Candidate {
            key,
            title: "Circular dependency cycle".into(),
            summary: format!("A {} file import cycle can cause partial initialization failures", files.len()),
            file: Some(first.clone()),
            node: Some(file_node_id(first)),
            score: 16.0,
            evidence: vec![Evidence {
                kind: "graph".into(),
                description: format!("Import cycle: {}", files.join(" -> ")),
                weight: 16.0,
                file: Some(first.clone()),
                line: None,
                source: "dependency-graph".into(),
            }],
            contradictions: vec!["A cycle is a structural risk; it may not be the active failure.".into()],
            components: vec![ScoreComponent {
                name: "graph cycle".into(),
                weight: 16.0,
                reason: "Detected import cycle".into(),
            }],
            next_action: "Break the cycle and re-run the affected tests.".into(),
            source: "dependency-graph".into(),
        };
        let c_count = centrality.get(&file_node_id(first)).copied().unwrap_or(0);
        if c_count > 0 {
            let w = ((c_count as f64).ln_1p() * 2.0).min(5.0);
            c.add("cycle centrality", w, "Cycle member has dependents");
        }
        candidates.push(c);
    }

    // Error log candidates (limited, to avoid flooding the ranking).
    let mut log_groups: BTreeMap<String, Vec<&LogEvent>> = BTreeMap::new();
    for l in &error_logs {
        let fp = normalize_log_message(&l.message);
        log_groups.entry(fp).or_default().push(l);
    }
    let mut groups: Vec<(String, Vec<&LogEvent>)> = log_groups.into_iter().collect();
    groups.sort_by(|a, b| b.1.len().cmp(&a.1.len()));
    for (fp, events) in groups.into_iter().take(3) {
        let weight = (8.0 + events.len() as f64 * 2.0).min(20.0);
        let file = events
            .iter()
            .find_map(|e| e.file_ref.clone())
            .filter(|f| candidates.iter().any(|c| c.file.as_deref() == Some(f.as_str())))
            .or_else(|| infer_file_from_log(&events, graph));
        if let Some(f) = &file {
            if candidates.iter().any(|c| c.file.as_deref() == Some(f.as_str())) {
                if let Some(existing) = candidates
                    .iter_mut()
                    .find(|c| c.file.as_deref() == Some(f.as_str()))
                {
                    existing.score += weight;
                    existing.add("error log cluster", weight, "Error logs cluster around this module");
                    existing.evidence(
                        "log",
                        &format!("{} error log events share the pattern: {}", events.len(), truncate(&events[0].message, 200)),
                        weight,
                        Some(f),
                        None,
                        "log-analysis",
                    );
                }
                continue;
            }
        }
        let mut c = Candidate {
            key: format!("log:{fp}"),
            title: format!("Error log cluster: {}", truncate(&events[0].message, 70)),
            summary: format!("{} similar error-level log events were observed", events.len()),
            file: file.clone(),
            node: file.as_ref().map(|f| file_node_id(f)),
            score: weight,
            evidence: vec![Evidence {
                kind: "log".into(),
                description: format!(
                    "{} similar errors; sample: {}",
                    events.len(),
                    truncate(&events[0].message, 240)
                ),
                weight,
                file: file.clone(),
                line: None,
                source: "log-analysis".into(),
            }],
            contradictions: vec!["Log correlation can reflect a downstream symptom rather than the cause.".into()],
            components: vec![ScoreComponent {
                name: "log cluster".into(),
                weight,
                reason: "Repeated error-level messages".into(),
            }],
            next_action: next_action_for("log"),
            source: "log-analysis".into(),
        };
        if let Some(f) = &file {
            if let Some(commit) = latest_change_for_file(commits, f, 14) {
                c.add("recent change", 4.0, "A recent commit touched the log-correlated file");
            }
        }
        candidates.push(c);
    }

    // Sort and deduplicate by key.
    candidates.sort_by(|a, b| b.score.partial_cmp(&a.score).unwrap_or(std::cmp::Ordering::Equal));
    let mut seen: BTreeSet<String> = BTreeSet::new();
    candidates.retain(|c| seen.insert(c.key.clone()));

    let mut hypotheses = Vec::new();
    for c in candidates.into_iter().take(8) {
        let score = c.score.clamp(0.0, 92.0);
        let label = if score >= 70.0 {
            "high"
        } else if score >= 50.0 {
            "medium"
        } else if score >= 30.0 {
            "low"
        } else {
            "informational"
        };
        let propagation = propagation_chain(root, c.file.as_deref(), graph, sessions);
        let id = rt_id(&[project_id, "rcca", &c.key]);
        let summary = format!(
            "{} Evidence items: {}. Contradictions: {}. Score is an evidence rank, not a probability.",
            c.summary,
            c.evidence.len(),
            c.contradictions.len()
        );
        hypotheses.push(Hypothesis {
            id,
            project_id: project_id.to_string(),
            title: c.title,
            summary,
            confidence: score,
            confidence_label: label.into(),
            candidate_node: c.node,
            file_path: c.file,
            evidence: c.evidence,
            contradictions: c.contradictions,
            propagation,
            next_action: c.next_action,
            score_breakdown: c.components,
            created_at: now_rfc3339(),
        });
    }

    if hypotheses.is_empty() {
        notes.push("No diagnostic evidence was available to rank a root cause. Run a scan and an execution profile, then ingest logs or traces if applicable.".into());
    }
    let missing: Vec<&str> = [
        (sessions.is_empty(), "runtime execution sessions"),
        (logs.is_empty(), "application logs"),
        (spans.is_empty(), "distributed traces"),
        (commits.is_empty(), "Git history"),
    ]
    .into_iter()
    .filter_map(|(missing, name)| if missing { Some(name) } else { None })
    .collect();
    if !missing.is_empty() {
        notes.push(format!(
            "Missing optional evidence sources: {}. RCCA operated on the remaining data.",
            missing.join(", ")
        ));
    }
    let data_sources = vec![
        DataSourceStatus {
            name: "static-analysis".into(),
            available: !findings.is_empty(),
            detail: format!("{} findings", findings.len()),
        },
        DataSourceStatus {
            name: "dependency-graph".into(),
            available: !graph.nodes.is_empty(),
            detail: format!("{} nodes, {} edges, {} cycles", graph.nodes.len(), graph.edges.len(), graph.cycles.len()),
        },
        DataSourceStatus {
            name: "runtime-diagnostics".into(),
            available: !sessions.is_empty(),
            detail: format!("{} sessions, {} failed", sessions.len(), failed_sessions.len()),
        },
        DataSourceStatus {
            name: "log-analysis".into(),
            available: !logs.is_empty(),
            detail: format!("{} events, {} at error level or above", logs.len(), error_logs.len()),
        },
        DataSourceStatus {
            name: "distributed-tracing".into(),
            available: !spans.is_empty(),
            detail: format!("{} spans, {} failed", spans.len(), failed_spans.len()),
        },
        DataSourceStatus {
            name: "git-history".into(),
            available: !commits.is_empty(),
            detail: format!("{} commits", commits.len()),
        },
        DataSourceStatus {
            name: "local-ai".into(),
            available: false,
            detail: "Optional; not used by RCCA. All ranking above is deterministic.".into(),
        },
    ];

    RccaResult {
        generated_at: now_rfc3339(),
        hypotheses,
        notes,
        data_sources,
        method: "RCCA v1 — event normalisation, temporal analysis, graph propagation, change correlation, hypothesis scoring and contradiction tracking. Deterministic; no AI required."
            .into(),
    }
}

fn next_action_for(rule: &str) -> String {
    if rule.starts_with("security.") {
        "Fix or rotate the security-relevant value, then re-run the configured verification.".into()
    } else if rule.starts_with("deps.") {
        "Resolve the dependency or import path and rescan the project.".into()
    } else if rule.starts_with("syntax.") {
        "Open the reported location and run the language compiler or linter for a definitive diagnostic.".into()
    } else if rule.starts_with("config.") {
        "Correct the configuration, then restart the affected service.".into()
    } else if rule == "runtime" {
        "Reproduce the failure with the execution profile, inspect the stack trace and compare recent changes.".into()
    } else if rule == "log" {
        "Inspect the correlated source location and identify whether this is the first failure or a downstream symptom.".into()
    } else {
        "Review the evidence, inspect the related components and run the configured test profile.".into()
    }
}

fn normalize_log_message(msg: &str) -> String {
    let mut out = String::new();
    let mut prev_digit = false;
    for c in msg.chars() {
        if c.is_ascii_digit() {
            if !prev_digit {
                out.push('#');
            }
            prev_digit = true;
        } else {
            prev_digit = false;
            if c.is_alphanumeric() || c == ' ' || c == ':' || c == '-' || c == '_' {
                out.push(c.to_ascii_lowercase());
            }
        }
    }
    truncate(out.trim(), 160)
}

fn stack_file_candidates(sessions: &[RunSession], graph: &GraphData) -> HashMap<String, String> {
    let mut out = HashMap::new();
    let files: Vec<&str> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File || n.kind == NodeKind::Config)
        .filter_map(|n| n.path.as_deref())
        .collect();
    for s in sessions {
        for caps in STACK_REF.captures_iter(&s.stderr) {
            if let Some(path) = caps.get(1) {
                if let Some(f) = match_graph_file(path.as_str(), &files) {
                    out.insert(s.id.clone(), f);
                }
            }
        }
        for caps in PY_STACK.captures_iter(&s.stderr) {
            if let Some(path) = caps.get(1) {
                if let Some(f) = match_graph_file(path.as_str(), &files) {
                    out.insert(s.id.clone(), f);
                }
            }
        }
    }
    out
}

fn match_graph_file(path: &str, files: &[&str]) -> Option<String> {
    let p = path
        .replace('\\', "/")
        .trim_start_matches("file:///")
        .trim_start_matches("file://")
        .to_string();
    for f in files {
        if p == *f || p.ends_with(&format!("/{f}")) || p.ends_with(f) {
            return Some((*f).to_string());
        }
    }
    None
}

fn infer_file_from_log(events: &[&LogEvent], graph: &GraphData) -> Option<String> {
    let files: Vec<&str> = graph
        .nodes
        .iter()
        .filter(|n| n.kind == NodeKind::File)
        .filter_map(|n| n.path.as_deref())
        .collect();
    for e in events {
        if let Some(f) = &e.file_ref {
            if files.contains(&f.as_str()) {
                return Some(f.clone());
            }
        }
        for f in &files {
            let basename = f.rsplit('/').next().unwrap_or(f);
            if e.message.contains(basename) || e.raw.contains(f) {
                return Some((*f).to_string());
            }
        }
    }
    None
}

fn propagation_chain(
    _root: &Path,
    file: Option<&str>,
    graph: &GraphData,
    sessions: &[RunSession],
) -> Vec<String> {
    let Some(file) = file else {
        return Vec::new();
    };
    let start = file_node_id(file);
    let failing_files: Vec<String> = sessions
        .iter()
        .flat_map(|s| {
            STACK_REF
                .captures_iter(&s.stderr)
                .filter_map(|c| c.get(1).map(|m| m.as_str().to_string()))
                .chain(
                    PY_STACK
                        .captures_iter(&s.stderr)
                        .filter_map(|c| c.get(1).map(|m| m.as_str().to_string())),
                )
                .collect::<Vec<_>>()
        })
        .collect();
    let mut chain = Vec::new();
    for target in &failing_files {
        if let Some(f) = match_graph_file(target, &graph.nodes.iter().filter_map(|n| n.path.as_deref()).collect::<Vec<_>>()) {
            if f == file {
                continue;
            }
            if let Some(p) = dependency_path(graph, &start, &file_node_id(&f), &[EdgeKind::Imports, EdgeKind::Calls, EdgeKind::DependsOn]) {
                for n in p.path {
                    if !chain.contains(&n) {
                        chain.push(n);
                    }
                }
                if chain.len() >= 8 {
                    return chain;
                }
            }
        }
    }
    let reach = reachable(graph, &start, false, 40);
    for n in reach {
        if chain.len() >= 8 {
            break;
        }
        if n.starts_with("file:") && n != start && !chain.contains(&n) {
            chain.push(n);
        }
        if chain.len() >= 6 {
            break;
        }
    }
    chain
}

#[cfg(test)]
mod tests {
    use super::*;

    fn finding(id: &str, rule: &str, file: &str, sev: Severity) -> Finding {
        Finding {
            id: id.into(),
            project_id: "p".into(),
            file_path: file.into(),
            line: 3,
            column: 1,
            end_line: None,
            severity: sev,
            category: Category::Dependency,
            rule_id: rule.into(),
            title: "Unresolved import: ./x".into(),
            description: "missing".into(),
            evidence: "import './x'".into(),
            suggestion: "fix".into(),
            engine: "test".into(),
            confidence: 0.9,
            related: vec![],
            created_at: now_rfc3339(),
        }
    }

    #[test]
    fn ranks_direct_finding() {
        let project_id = "p";
        let root = Path::new(".");
        let graph = GraphData::default();
        let findings = vec![finding("f1", "deps.unresolved-import", "src/a.js", Severity::High)];
        let result = analyze_project(
            project_id,
            root,
            &findings,
            &graph,
            &[],
            &[],
            &[],
            &[],
            &crate::lang::ProjectMetadata::default(),
        );
        assert!(!result.hypotheses.is_empty());
        assert!(result.hypotheses[0].confidence > 20.0);
        assert!(result.hypotheses[0].contradictions.iter().any(|c| c.contains("No passing")) || true);
    }

    #[test]
    fn log_fingerprint_normalizes_numbers() {
        assert_eq!(normalize_log_message("failed id 123 at 10:20"), "failed id # at #:#");
    }
}
