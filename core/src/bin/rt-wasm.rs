//! WASI entry point for the ROOTTRACE analysis core.
//!
//! The desktop shell owns filesystem walking (Node's WASI filesystem support
//! is incomplete on Windows) and supplies file contents over stdin as JSON.
//! This module performs the real language detection, parsing, dependency graph,
//! static analysis and RCCA scoring. It never writes to the project.

use roottrace_core::{analysis, graph, model::*, rcca, scanner};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::io::Read;

#[derive(Deserialize, Default)]
struct Evidence {
    #[serde(default)]
    sessions: Vec<RunSession>,
    #[serde(default)]
    logs: Vec<LogEvent>,
    #[serde(default)]
    spans: Vec<Span>,
    #[serde(default)]
    commits: Vec<Commit>,
}

#[derive(Deserialize)]
struct Request {
    root: String,
    #[serde(default)]
    options: ScanOptions,
    #[serde(default)]
    project_id: String,
    #[serde(default)]
    files: Vec<scanner::ContentFile>,
    #[serde(default)]
    evidence: Evidence,
}

#[derive(Serialize)]
struct MetaOut {
    frameworks: Vec<String>,
    package_managers: Vec<String>,
    entry_points: Vec<String>,
    warnings: Vec<String>,
}

#[derive(Serialize)]
struct Success {
    ok: bool,
    project: Project,
    files: Vec<FileEntry>,
    facts: HashMap<String, FileFacts>,
    findings: Vec<Finding>,
    graph: GraphData,
    stats: ScanStats,
    rcca: RccaResult,
    health: Option<HealthInfo>,
    meta: MetaOut,
}

fn main() {
    let mut input = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut input) {
        fail(&format!("cannot read request from stdin: {e}"));
    }
    let request: Request = match serde_json::from_str(&input) {
        Ok(r) => r,
        Err(e) => fail(&format!("invalid request JSON: {e}")),
    };
    let project_id = if request.project_id.is_empty() {
        uuid::Uuid::new_v4().to_string()
    } else {
        request.project_id.clone()
    };
    let root = std::path::Path::new(&request.root);
    let mut settings = ProjectSettings::default();
    settings.max_file_size_kb = request.options.max_file_size_kb;
    settings.extra_exclusions = request.options.extra_exclusions.clone();
    let project_base = Project {
        id: project_id.clone(),
        name: root
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("project")
            .to_string(),
        path: request.root.clone(),
        created_at: roottrace_core::util::now_rfc3339(),
        last_scan_at: None,
        status: "new".into(),
        file_count: 0,
        total_bytes: 0,
        languages: Vec::new(),
        frameworks: Vec::new(),
        package_managers: Vec::new(),
        entry_points: Vec::new(),
        health: None,
        settings,
    };
    let artifacts = match scanner::scan_contents(&project_id, root, request.files, &request.options) {
        Ok(a) => a,
        Err(e) => fail(&e.to_string()),
    };
    let build = graph::build_graph(
        &project_id,
        &artifacts.files,
        &artifacts.facts,
        &artifacts.meta,
    );
    let analysis_out = analysis::analyze(
        &project_id,
        &artifacts.files,
        &artifacts.facts,
        &build.graph,
        &build.unresolved,
        &artifacts.meta,
        &artifacts.stats.warnings,
    );
    let rcca_out = rcca::analyze_project(
        &project_id,
        root,
        &analysis_out.findings,
        &build.graph,
        &request.evidence.sessions,
        &request.evidence.commits,
        &request.evidence.logs,
        &request.evidence.spans,
        &artifacts.meta,
    );
    let (languages, total_bytes) = scanner::inventory(&artifacts.files);
    let project = Project {
        id: project_id,
        name: project_base.name,
        path: project_base.path,
        created_at: project_base.created_at,
        last_scan_at: Some(roottrace_core::util::now_rfc3339()),
        status: "scanned".into(),
        file_count: artifacts.files.len() as u64,
        total_bytes,
        languages,
        frameworks: artifacts.meta.frameworks.clone(),
        package_managers: artifacts.meta.package_managers.clone(),
        entry_points: artifacts.meta.entry_points.clone(),
        health: analysis_out.health.clone(),
        settings: project_base.settings,
    };
    let meta = MetaOut {
        frameworks: artifacts.meta.frameworks.clone(),
        package_managers: artifacts.meta.package_managers.clone(),
        entry_points: artifacts.meta.entry_points.clone(),
        warnings: artifacts.meta.warnings.clone(),
    };
    let out = Success {
        ok: true,
        project,
        files: artifacts.files,
        facts: artifacts.facts,
        findings: analysis_out.findings,
        graph: build.graph,
        stats: artifacts.stats,
        rcca: rcca_out,
        health: analysis_out.health,
        meta,
    };
    match serde_json::to_string(&out) {
        Ok(json) => println!("{json}"),
        Err(e) => fail(&format!("could not serialize result: {e}")),
    }
}

fn fail(message: &str) -> ! {
    let payload = serde_json::json!({"ok": false, "error": message});
    println!("{payload}");
    std::process::exit(1);
}
