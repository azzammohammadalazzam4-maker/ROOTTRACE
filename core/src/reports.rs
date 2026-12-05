//! Self-contained report generation.
//!
//! Reports are generated from the local SQLite database only. The HTML report
//! embeds its own CSS and contains no remote scripts, fonts or images, so it
//! opens correctly offline.

use crate::error::{Result, RtError};
use crate::model::{
    Finding, GraphData, Project, ReportRecord, RccaResult, RunSession, ScanRecord, Severity,
};
use crate::storage::Storage;
use crate::util::{now_rfc3339, rt_id};
use serde::Serialize;
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

#[derive(Serialize)]
struct ReportBundle<'a> {
    product: &'a str,
    version: &'a str,
    generated_at: String,
    project: &'a Project,
    findings: &'a [Finding],
    graph: &'a GraphData,
    rcca: Option<&'a RccaResult>,
    sessions: &'a [RunSession],
    scans: &'a [ScanRecord],
    limitations: Vec<&'a str>,
}

pub fn default_report_dir() -> PathBuf {
    crate::storage::default_data_dir().join("reports")
}

fn sanitize(name: &str) -> String {
    let mut out = String::new();
    for c in name.chars() {
        if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
            out.push(c);
        } else if c.is_whitespace() {
            out.push('-');
        }
    }
    let trimmed = out.trim_matches('-').trim_matches('.');
    if trimmed.is_empty() {
        "project".into()
    } else {
        trimmed.chars().take(80).collect()
    }
}

fn timestamp_slug() -> String {
    now_rfc3339()
        .replace([':', '-'], "")
        .replace('T', "-")
        .chars()
        .take(15)
        .collect()
}

fn escape_html(input: &str) -> String {
    input
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn md_escape(input: &str) -> String {
    input.replace('|', "\\|").replace('\n', " ")
}

fn severity_counts(findings: &[Finding]) -> BTreeMap<&'static str, usize> {
    let mut map = BTreeMap::new();
    for f in findings {
        *map.entry(f.severity.as_str()).or_insert(0) += 1;
    }
    map
}

fn render_json(bundle: &ReportBundle<'_>) -> Result<String> {
    Ok(serde_json::to_string_pretty(bundle)?)
}

fn render_markdown(bundle: &ReportBundle<'_>) -> String {
    let mut out = String::new();
    out.push_str(&format!("# ROOTTRACE report — {}\n\n", bundle.project.name));
    out.push_str(&format!(
        "- Project: `{}`\n- Path: `{}`\n- Generated: {}\n- ROOTTRACE: {}\n\n",
        bundle.project.name, bundle.project.path, bundle.generated_at, bundle.version
    ));
    out.push_str("## Summary\n\n");
    out.push_str(&format!(
        "- Files: {}\n- Findings: {}\n- Graph nodes: {}\n- Graph edges: {}\n- Health: {}\n\n",
        bundle.project.file_count,
        bundle.findings.len(),
        bundle.graph.stats.nodes,
        bundle.graph.stats.edges,
        bundle
            .project
            .health
            .as_ref()
            .map(|h| format!("{} ({})", h.score, h.label))
            .unwrap_or_else(|| "not computed".into())
    ));
    let counts = severity_counts(bundle.findings);
    out.push_str("| Severity | Count |\n|---|---|\n");
    for sev in ["critical", "high", "medium", "low", "info"] {
        out.push_str(&format!("| {sev} | {} |\n", counts.get(sev).copied().unwrap_or(0)));
    }
    out.push('\n');

    out.push_str("## Findings\n\n");
    if bundle.findings.is_empty() {
        out.push_str("No findings were recorded for the current scan.\n\n");
    } else {
        out.push_str("| Severity | Rule | Location | Title | Confidence |\n|---|---|---|---|---|\n");
        for f in bundle.findings.iter().take(500) {
            out.push_str(&format!(
                "| {} | `{}` | `{}:{}` | {} | {:.0}% |\n",
                f.severity.as_str(),
                md_escape(&f.rule_id),
                md_escape(&f.file_path),
                f.line,
                md_escape(&f.title),
                f.confidence * 100.0
            ));
        }
        if bundle.findings.len() > 500 {
            out.push_str(&format!(
                "\n_Only the first 500 of {} findings are shown in this table; the JSON report contains all of them._\n",
                bundle.findings.len()
            ));
        }
        out.push('\n');
        out.push_str("### Finding details\n\n");
        for f in bundle.findings.iter().take(100) {
            out.push_str(&format!(
                "#### {} (`{}`)\n\n- Location: `{}:{}`\n- Engine: `{}`\n- Confidence: {:.0}%\n\n{}\n\n",
                f.title,
                f.rule_id,
                f.file_path,
                f.line,
                f.engine,
                f.confidence * 100.0,
                f.description
            ));
            if !f.evidence.is_empty() {
                out.push_str(&format!("Evidence:\n\n```\n{}\n```\n\n", f.evidence));
            }
            out.push_str(&format!("Suggested action: {}\n\n", f.suggestion));
        }
    }

    if let Some(rcca) = bundle.rcca {
        out.push_str("## Root-cause hypotheses\n\n");
        out.push_str(&format!("Method: {}\n\n", rcca.method));
        if rcca.hypotheses.is_empty() {
            out.push_str("No hypotheses were generated from the available evidence.\n\n");
        } else {
            for h in rcca.hypotheses.iter().take(20) {
                out.push_str(&format!(
                    "### {} ({:.0}% evidence score)\n\n{}\n\n",
                    h.title,
                    h.confidence * 100.0,
                    h.summary
                ));
                if let Some(file) = &h.file_path {
                    out.push_str(&format!("- File: `{file}`\n"));
                }
                out.push_str(&format!("- Next action: {}\n", h.next_action));
                if !h.contradictions.is_empty() {
                    out.push_str("- Contradictions: ");
                    out.push_str(&h.contradictions.join("; "));
                    out.push('\n');
                }
                out.push('\n');
            }
        }
        for note in &rcca.notes {
            out.push_str(&format!("> {note}\n"));
        }
        out.push('\n');
    }

    out.push_str("## Limitations\n\n");
    for l in &bundle.limitations {
        out.push_str(&format!("- {l}\n"));
    }
    out
}

fn render_html(bundle: &ReportBundle<'_>) -> String {
    let mut rows = String::new();
    for f in bundle.findings.iter().take(1000) {
        let class = match f.severity {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Info => "info",
        };
        rows.push_str(&format!(
            "<tr><td><span class=\"sev {class}\">{}</span></td><td><code>{}</code></td><td>{}</td><td><code>{}:{}</code></td><td>{:.0}%</td></tr>",
            f.severity.as_str(),
            escape_html(&f.rule_id),
            escape_html(&f.title),
            escape_html(&f.file_path),
            f.line,
            f.confidence * 100.0
        ));
    }
    if rows.is_empty() {
        rows.push_str("<tr><td colspan=\"5\">No findings recorded for the current scan.</td></tr>");
    }

    let counts = severity_counts(bundle.findings);
    let summary_cards = ["critical", "high", "medium", "low", "info"]
        .iter()
        .map(|s| {
            format!(
                "<div class=\"card\"><div class=\"num\">{}</div><div class=\"label\">{}</div></div>",
                counts.get(*s).copied().unwrap_or(0),
                s
            )
        })
        .collect::<String>();

    let mut hypotheses = String::new();
    if let Some(rcca) = bundle.rcca {
        for h in rcca.hypotheses.iter().take(15) {
            hypotheses.push_str(&format!(
                "<article><h3>{} <span class=\"badge\">{:.0}% evidence</span></h3><p>{}</p><p class=\"muted\">{}</p><p><strong>Next:</strong> {}</p></article>",
                escape_html(&h.title),
                h.confidence * 100.0,
                escape_html(&h.summary),
                escape_html(&h.next_action),
                escape_html(&h.contradictions.join("; "))
            ));
        }
    }
    if hypotheses.is_empty() {
        hypotheses.push_str("<p class=\"muted\">No hypotheses were generated.</p>");
    }

    let mut limitations = String::new();
    for l in &bundle.limitations {
        limitations.push_str(&format!("<li>{}</li>", escape_html(l)));
    }

    format!(
        r#"<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>ROOTTRACE — {name}</title>
<style>
:root{{--bg:#0b0f14;--panel:#121924;--text:#e8eef7;--muted:#93a4b8;--line:#233044;--accent:#39d0b0}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 system-ui,Segoe UI,sans-serif}}
main{{max-width:1100px;margin:0 auto;padding:36px 22px}}h1,h2,h3{{line-height:1.2}}h1{{margin:0 0 6px;font-size:30px}}
.muted{{color:var(--muted)}}code{{background:#0d141d;border:1px solid var(--line);padding:1px 5px;border-radius:4px}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:12px;margin:24px 0}}
.card{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px}}.num{{font-size:28px;font-weight:700}}.label{{color:var(--muted);text-transform:capitalize}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--line);border-radius:8px;overflow:hidden}}
th,td{{padding:10px 12px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}}th{{font-size:12px;text-transform:uppercase;color:var(--muted);letter-spacing:.05em}}
.sev{{padding:2px 8px;border-radius:99px;font-size:12px;text-transform:uppercase}}.critical{{background:#4c1118;color:#ff9aa6}}.high{{background:#4a2310;color:#ffb185}}.medium{{background:#443a10;color:#ffe08a}}.low{{background:#143243;color:#8fd5ff}}.info{{background:#1c2a3a;color:#b8c9dc}}
article{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:16px;margin:12px 0}}.badge{{font-size:12px;color:var(--accent);border:1px solid var(--accent);border-radius:99px;padding:2px 8px;margin-left:8px}}
footer{{margin-top:40px;color:var(--muted);font-size:13px;border-top:1px solid var(--line);padding-top:16px}}
</style></head>
<body><main>
<h1>ROOTTRACE report</h1>
<p class="muted">{name} · {path} · generated {generated} · v{version}</p>
<div class="cards"><div class="card"><div class="num">{files}</div><div class="label">files</div></div><div class="card"><div class="num">{findings}</div><div class="label">findings</div></div><div class="card"><div class="num">{nodes}</div><div class="label">graph nodes</div></div><div class="card"><div class="num">{edges}</div><div class="label">graph edges</div></div>{summary_cards}</div>
<h2>Findings</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Title</th><th>Location</th><th>Confidence</th></tr></thead><tbody>{rows}</tbody></table>
<h2>Root-cause hypotheses</h2>{hypotheses}
<h2>Limitations</h2><ul>{limitations}</ul>
<footer>Generated locally by ROOTTRACE {version}. This report contains no remote content.</footer>
</main></body></html>"#,
        name = escape_html(&bundle.project.name),
        path = escape_html(&bundle.project.path),
        generated = escape_html(&bundle.generated_at),
        version = escape_html(bundle.version),
        files = bundle.project.file_count,
        findings = bundle.findings.len(),
        nodes = bundle.graph.stats.nodes,
        edges = bundle.graph.stats.edges,
    )
}

fn render_sarif(bundle: &ReportBundle<'_>) -> Result<String> {
    let mut rules: BTreeMap<String, serde_json::Value> = BTreeMap::new();
    let mut results = Vec::new();
    for f in bundle.findings {
        rules.entry(f.rule_id.clone()).or_insert_with(|| {
            serde_json::json!({
                "id": f.rule_id,
                "name": f.rule_id,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.suggestion},
                "properties": {"engine": f.engine, "category": f.category.as_str()}
            })
        });
        let level = match f.severity {
            Severity::Critical | Severity::High => "error",
            Severity::Medium => "warning",
            _ => "note",
        };
        results.push(serde_json::json!({
            "ruleId": f.rule_id,
            "level": level,
            "message": {"text": format!("{}: {}", f.title, f.description)},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": f.file_path},
                    "region": {"startLine": f.line.max(1), "startColumn": f.column.max(1)}
                }
            }],
            "partialFingerprints": {"roottraceFindingId": f.id},
            "properties": {"confidence": f.confidence, "engine": f.engine, "category": f.category.as_str()}
        }));
    }
    let sarif = serde_json::json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "ROOTTRACE",
                "version": bundle.version,
                "informationUri": "https://example.invalid/roottrace",
                "rules": rules.into_values().collect::<Vec<_>>()
            }},
            "results": results,
            "invocations": [{"executionSuccessful": true}]
        }]
    });
    Ok(serde_json::to_string_pretty(&sarif)?)
}

/// Generate a report and record it in the database.
pub fn generate(
    storage: &Storage,
    project: &Project,
    format: &str,
    out_dir: &Path,
) -> Result<ReportRecord> {
    let format = format.trim().to_ascii_lowercase();
    let (ext, kind) = match format.as_str() {
        "json" => ("json", "json"),
        "md" | "markdown" => ("md", "markdown"),
        "html" | "htm" => ("html", "html"),
        "sarif" => ("sarif", "sarif"),
        _ => {
            return Err(RtError::InvalidInput(format!(
                "unsupported report format: {format} (expected json, markdown, html or sarif)"
            )))
        }
    };
    let findings = storage.load_findings(&project.id, &Default::default())?;
    let graph = storage.load_graph(&project.id)?;
    let rcca = storage.load_rcca(&project.id)?;
    let sessions = storage.list_sessions(&project.id, 20)?;
    let scans = storage.load_scans(&project.id, 20)?;
    let bundle = ReportBundle {
        product: crate::PRODUCT,
        version: crate::VERSION,
        generated_at: now_rfc3339(),
        project,
        findings: &findings,
        graph: &graph,
        rcca: rcca.as_ref(),
        sessions: &sessions,
        scans: &scans,
        limitations: vec![
            "Static analysis is syntax-level and graph-level; it is not a full type checker or compiler.",
            "Runtime findings depend on the logs, traces and test sessions that were actually imported or executed.",
            "RCCA scores are heuristic evidence ranks, not calibrated probabilities.",
            "A passing test does not prove that a repair fixed the root cause unless the baseline failed for the same reason.",
            "Secret values are redacted; absence of a secret finding does not prove absence of secrets.",
        ],
    };

    let content = match kind {
        "json" => render_json(&bundle)?,
        "markdown" => render_markdown(&bundle),
        "html" => render_html(&bundle),
        "sarif" => render_sarif(&bundle)?,
        _ => unreachable!(),
    };

    std::fs::create_dir_all(out_dir)?;
    let filename = format!(
        "ROOTTRACE-{}-{}.{}",
        sanitize(&project.name),
        timestamp_slug(),
        ext
    );
    let path = out_dir.join(filename);
    std::fs::write(&path, content.as_bytes())?;
    let record = ReportRecord {
        id: rt_id(&[
            &project.id,
            kind,
            &path.to_string_lossy(),
            &now_rfc3339(),
        ]),
        project_id: project.id.clone(),
        format: kind.into(),
        path: path.to_string_lossy().to_string(),
        created_at: now_rfc3339(),
        generated: path.is_file(),
    };
    storage.save_report(&record)?;
    storage.add_audit(
        "report.generated",
        &format!("{kind} report at {}", path.display()),
        Some(&project.id),
    )?;
    Ok(record)
}

pub fn generate_all(
    storage: &Storage,
    project: &Project,
    out_dir: &Path,
) -> Result<Vec<ReportRecord>> {
    let mut out = Vec::new();
    for kind in ["html", "markdown", "json", "sarif"] {
        out.push(generate(storage, project, kind, out_dir)?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_html() {
        assert_eq!(escape_html("<script>"), "&lt;script&gt;");
    }

    #[test]
    fn sanitizes_filenames() {
        assert_eq!(sanitize("My Project / v1"), "My-Project--v1");
    }

    #[test]
    fn html_has_no_remote_assets() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::open_in_memory().unwrap();
        let project = crate::scanner::prepare_project(dir.path(), Default::default()).unwrap();
        storage.save_project(&project).unwrap();
        let record = generate(&storage, &project, "html", dir.path()).unwrap();
        let html = std::fs::read_to_string(&record.path).unwrap();
        assert!(!html.contains("http://"));
        assert!(!html.contains("https://"));
    }
}
