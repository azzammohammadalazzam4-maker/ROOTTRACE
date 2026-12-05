import fs from 'node:fs';
import path from 'node:path';
import { summarize as summarizeLogs } from './logs.mjs';
import { summarizeSpans } from './traces.mjs';
import { nowIso, rtId, ensureDir, escapeHtml, humanBytes, toPosix, VERSION } from './util.mjs';

const FORMAT_EXT = { html: 'html', markdown: 'md', json: 'json', sarif: 'sarif' };
const SEV_TO_SARIF = { critical: 'error', high: 'error', medium: 'warning', low: 'note', info: 'note' };

function snapshot(store, projectId) {
  const project = store.getProject(projectId);
  if (!project) throw Object.assign(new Error('project not found'), { status: 404 });
  const findings = store.loadFindings(projectId);
  const graph = store.loadGraph(projectId);
  const rcca = store.loadRcca(projectId);
  const repairs = store.listRepairs(projectId);
  const scans = store.loadScans(projectId);
  const commits = store.loadCommits(projectId);
  const logs = store.loadLogs(projectId, 5000);
  const spans = store.loadSpans(projectId);
  const logSummary = summarizeLogs(projectId, logs.map((l) => ({
    ...l, level: l.level, message: l.message, timestamp: l.timestamp, trace_id: l.trace_id, stack: l.stack,
  })));
  const traceSummary = spans.length ? summarizeSpans(spans) : null;
  return { project, findings, graph, rcca, repairs, scans, commits, logs, logSummary, traceSummary };
}

function mdEscape(s) {
  return String(s ?? '').replace(/\|/g, '\\|').replace(/\r?\n/g, ' ');
}

function renderMarkdown(data) {
  const { project, findings, graph, rcca, repairs, scans, commits, logSummary, traceSummary } = data;
  const lines = [];
  lines.push(`# ROOTTRACE report — ${project.name}`);
  lines.push('');
  lines.push(`- Project path: \`${project.path}\``);
  lines.push(`- Generated: ${nowIso()}`);
  lines.push(`- ROOTTRACE version: ${VERSION}`);
  lines.push(`- Health score: ${project.health?.score ?? 'n/a'} (${project.health?.label ?? 'not scored'})`);
  lines.push(`- Files indexed: ${project.file_count} (${humanBytes(project.total_bytes)})`);
  lines.push(`- Findings: ${findings.length}`);
  lines.push('');
  lines.push('## Severity breakdown');
  lines.push('');
  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  lines.push('| Severity | Count |');
  lines.push('| --- | --- |');
  for (const s of ['critical', 'high', 'medium', 'low', 'info']) lines.push(`| ${s} | ${counts[s] || 0} |`);
  lines.push('');
  lines.push('## Findings');
  lines.push('');
  if (!findings.length) lines.push('No findings were recorded.');
  else {
    lines.push('| Severity | Rule | Location | Title | Confidence |');
    lines.push('| --- | --- | --- | --- | --- |');
    for (const f of findings) {
      lines.push(`| ${f.severity} | ${mdEscape(f.rule_id)} | ${mdEscape(f.file_path)}:${f.line} | ${mdEscape(f.title)} | ${Math.round(Number(f.confidence) * 100)}% |`);
    }
  }
  lines.push('');
  lines.push('## Dependency graph');
  lines.push('');
  lines.push(`- Nodes: ${graph.stats?.nodes ?? graph.nodes.length}`);
  lines.push(`- Edges: ${graph.stats?.edges ?? graph.edges.length}`);
  lines.push(`- Cycles: ${graph.cycles?.length ?? 0}`);
  lines.push('');
  lines.push('## Root cause analysis');
  lines.push('');
  if (!rcca) lines.push('No RCCA run is stored for this project.');
  else {
    lines.push(rcca.method || '');
    lines.push('');
    if (!rcca.hypotheses.length) lines.push('No hypotheses reached the evidence threshold.');
    for (const h of rcca.hypotheses) {
      lines.push(`### ${h.title}`);
      lines.push('');
      lines.push(`Confidence: **${Math.round(Number(h.confidence) * 100)}%** (${h.confidence_label})`);
      lines.push('');
      lines.push(h.summary);
      lines.push('');
      lines.push(`Next action: ${h.next_action}`);
      lines.push('');
      if (h.evidence?.length) {
        lines.push('Evidence:');
        for (const e of h.evidence) lines.push(`- [${e.source}] ${e.description}${e.file ? ` (${e.file}${e.line ? `:${e.line}` : ''})` : ''}`);
        lines.push('');
      }
      if (h.contradictions?.length) {
        lines.push('Contradictions:');
        for (const c of h.contradictions) lines.push(`- ${c}`);
        lines.push('');
      }
    }
  }
  lines.push('## Repairs');
  lines.push('');
  if (!repairs.length) lines.push('No repair proposals were created.');
  for (const r of repairs) {
    lines.push(`- **${r.title}** — status: ${r.status}, risk: ${r.risk}${r.verification ? `, verification: ${r.verification.status}` : ''}`);
  }
  lines.push('');
  lines.push('## Runtime evidence');
  lines.push('');
  lines.push(`- Log events: ${logSummary.events_ingested} in ${logSummary.groups.length} groups`);
  lines.push(`- Trace spans: ${traceSummary?.span_count ?? 0} across ${traceSummary?.trace_count ?? 0} traces`);
  lines.push(`- Git commits read: ${commits.length}`);
  lines.push('');
  lines.push('## Scan history');
  lines.push('');
  if (!scans.length) lines.push('No scans recorded.');
  for (const s of scans.slice(0, 20)) lines.push(`- ${s.finished_at}: ${s.file_count} files, ${s.finding_count} findings, ${s.duration_ms} ms`);
  lines.push('');
  lines.push('## Limitations');
  lines.push('');
  lines.push('- Static analysis is syntax-level and graph-based; it does not prove runtime behavior.');
  lines.push('- RCCA confidence values are deterministic evidence ranks, not calibrated probabilities.');
  lines.push('- Repair verification re-scans an isolated copy; it is not a full test suite unless a test command was explicitly run.');
  lines.push('- No data was uploaded. Reports are written to the local ROOTTRACE data directory.');
  lines.push('');
  return lines.join('\n');
}

function renderHtml(data, language) {
  const { project, findings, graph, rcca, repairs, scans, commits, logSummary, traceSummary } = data;
  const counts = {};
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  const dir = language === 'ar' ? 'rtl' : 'ltr';
  const sevRow = ['critical', 'high', 'medium', 'low', 'info'].map((s) =>
    `<div class="bar"><span class="label">${s}</span><span class="track"><span class="fill sev-${s}" style="width:${findings.length ? Math.round(((counts[s] || 0) / findings.length) * 100) : 0}%"></span></span><span class="num">${counts[s] || 0}</span></div>`).join('');
  const findingRows = findings.map((f) => `<tr>
    <td><span class="sev sev-${escapeHtml(f.severity)}">${escapeHtml(f.severity)}</span></td>
    <td><code>${escapeHtml(f.rule_id)}</code></td>
    <td><code>${escapeHtml(f.file_path)}:${f.line}</code></td>
    <td>${escapeHtml(f.title)}<div class="muted">${escapeHtml(f.description)}</div></td>
    <td>${Math.round(Number(f.confidence) * 100)}%</td>
  </tr>`).join('');
  const hypotheses = (rcca?.hypotheses ?? []).map((h) => `<article class="card">
    <h3>${escapeHtml(h.title)} <span class="pill">${Math.round(Number(h.confidence) * 100)}%</span></h3>
    <p>${escapeHtml(h.summary)}</p>
    <p class="muted">Next action: ${escapeHtml(h.next_action)}</p>
    ${(h.evidence || []).map((e) => `<div class="evidence">[${escapeHtml(e.source)}] ${escapeHtml(e.description)}${e.file ? ` — <code>${escapeHtml(e.file)}${e.line ? `:${e.line}` : ''}</code>` : ''}</div>`).join('')}
    ${(h.contradictions || []).length ? `<div class="contradictions"><strong>Contradictions</strong><ul>${h.contradictions.map((c) => `<li>${escapeHtml(c)}</li>`).join('')}</ul></div>` : ''}
  </article>`).join('');
  const repairsRows = repairs.map((r) => `<tr><td>${escapeHtml(r.title)}</td><td>${escapeHtml(r.status)}</td><td>${escapeHtml(r.risk)}</td><td>${r.verification ? escapeHtml(r.verification.status) : '—'}</td></tr>`).join('');
  const scanRows = scans.slice(0, 30).map((s) => `<tr><td>${escapeHtml(s.finished_at)}</td><td>${s.file_count}</td><td>${s.finding_count}</td><td>${s.duration_ms} ms</td></tr>`).join('');

  return `<!doctype html>
<html lang="${language === 'ar' ? 'ar' : 'en'}" dir="${dir}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>ROOTTRACE — ${escapeHtml(project.name)}</title>
<style>
  :root { color-scheme: dark; --bg:#0b0f14; --panel:#101720; --line:#22303f; --text:#dbe7f3; --muted:#8296a8; --accent:#3ddc97; --danger:#ff5d6c; }
  * { box-sizing: border-box; }
  body { margin:0; background:var(--bg); color:var(--text); font:14px/1.55 "Segoe UI",Tahoma,system-ui,sans-serif; }
  main { max-width:1100px; margin:0 auto; padding:32px 20px 80px; }
  header { border-bottom:1px solid var(--line); padding-bottom:20px; margin-bottom:28px; }
  h1 { margin:0 0 6px; font-size:28px; letter-spacing:.5px; }
  h2 { margin:34px 0 14px; font-size:18px; }
  h3 { margin:0 0 8px; font-size:15px; }
  .muted { color:var(--muted); font-size:12.5px; }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:12px; }
  .stat,.card { background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:14px; }
  .stat b { display:block; font-size:24px; }
  .bar { display:grid; grid-template-columns:90px 1fr 40px; gap:10px; align-items:center; margin:6px 0; }
  .track { background:#17222e; height:8px; border-radius:6px; overflow:hidden; }
  .fill { display:block; height:100%; }
  .sev-critical { background:#ff4d5e; } .sev-high { background:#ff8a4d; } .sev-medium { background:#ffc857; } .sev-low { background:#5aa9ff; } .sev-info { background:#7a8b9c; }
  .pill { background:#1d2a37; border:1px solid var(--line); border-radius:20px; padding:2px 9px; font-size:12px; }
  table { width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }
  th,td { text-align:start; padding:9px 10px; border-bottom:1px solid var(--line); vertical-align:top; }
  th { background:#0e151d; font-size:12px; color:var(--muted); text-transform:uppercase; letter-spacing:.6px; }
  tr:last-child td { border-bottom:0; }
  code { font-family:Consolas,"Cascadia Code",monospace; font-size:12.5px; color:#9ad9ff; }
  .sev { display:inline-block; padding:1px 7px; border-radius:4px; color:#08110c; font-weight:600; font-size:11px; text-transform:uppercase; }
  .evidence { border-inline-start:2px solid var(--accent); padding-inline-start:10px; margin:6px 0; font-size:12.5px; }
  .contradictions { margin-top:10px; border:1px solid #4a3a22; background:#1c1710; padding:8px 12px; border-radius:8px; font-size:12.5px; }
  footer { margin-top:40px; border-top:1px solid var(--line); padding-top:14px; color:var(--muted); font-size:12px; }
</style>
</head>
<body>
<main>
<header>
  <h1>ROOTTRACE report</h1>
  <div class="muted">${escapeHtml(project.name)} — <code>${escapeHtml(project.path)}</code></div>
  <div class="muted">Generated ${escapeHtml(nowIso())} · ROOTTRACE ${VERSION} · local-only analysis</div>
</header>

<section class="grid">
  <div class="stat"><span class="muted">Health</span><b>${project.health?.score ?? '—'}</b><span class="muted">${escapeHtml(project.health?.label ?? 'not scored')}</span></div>
  <div class="stat"><span class="muted">Files</span><b>${project.file_count}</b><span class="muted">${humanBytes(project.total_bytes)}</span></div>
  <div class="stat"><span class="muted">Findings</span><b>${findings.length}</b><span class="muted">${counts.critical || 0} critical</span></div>
  <div class="stat"><span class="muted">Graph</span><b>${graph.stats?.nodes ?? graph.nodes.length}</b><span class="muted">nodes · ${graph.stats?.edges ?? graph.edges.length} edges</span></div>
  <div class="stat"><span class="muted">Hypotheses</span><b>${rcca?.hypotheses?.length ?? 0}</b><span class="muted">evidence-ranked</span></div>
  <div class="stat"><span class="muted">Repairs</span><b>${repairs.length}</b><span class="muted">${repairs.filter((r) => r.verification?.status === 'verified').length} verified</span></div>
</section>

<h2>Severity breakdown</h2>
${sevRow}

<h2>Findings</h2>
${findingRows ? `<table><thead><tr><th>Severity</th><th>Rule</th><th>Location</th><th>Title</th><th>Confidence</th></tr></thead><tbody>${findingRows}</tbody></table>` : '<p class="muted">No findings were recorded.</p>'}

<h2>Root cause analysis</h2>
${rcca ? `<p class="muted">${escapeHtml(rcca.method || '')}</p>${hypotheses || '<p class="muted">No hypotheses reached the evidence threshold.</p>'}` : '<p class="muted">No RCCA run is stored.</p>'}

<h2>Repairs</h2>
${repairsRows ? `<table><thead><tr><th>Repair</th><th>Status</th><th>Risk</th><th>Verification</th></tr></thead><tbody>${repairsRows}</tbody></table>` : '<p class="muted">No repair proposals were created.</p>'}

<h2>Runtime evidence</h2>
<div class="grid">
  <div class="stat"><span class="muted">Log events</span><b>${logSummary.events_ingested}</b><span class="muted">${logSummary.groups.length} groups</span></div>
  <div class="stat"><span class="muted">Trace spans</span><b>${traceSummary?.span_count ?? 0}</b><span class="muted">${traceSummary?.trace_count ?? 0} traces</span></div>
  <div class="stat"><span class="muted">Git commits</span><b>${commits.length}</b><span class="muted">read-only history</span></div>
  <div class="stat"><span class="muted">Scans</span><b>${scans.length}</b><span class="muted">recorded</span></div>
</div>

<h2>Scan history</h2>
${scanRows ? `<table><thead><tr><th>Finished</th><th>Files</th><th>Findings</th><th>Duration</th></tr></thead><tbody>${scanRows}</tbody></table>` : '<p class="muted">No scans recorded.</p>'}

<footer>
  <strong>Limitations.</strong> Static analysis is syntax-level and graph-based; it does not prove runtime behavior.
  RCCA confidence values are deterministic evidence ranks, not calibrated probabilities. Repair verification re-scans an
  isolated copy and is not a full test suite unless a test command was explicitly executed. No data left this machine.
</footer>
</main>
</body>
</html>`;
}

function renderSarif(data) {
  const { project, findings } = data;
  const ruleMap = new Map();
  for (const f of findings) {
    if (!ruleMap.has(f.rule_id)) {
      ruleMap.set(f.rule_id, {
        id: f.rule_id,
        name: f.rule_id.replace(/[^A-Za-z0-9]+/g, '_'),
        shortDescription: { text: f.title },
        fullDescription: { text: f.description || f.title },
        defaultConfiguration: { level: SEV_TO_SARIF[f.severity] || 'note' },
        help: { text: f.suggestion || f.description || '' },
        properties: { category: f.category, engine: f.engine, confidence: f.confidence },
      });
    }
  }
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [{
      tool: {
        driver: {
          name: 'ROOTTRACE',
          informationUri: 'https://github.com/roottrace/roottrace',
          version: VERSION,
          rules: [...ruleMap.values()],
        },
      },
      automationDetails: { id: `roottrace/${project.id}` },
      originalUriBaseIds: { SRCROOT: { uri: `file:///${toPosix(project.path).replace(/ /g, '%20')}/` } },
      results: findings.map((f) => ({
        ruleId: f.rule_id,
        ruleIndex: [...ruleMap.keys()].indexOf(f.rule_id),
        level: SEV_TO_SARIF[f.severity] || 'note',
        message: { text: `${f.title}. ${f.description}`.trim() },
        locations: [{
          physicalLocation: {
            artifactLocation: { uri: toPosix(f.file_path), uriBaseId: 'SRCROOT' },
            region: { startLine: Number(f.line) || 1, startColumn: Number(f.column) || 1, endLine: Number(f.end_line) || Number(f.line) || 1 },
          },
        }],
        partialFingerprints: { primaryLocationLineHash: `${f.rule_id}:${f.file_path}:${f.line}` },
        properties: { severity: f.severity, category: f.category, engine: f.engine, confidence: f.confidence, evidence: f.evidence },
      })),
      invocations: [{
        executionSuccessful: true,
        startTimeUtc: nowIso(),
        toolExecutionNotifications: [{ level: 'note', message: { text: 'Local ROOTTRACE analysis. No network access or telemetry.' } }],
      }],
    }],
  };
}

export function generateReport(store, projectId, format, { dataDir, language } = {}) {
  const fmt = String(format || '').toLowerCase();
  if (!FORMAT_EXT[fmt]) throw Object.assign(new Error(`unsupported report format: ${format}`), { status: 400 });
  const data = snapshot(store, projectId);
  const lang = language || store.getSettings().language || 'en';
  const dir = ensureDir(path.join(dataDir, 'reports', projectId));
  const stamp = nowIso().replace(/[:.]/g, '-');
  const file = path.join(dir, `${stamp}-report.${FORMAT_EXT[fmt]}`);
  let body;
  if (fmt === 'html') body = renderHtml(data, lang);
  else if (fmt === 'markdown') body = renderMarkdown(data);
  else if (fmt === 'sarif') body = JSON.stringify(renderSarif(data), null, 2);
  else body = JSON.stringify({
    generator: { name: 'ROOTTRACE', version: VERSION, generated_at: nowIso() },
    project: data.project,
    findings: data.findings,
    graph: { nodes: data.graph.nodes, edges: data.graph.edges, cycles: data.graph.cycles, stats: data.graph.stats },
    rcca: data.rcca,
    repairs: data.repairs,
    scans: data.scans,
    commits: data.commits,
    runtime: { log_summary: data.logSummary, trace_summary: data.traceSummary },
    limitations: [
      'Static analysis is syntax-level and graph-based; it does not prove runtime behavior.',
      'RCCA confidence values are deterministic evidence ranks, not calibrated probabilities.',
      'Repair verification is an isolated re-scan, not necessarily a full test suite.',
      'All data was produced locally; no telemetry was sent.',
    ],
  }, null, 2);
  fs.writeFileSync(file, body);
  const record = {
    id: rtId([projectId, 'report', fmt, String(Date.now())]),
    project_id: projectId,
    format: fmt,
    path: file,
    created_at: nowIso(),
    generated: fs.existsSync(file) && fs.statSync(file).size > 0,
  };
  store.saveReport(record);
  store.audit('report.generated', `${fmt} report at ${file}`, projectId);
  return record;
}

export function reportContentType(format) {
  return {
    html: 'text/html; charset=utf-8',
    markdown: 'text/markdown; charset=utf-8',
    json: 'application/json; charset=utf-8',
    sarif: 'application/sarif+json; charset=utf-8',
  }[format] || 'application/octet-stream';
}
