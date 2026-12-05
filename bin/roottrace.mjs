#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { spawn } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { Store, defaultDataDir } from '../server/db.mjs';
import { performScan } from '../server/scan.mjs';
import { generateReport } from '../server/reports.mjs';
import { securityAudit } from '../server/security.mjs';
import { validateAi, testAi, aiSuggest } from '../server/ai.mjs';
import { startServer } from '../server/index.mjs';
import { runCommandInDir, commandBlockReason } from '../server/run.mjs';
import { VERSION } from '../server/util.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const root = path.resolve(here, '..');

function usage() {
  console.log(`
ROOTTRACE ${VERSION} - local-first project diagnostics

Usage:
  roottrace                        Start the local server and open the app window
  roottrace serve [--port 4319]    Start the server without opening a window
  roottrace scan <path> [--json]   Scan a project once and print a summary
  roottrace analyze <path> [--json]
                                   Scan and print findings grouped by severity
  roottrace graph <path> [--json|--dot]
                                   Build the dependency graph; --dot prints Graphviz DOT
  roottrace diagnose <path> [--json]
                                   Scan and print RCCA root-cause hypotheses
  roottrace test <path> --command "<cmd>" --yes [--timeout 120]
                                   Run an explicitly approved test command once
  roottrace findings <path>        Scan and print findings
  roottrace report <path> [--format html|markdown|json|sarif]
                                   Scan and write a report, print its path
  roottrace projects               List scanned projects
  roottrace status [--json]        Show local storage, AI and audit status
  roottrace doctor [--project id]  Run the local security self-audit
  roottrace ai status [--json]     Show the AI provider, endpoint and key state
  roottrace ai test [--json]       Check that your endpoint and key actually work
  roottrace ai ask "<text>" [--yes]
                                   Ask the configured model (remote needs --yes)
  roottrace --version              Print the version
  roottrace --help                 Show this help

Global options:
  --data <dir>    ROOTTRACE data directory (default: ${defaultDataDir()})
  --port <n>      HTTP port (default 4319)
  --no-open       Do not open an app window

All analysis runs on this machine. There are no accounts and no telemetry.
AI assist is optional and off by default: it only ever calls the endpoint you
configure, with the key you enter, after you explicitly enable it.
`);
}

function parse(argv) {
  const positional = [];
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith('--')) {
      const key = a.slice(2);
      if (key === 'json' || key === 'no-open' || key === 'help' || key === 'version') flags[key] = true;
      else if (argv[i + 1] && !argv[i + 1].startsWith('--')) flags[key] = argv[++i];
      else flags[key] = true;
    } else positional.push(a);
  }
  return { positional, flags };
}

function openWindow(url) {
  const candidates = [
    process.env['PROGRAMFILES(X86)'] && path.join(process.env['PROGRAMFILES(X86)'], 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    process.env.PROGRAMFILES && path.join(process.env.PROGRAMFILES, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    process.env.LOCALAPPDATA && path.join(process.env.LOCALAPPDATA, 'Microsoft', 'Edge', 'Application', 'msedge.exe'),
    'C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe',
    'C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe',
  ].filter(Boolean);
  const edge = candidates.find((p) => fs.existsSync(p));
  try {
    if (edge) {
      spawn(edge, [`--app=${url}`, '--start-maximized'], { detached: true, stdio: 'ignore', windowsHide: false }).unref();
      return true;
    }
    if (process.platform === 'win32') {
      spawn(process.env.ComSpec || 'cmd.exe', ['/c', 'start', '', url], { detached: true, stdio: 'ignore', windowsHide: true }).unref();
      return true;
    }
    if (process.platform === 'darwin') {
      spawn('open', [url], { detached: true, stdio: 'ignore' }).unref();
      return true;
    }
    spawn('xdg-open', [url], { detached: true, stdio: 'ignore' }).unref();
    return true;
  } catch { return false; }
}

function openStore(dataDir) {
  return new Store(path.join(dataDir, 'roottrace.db'));
}

function severityCounts(findings) {
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of findings) counts[f.severity] = (counts[f.severity] || 0) + 1;
  return counts;
}

function dotEscape(value) {
  return String(value ?? '').replace(/\\/g, '\\\\').replace(/"/g, '\\"');
}

function graphToDot(graph) {
  const lines = ['digraph roottrace {', '  rankdir=LR;', '  node [shape=box, fontsize=10];'];
  for (const n of graph.nodes) {
    lines.push(`  "${dotEscape(n.id)}" [label="${dotEscape(n.label || n.name || n.id)}"];`);
  }
  for (const e of graph.edges) {
    lines.push(`  "${dotEscape(e.from)}" -> "${dotEscape(e.to)}" [label="${dotEscape(e.kind)}"];`);
  }
  lines.push('}');
  return lines.join('\n');
}

function resolveProject(store, target) {
  if (!target) return null;
  if (fs.existsSync(target)) return { path: path.resolve(target), project: store.getProjectByPath(path.resolve(target)) };
  return { path: null, project: store.getProject(target) };
}

async function main() {
  const { positional, flags } = parse(process.argv.slice(2));
  const command = positional[0] || 'open';
  const dataDir = path.resolve(flags.data || process.env.ROOTTRACE_HOME || defaultDataDir());

  if (flags.version || command === 'version' || command === '--version') { console.log(VERSION); return; }
  if (flags.help || command === 'help' || command === '--help') { usage(); return; }

  if (command === 'open' || command === 'serve' || command === 'start') {
    const app = await startServer({ dataDir, port: Number(flags.port || process.env.ROOTTRACE_PORT || 4319), quiet: command === 'serve' });
    if (command !== 'serve' && !flags['no-open']) openWindow(app.url);
    return;
  }

  if (command === 'projects') {
    const store = openStore(dataDir);
    try {
      const projects = store.listProjects();
      if (!projects.length) { console.log('No projects have been scanned yet. Run: roottrace scan <path>'); return; }
      for (const p of projects) {
        console.log(`${p.id}  ${p.name}\n    path: ${p.path}\n    files: ${p.file_count}  findings: ${store.loadFindings(p.id).length}  last scan: ${p.last_scan_at || 'never'}`);
      }
    } finally { store.close(); }
    return;
  }

  if (command === 'doctor') {
    const store = openStore(dataDir);
    try {
      const project = flags.project ? store.getProject(flags.project) : null;
      const audit = securityAudit(store, { dataDir, projectId: project?.id });
      console.log(`ROOTTRACE security self-audit - ${audit.overall.toUpperCase()}`);
      for (const c of audit.checks) console.log(`  [${c.status.toUpperCase().padEnd(4)}] ${c.name}: ${c.detail}`);
      console.log(`\n${audit.statement}`);
      if (audit.overall === 'fail') process.exitCode = 2;
    } finally { store.close(); }
    return;
  }

  if (command === 'status') {
    const store = openStore(dataDir);
    try {
      const counts = store.counts();
      const settings = store.getSettings();
      const audit = securityAudit(store, { dataDir });
      const ai = settings.ai || {};
      const payload = {
        version: VERSION,
        data_dir: dataDir,
        database: store.path,
        counts,
        projects: store.listProjects().map((p) => ({ id: p.id, name: p.name, path: p.path, files: p.file_count, last_scan_at: p.last_scan_at })),
        ai: { enabled: ai.enabled === true, provider: ai.provider || 'ollama', endpoint: ai.base_url, remote_allowed: ai.allow_remote === true, key_set: String(ai.api_key || '').length > 0 },
        security: { overall: audit.overall, counts: audit.counts },
      };
      if (flags.json) { console.log(JSON.stringify(payload, null, 2)); return; }
      console.log(`ROOTTRACE ${VERSION}`);
      console.log(`  Data:       ${dataDir}`);
      console.log(`  Database:   ${store.path}`);
      console.log(`  Projects:   ${counts.projects}   Files: ${counts.files}   Findings: ${counts.findings}`);
      console.log(`  Sessions:   ${counts.sessions}   Scans: ${counts.scans}`);
      console.log(`  AI:         ${payload.ai.enabled ? `${payload.ai.provider} at ${payload.ai.endpoint}${payload.ai.key_set ? ' (key set)' : ''}` : 'disabled'}`);
      console.log(`  Security:   ${audit.overall.toUpperCase()}`);
      return;
    } finally { store.close(); }
  }

  if (command === 'ai') {
    // Everything the UI can do with a user key is reachable from the terminal:
    // inspect the policy, prove the key works, and ask a question.
    const sub = positional[1] || 'status';
    const store = openStore(dataDir);
    try {
      const v = validateAi(store.getSettings().ai);

      if (sub === 'status') {
        const payload = {
          enabled: v.settings.enabled,
          provider: v.provider,
          endpoint: v.endpoint,
          remote: v.remote === true,
          remote_allowed: v.settings.allow_remote,
          model: v.settings.model,
          key_set: v.key_set === true,
          ready: v.ok,
          status: v.status,
          detail: v.detail || null,
        };
        if (flags.json) { console.log(JSON.stringify(payload, null, 2)); return; }
        console.log(`ROOTTRACE AI - ${v.status}`);
        console.log(`  Provider:   ${payload.provider}`);
        console.log(`  Endpoint:   ${payload.endpoint} (${payload.remote ? 'remote' : 'loopback'})`);
        console.log(`  Model:      ${payload.model}`);
        console.log(`  Key:        ${payload.key_set ? 'set (never printed)' : 'not set'}`);
        console.log(`  Consent:    ${payload.remote_allowed ? 'remote endpoints allowed' : 'remote endpoints blocked'}`);
        if (payload.detail) console.log(`  Note:       ${payload.detail}`);
        return;
      }

      if (sub === 'test') {
        const result = await testAi(store);
        if (flags.json) {
          console.log(JSON.stringify(result, null, 2));
          if (!result.ok) process.exitCode = 1;
          return;
        }
        console.log(`ROOTTRACE AI test - ${result.ok ? 'OK' : 'FAILED'} (${result.status})`);
        console.log(`  ${result.detail}`);
        if (result.models?.length) console.log(`  Models: ${result.models.join(', ')}`);
        if (!result.ok) process.exitCode = 1;
        return;
      }

      if (sub === 'ask') {
        const question = positional.slice(2).join(' ').trim() || String(flags.question || '').trim();
        if (!question) { console.error('Missing question. Run: roottrace ai ask "your question" [--yes]'); process.exitCode = 2; return; }
        if (!v.ok) { console.error(`AI is not ready: ${v.detail}`); process.exitCode = 2; return; }
        if (v.remote && !flags.yes) {
          console.error('This endpoint is remote: the question would leave this machine. Re-run with --yes to confirm.');
          process.exitCode = 2;
          return;
        }
        let answer;
        try {
          answer = await aiSuggest(store, { source: 'cli', question });
        } catch (e) {
          console.error(`AI request failed: ${e.message}`);
          process.exitCode = 1;
          return;
        }
        if (flags.json) { console.log(JSON.stringify(answer, null, 2)); return; }
        console.log(answer.text);
        console.log('');
        console.log(`(${answer.model} via ${answer.endpoint}, ${answer.duration_ms} ms)`);
        console.log(answer.note);
        return;
      }

      console.error(`Unknown "ai" subcommand: ${sub}. Use: status | test | ask`);
      process.exitCode = 2;
    } finally { store.close(); }
  }

  if (command === 'test') {
    const target = positional[1];
    if (!target) { console.error('Missing project path for "test". Run: roottrace test <path> --command "<cmd>" --yes'); process.exitCode = 2; return; }
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) { console.error(`Path not found: ${resolved}`); process.exitCode = 2; return; }
    const store = openStore(dataDir);
    try {
      const project = store.getProjectByPath(resolved);
      if (!project) { console.error('This project has not been scanned yet. Run: roottrace scan <path>'); process.exitCode = 2; return; }
      const commandText = String(flags.command || project.settings?.test_command || '').trim();
      if (!commandText) { console.error('No test command. Pass --command "<cmd>" or set one in the desktop Settings.'); process.exitCode = 2; return; }
      const blocked = commandBlockReason(commandText);
      if (blocked) { console.error(`Refusing to run command: ${blocked}`); process.exitCode = 2; return; }
      if (!flags.yes) { console.error('Refusing to execute project code without --yes. This command runs with your user account and is not OS-sandboxed.'); process.exitCode = 2; return; }
      const session = await runCommandInDir(commandText, project.path, { timeoutSecs: Number(flags.timeout) || project.settings?.timeout_secs || 120, isolation: 'host' });
      session.project_id = project.id;
      session.notes = [...(session.notes || []), 'Approved explicitly on the command line with --yes.'];
      store.saveSession(session);
      store.audit('cli.test.' + session.status, `${commandText} (exit ${session.exit_code ?? 'n/a'})`, project.id);
      if (flags.json) { console.log(JSON.stringify(session, null, 2)); return; }
      console.log(`ROOTTRACE test: ${session.status} (exit ${session.exit_code ?? 'n/a'}) in ${session.duration_ms}ms`);
      if (session.stdout) console.log(session.stdout.trimEnd());
      if (session.stderr) console.error(session.stderr.trimEnd());
      if (session.status !== 'passed') process.exitCode = 1;
      return;
    } finally { store.close(); }
  }

  if (command === 'scan' || command === 'findings' || command === 'report' || command === 'analyze' || command === 'graph' || command === 'diagnose') {
    const target = positional[1];
    if (!target) { console.error(`Missing project path for "${command}". Run: roottrace ${command} <path>`); process.exitCode = 2; return; }
    const resolved = path.resolve(target);
    if (!fs.existsSync(resolved)) { console.error(`Path not found: ${resolved}`); process.exitCode = 2; return; }
    const store = openStore(dataDir);
    try {
      const result = await performScan(store, { root: resolved, settings: store.getSettings(), includeGit: true });
      const findings = store.loadFindings(result.project.id);
      const graph = command === 'graph' ? store.loadGraph(result.project.id) : null;
      const rcca = command === 'diagnose' ? store.loadRcca(result.project.id) : null;
      const counts = severityCounts(findings);

      if (command === 'report') {
        const formats = String(flags.format || 'html').split(',').map((s) => s.trim()).filter(Boolean);
        const reports = formats.map((f) => generateReport(store, result.project.id, f, { dataDir }));
        for (const r of reports) console.log(r.path);
        return;
      }
      if (command === 'graph' && flags.dot) {
        console.log(graphToDot(graph));
        return;
      }
      if (flags.json) {
        const payload = command === 'findings' ? { project: result.project, findings }
          : command === 'analyze' ? { project: result.project, health: result.health, stats: result.stats, severity_counts: counts, findings }
            : command === 'graph' ? { project: result.project, graph }
              : command === 'diagnose' ? { project: result.project, rcca, findings }
                : result;
        console.log(JSON.stringify(payload, null, 2));
        return;
      }

      console.log(`ROOTTRACE ${command === 'scan' ? 'scan complete' : command}: ${result.project.name}`);
      console.log(`  Path:        ${result.project.path}`);
      console.log(`  Project id:  ${result.project.id}`);
      console.log(`  Files:       ${result.project.file_count} (${result.reviewed_files} with parsed content)`);
      console.log(`  Findings:    ${findings.length}  (critical ${counts.critical}, high ${counts.high}, medium ${counts.medium}, low ${counts.low}, info ${counts.info})`);
      console.log(`  Health:      ${result.health?.score ?? 'n/a'} ${result.health?.label ? `(${result.health.label})` : ''}`);
      console.log(`  Graph:       ${result.graph_stats?.nodes ?? 0} nodes, ${result.graph_stats?.edges ?? 0} edges`);
      console.log(`  Hypotheses:  ${result.hypotheses}`);
      if (result.warnings?.length) {
        console.log('  Warnings:');
        for (const w of result.warnings.slice(0, 12)) console.log(`    - ${w}`);
      }

      if (command === 'findings' || command === 'analyze') {
        console.log('');
        const order = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
        for (const f of [...findings].sort((a, b) => (order[a.severity] ?? 5) - (order[b.severity] ?? 5))) {
          console.log(`  [${f.severity.toUpperCase().padEnd(8)}] ${f.file_path}:${f.line}  ${f.rule_id}\n      ${f.title}`);
        }
        if (!findings.length) console.log('  No findings were reported.');
      }

      if (command === 'graph') {
        console.log('');
        console.log(`  Cycles:      ${graph.cycles?.length ?? 0}`);
        const kinds = {};
        for (const n of graph.nodes) kinds[n.kind] = (kinds[n.kind] || 0) + 1;
        console.log(`  Node kinds:  ${Object.entries(kinds).map(([k, v]) => `${k}=${v}`).join(', ') || 'none'}`);
        console.log('  Tip:         use --dot to print Graphviz DOT, or --json for the full graph.');
      }

      if (command === 'diagnose') {
        console.log('');
        if (!rcca?.hypotheses?.length) {
          console.log('  No root-cause hypotheses were produced from the available evidence.');
        } else {
          for (const h of rcca.hypotheses.slice(0, 5)) {
            console.log(`  ${Math.round(Math.min(100, h.confidence || 0))}%  ${h.title}`);
            console.log(`      ${h.summary || ''}`);
            console.log(`      evidence: ${h.evidence?.length || 0}  contradictions: ${h.contradictions?.length || 0}`);
            if (h.next_action) console.log(`      next: ${h.next_action}`);
          }
        }
      }

      console.log('');
      console.log('Start the UI with: roottrace');
    } finally { store.close(); }
    return;
  }

  console.error(`Unknown command: ${command}`);
  usage();
  process.exitCode = 2;
}

main().catch((e) => {
  console.error(`ROOTTRACE error: ${e.message}`);
  if (process.env.ROOTTRACE_DEBUG) console.error(e.stack);
  process.exitCode = 1;
});
