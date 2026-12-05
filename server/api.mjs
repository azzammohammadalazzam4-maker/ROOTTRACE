import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { HttpError, nowIso, publicSettings, rtId, resolveInside, sha256File, severityRank, toPosix, VERSION } from './util.mjs';
import { performScan } from './scan.mjs';
import { ingestText, summarize as summarizeLogs } from './logs.mjs';
import { parseTraceText, summarizeSpans, readTraceFile } from './traces.mjs';
import { proposeRepair, applyRepair, rollbackRepair, verifyRepair } from './repairs.mjs';
import { generateReport, reportContentType } from './reports.mjs';
import { securityAudit } from './security.mjs';
import { runSession } from './run.mjs';
import { gitAvailable, gitHistory } from './git.mjs';
import { testAi, aiSuggest, normalizeAiSettings, validateAi, safeEndpoint } from './ai.mjs';
import { dockerStatus } from './docker.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const wasmPath = () => process.env.ROOTTRACE_WASM || path.resolve(here, '..', 'runtime', 'rt-wasm.wasm');
const startedAt = nowIso();

const ROUTES = [];
function route(method, pattern, handler) {
  const keys = [];
  const re = new RegExp('^' + pattern.replace(/:([A-Za-z]+)/g, (_, k) => { keys.push(k); return '([^/]+)'; }) + '/?$');
  ROUTES.push({ method, re, keys, handler });
}

function projectOr404(store, id) {
  const p = store.getProject(id);
  if (!p) throw new HttpError(404, 'project not found');
  return p;
}

function graphImpact(store, projectId, nodeId) {
  const graph = store.loadGraph(projectId);
  const byId = new Map(graph.nodes.map((n) => [n.id, n]));
  if (!byId.has(nodeId)) throw new HttpError(404, `node not found: ${nodeId}`);
  const out = new Map();
  const into = new Map();
  for (const e of graph.edges) {
    if (!out.has(e.from)) out.set(e.from, []);
    out.get(e.from).push(e.to);
    if (!into.has(e.to)) into.set(e.to, []);
    into.get(e.to).push(e.from);
  }
  const walk = (adj) => {
    const seen = new Set([nodeId]);
    const queue = [nodeId];
    while (queue.length) {
      const cur = queue.shift();
      for (const next of adj.get(cur) || []) if (!seen.has(next)) { seen.add(next); queue.push(next); }
    }
    seen.delete(nodeId);
    return [...seen];
  };
  const downstream = walk(out);
  const upstream = walk(into);
  const affected = new Set();
  for (const id of [nodeId, ...downstream, ...upstream]) {
    const n = byId.get(id);
    if (n?.path) affected.add(n.path);
  }
  return {
    root: nodeId,
    root_node: byId.get(nodeId),
    upstream: upstream.map((id) => byId.get(id)).filter(Boolean),
    downstream: downstream.map((id) => byId.get(id)).filter(Boolean),
    affected_files: [...affected].sort(),
    cycles: graph.cycles,
  };
}

function readProjectFileContent(store, projectId, rel) {
  const project = projectOr404(store, projectId);
  let target;
  try { target = resolveInside(project.path, rel); }
  catch { throw new HttpError(400, 'path escapes the project root'); }
  if (!fs.existsSync(target) || !fs.statSync(target).isFile()) throw new HttpError(404, 'file not found on disk');
  const st = fs.statSync(target);
  if (st.size > 5 * 1024 * 1024) throw new HttpError(413, 'file is larger than the 5 MB viewer limit');
  const buf = fs.readFileSync(target);
  if (buf.subarray(0, 8192).includes(0)) throw new HttpError(415, 'binary file');
  const content = buf.toString('utf8');
  const facts = store.getFileFacts(projectId, toPosix(rel));
  return {
    path: toPosix(rel),
    size: st.size,
    lines: content.split('\n').length,
    content,
    language: facts?.language || 'unknown',
    findings: store.loadFindings(projectId, { file: toPosix(rel) }),
  };
}

route('GET', '/api/health', ({ store, dataDir }) => {
  const integrity = store.integrity();
  const wasm = wasmPath();
  return {
    ok: integrity.ok && fs.existsSync(wasm),
    app: 'ROOTTRACE',
    version: VERSION,
    node: process.version,
    platform: `${process.platform} ${process.arch}`,
    started_at: startedAt,
    uptime_secs: Math.round(process.uptime()),
    data_dir: dataDir,
    database: { path: store.path, bytes: store.dbBytes(), integrity: integrity.ok, details: integrity.details },
    analysis_core: fs.existsSync(wasm) ? { path: wasm, bytes: fs.statSync(wasm).size, sha256: sha256File(wasm) } : null,
    counts: store.counts(),
    limits: { body_bytes: 4 * 1024 * 1024, viewer_bytes: 5 * 1024 * 1024, report_formats: ['html', 'markdown', 'json', 'sarif'] },
    privacy: 'localhost only · no telemetry · no accounts · optional AI with your own key',
  };
});

route('GET', '/api/meta', ({ store }) => {
  const settings = store.getSettings();
  return {
    version: VERSION,
    node: process.version,
    platform: process.platform,
    languages: ['en', 'ar'],
    themes: ['dark', 'light'],
    report_formats: ['html', 'markdown', 'json', 'sarif'],
    finding_categories: ['syntax', 'type', 'dependency', 'runtime', 'configuration', 'security', 'logic', 'maintainability', 'test', 'data', 'performance'],
    severities: ['critical', 'high', 'medium', 'low', 'info'],
    settings: publicSettings(settings),
    capabilities: {
      host_execution: settings.security?.allow_host_execution === true,
      git: { available: true, note: 'Git history is read with the local git executable when the project is a repository.' },
      ai: {
        enabled: settings.ai?.enabled === true,
        provider: settings.ai?.provider || 'ollama',
        remote_allowed: settings.ai?.allow_remote === true,
        key_set: String(settings.ai?.api_key || '').length > 0,
      },
    },
  };
});

route('GET', '/api/overview', ({ store }) => store.overview());
route('GET', '/api/activity', ({ store, query }) => ({ items: store.recentActivity(Number(query.get('limit')) || 50) }));

route('GET', '/api/fs/list', ({ query }) => {
  const requested = String(query.get('path') || '').trim();
  const home = os.homedir();
  if (!requested) {
    const roots = [];
    if (process.platform === 'win32') {
      for (let c = 65; c <= 90; c++) {
        const drive = `${String.fromCharCode(c)}:\\`;
        try { if (fs.statSync(drive).isDirectory()) roots.push({ name: drive, path: drive }); } catch {}
      }
    } else {
      roots.push({ name: '/', path: '/' });
    }
    roots.push({ name: 'Home', path: home });
    const desktop = path.join(home, 'Desktop');
    if (fs.existsSync(desktop)) roots.push({ name: 'Desktop', path: desktop });
    return { path: '', parent: null, entries: roots, roots: true };
  }
  const dir = path.resolve(requested);
  const st = fs.statSync(dir);
  if (!st.isDirectory()) throw new HttpError(400, 'path is not a directory');
  const parent = path.dirname(dir);
  const entries = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (!entry.isDirectory()) continue;
    if (entry.name === 'node_modules' || entry.name === '$Recycle.Bin' || entry.name === 'System Volume Information') continue;
    entries.push({ name: entry.name, path: path.join(dir, entry.name) });
    if (entries.length >= 500) break;
  }
  entries.sort((a, b) => a.name.localeCompare(b.name));
  return { path: dir, parent: parent !== dir ? parent : null, entries, roots: false };
});

route('GET', '/api/projects', ({ store }) => ({ projects: store.listProjects() }));

route('POST', '/api/projects', async ({ store, body, dataDir }) => {
  const root = String(body.path || '').trim();
  if (!root) throw new HttpError(400, 'path is required');
  if (body.scan === false) {
    const resolved = path.resolve(root);
    const st = fs.statSync(resolved);
    if (!st.isDirectory()) throw new HttpError(400, 'path is not a directory');
    const existing = store.getProjectByPath(resolved);
    if (existing) return { project: existing, scanned: false };
    const project = store.saveProject({
      id: rtId(['project', resolved]), name: body.name || path.basename(resolved), path: resolved,
      created_at: nowIso(), last_scan_at: null, status: 'registered', file_count: 0, total_bytes: 0,
      languages: [], frameworks: [], package_managers: [], entry_points: [], health: null, settings: {},
    });
    store.audit('project.registered', resolved, project.id);
    return { project, scanned: false };
  }
  const result = await performScan(store, { root, settings: store.getSettings(), includeGit: body.include_git !== false });
  return { ...result, scanned: true };
});

route('GET', '/api/projects/:id', ({ store, params }) => {
  const project = projectOr404(store, params.id);
  return {
    project,
    scans: store.loadScans(params.id, 20),
    counts: {
      files: store.loadFiles(params.id).length,
      findings: store.loadFindings(params.id).length,
      nodes: store.loadGraph(params.id).nodes.length,
      repairs: store.listRepairs(params.id).length,
      reports: store.listReports(params.id).length,
    },
  };
});

route('PATCH', '/api/projects/:id', ({ store, params, body }) => {
  const project = projectOr404(store, params.id);
  let updated = project;
  if (body.name) updated = store.renameProject(params.id, body.name);
  if (body.settings && typeof body.settings === 'object') {
    updated = store.setProjectSettings(params.id, { ...(updated.settings || {}), ...body.settings });
  }
  store.audit('project.updated', params.id, params.id);
  return { project: updated };
});

route('DELETE', '/api/projects/:id', ({ store, params }) => {
  projectOr404(store, params.id);
  store.deleteProject(params.id);
  store.audit('project.deleted', params.id);
  return { deleted: true };
});

route('POST', '/api/projects/:id/scan', async ({ store, params, body, dataDir }) => {
  const project = projectOr404(store, params.id);
  const result = await performScan(store, { root: project.path, projectId: project.id, settings: store.getSettings(), includeGit: body.include_git !== false });
  return result;
});

route('GET', '/api/projects/:id/files', ({ store, params, query }) => {
  projectOr404(store, params.id);
  let files = store.loadFiles(params.id);
  const q = String(query.get('text') || '').toLowerCase();
  if (q) files = files.filter((f) => f.path.toLowerCase().includes(q));
  if (query.get('language')) files = files.filter((f) => f.language === query.get('language'));
  return { files: files.slice(0, 5000), total: files.length };
});

route('GET', '/api/projects/:id/files/content', ({ store, params, query }) => {
  const rel = query.get('path');
  if (!rel) throw new HttpError(400, 'path query parameter is required');
  return readProjectFileContent(store, params.id, rel);
});

route('GET', '/api/projects/:id/findings', ({ store, params, query }) => {
  projectOr404(store, params.id);
  const findings = store.loadFindings(params.id, {
    severity: query.get('severity') || undefined,
    category: query.get('category') || undefined,
    file: query.get('file') || undefined,
    text: query.get('text') || undefined,
  });
  return { findings, total: findings.length };
});

route('GET', '/api/findings/:id', ({ store, params }) => {
  const finding = store.getFinding(params.id);
  if (!finding) throw new HttpError(404, 'finding not found');
  const project = store.getProject(finding.project_id);
  return { finding, project };
});

route('GET', '/api/projects/:id/graph', ({ store, params }) => {
  projectOr404(store, params.id);
  return store.loadGraph(params.id);
});

route('GET', '/api/projects/:id/graph/impact', ({ store, params, query }) => {
  const node = query.get('node');
  if (!node) throw new HttpError(400, 'node query parameter is required');
  return graphImpact(store, params.id, node);
});

route('GET', '/api/projects/:id/rcca', ({ store, params }) => ({ rcca: store.loadRcca(params.id) }));
route('GET', '/api/projects/:id/scans', ({ store, params, query }) => ({ scans: store.loadScans(params.id, Number(query.get('limit')) || 50) }));
route('GET', '/api/projects/:id/sessions', ({ store, params }) => ({ sessions: store.listSessions(params.id, 100) }));

route('POST', '/api/projects/:id/runs', async ({ store, params, body }) => {
  if (!body.command) throw new HttpError(400, 'command is required');
  if (body.confirm !== 'RUN') throw new HttpError(428, 'running a command requires confirm: "RUN"');
  return { session: await runSession(store, params.id, { command: String(body.command), timeoutSecs: body.timeout_secs, isolation: 'host' }) };
});

route('GET', '/api/projects/:id/logs', ({ store, params, query }) => {
  projectOr404(store, params.id);
  const limit = Math.min(Number(query.get('limit')) || 500, 5000);
  return { logs: store.loadLogs(params.id, limit) };
});

route('POST', '/api/projects/:id/logs', ({ store, params, body }) => {
  projectOr404(store, params.id);
  const text = String(body.text || '');
  if (!text.trim()) throw new HttpError(400, 'log text is empty');
  const max = store.getSettings().security?.max_log_bytes ?? 2_000_000;
  if (Buffer.byteLength(text) > max) throw new HttpError(413, `log input exceeds the ${max} byte limit`);
  const events = ingestText(params.id, String(body.source || 'paste'), text);
  store.insertLogs(events);
  store.audit('logs.ingested', `${events.length} events from ${body.source || 'paste'}`, params.id);
  return { ingested: events.length, summary: summarizeLogs(params.id, events), logs: store.loadLogs(params.id, 500) };
});

route('POST', '/api/projects/:id/logs/file', ({ store, params, body }) => {
  const project = projectOr404(store, params.id);
  const rel = String(body.path || '');
  if (!rel) throw new HttpError(400, 'path is required');
  let target;
  try { target = resolveInside(project.path, rel); } catch { throw new HttpError(400, 'path escapes the project root'); }
  const st = fs.statSync(target);
  if (!st.isFile()) throw new HttpError(400, 'not a file');
  const max = store.getSettings().security?.max_log_bytes ?? 2_000_000;
  if (st.size > max) throw new HttpError(413, `log file exceeds the ${max} byte limit`);
  const events = ingestText(params.id, toPosix(rel), fs.readFileSync(target, 'utf8'));
  store.insertLogs(events);
  store.audit('logs.ingested', `${events.length} events from ${rel}`, params.id);
  return { ingested: events.length, summary: summarizeLogs(params.id, events), logs: store.loadLogs(params.id, 500) };
});

route('GET', '/api/projects/:id/logs/summary', ({ store, params }) => {
  projectOr404(store, params.id);
  return summarizeLogs(params.id, store.loadLogs(params.id, 5000));
});

route('DELETE', '/api/projects/:id/logs', ({ store, params }) => {
  projectOr404(store, params.id);
  const removed = store.clearLogs(params.id);
  store.audit('logs.cleared', `${removed} events`, params.id);
  return { removed };
});

route('GET', '/api/projects/:id/traces', ({ store, params }) => {
  projectOr404(store, params.id);
  const spans = store.loadSpans(params.id);
  return { spans, summary: spans.length ? summarizeSpans(spans) : null };
});

route('POST', '/api/projects/:id/traces', ({ store, params, body }) => {
  const project = projectOr404(store, params.id);
  let text = String(body.text || '');
  let source = 'paste';
  if (!text && body.path) {
    const read = readTraceFile(project.path, String(body.path));
    text = read.text;
    source = read.path;
  }
  if (!text.trim()) throw new HttpError(400, 'trace text or path is required');
  const parsed = parseTraceText(text);
  if (!parsed.spans.length) throw new HttpError(422, `no spans could be parsed (${parsed.warnings.join('; ') || parsed.format})`);
  store.insertSpans(params.id, parsed.spans);
  store.audit('traces.ingested', `${parsed.spans.length} spans from ${source}`, params.id);
  const spans = store.loadSpans(params.id);
  return { ingested: parsed.spans.length, format: parsed.format, warnings: parsed.warnings, summary: summarizeSpans(spans), spans };
});

route('DELETE', '/api/projects/:id/traces', ({ store, params }) => {
  projectOr404(store, params.id);
  const removed = store.clearSpans(params.id);
  store.audit('traces.cleared', `${removed} spans`, params.id);
  return { removed };
});

route('GET', '/api/projects/:id/commits', ({ store, params }) => {
  projectOr404(store, params.id);
  return { commits: store.loadCommits(params.id, 200) };
});

route('POST', '/api/projects/:id/commits/import', ({ store, params }) => {
  const project = projectOr404(store, params.id);
  if (!gitAvailable(project.path)) throw new HttpError(422, 'the project is not a Git working tree, or git is not installed');
  const commits = gitHistory(project.path, store.getSettings().git_history_limit ?? 30);
  store.replaceCommits(params.id, commits);
  store.audit('commits.imported', `${commits.length} commits`, params.id);
  return { commits: store.loadCommits(params.id, 200) };
});

route('GET', '/api/projects/:id/repairs', ({ store, params }) => {
  projectOr404(store, params.id);
  return { repairs: store.listRepairs(params.id) };
});

route('POST', '/api/projects/:id/repairs', ({ store, params, body }) => {
  if (!body.finding_id) throw new HttpError(400, 'finding_id is required');
  return { repair: proposeRepair(store, params.id, String(body.finding_id)) };
});

route('GET', '/api/repairs/:id', ({ store, params }) => {
  const repair = store.getRepair(params.id);
  if (!repair) throw new HttpError(404, 'repair not found');
  const project = store.getProject(repair.project_id);
  return { repair, project };
});

route('POST', '/api/repairs/:id/verify', async ({ store, params, body }) => verifyRepair(store, params.id, { runTests: body.run_tests === true }));

route('POST', '/api/repairs/:id/apply', ({ store, params, body, dataDir }) => {
  const confirm = body.confirm;
  const repair = applyRepair(store, params.id, { confirm, dataDir });
  return { repair };
});

route('POST', '/api/repairs/:id/rollback', ({ store, params }) => ({ repair: rollbackRepair(store, params.id) }));

route('GET', '/api/projects/:id/reports', ({ store, params }) => {
  projectOr404(store, params.id);
  return { reports: store.listReports(params.id) };
});

route('POST', '/api/projects/:id/reports', ({ store, params, body, dataDir }) => {
  projectOr404(store, params.id);
  const formats = Array.isArray(body.formats) ? body.formats : [body.format || 'html'];
  const reports = formats.map((f) => generateReport(store, params.id, String(f), { dataDir, language: body.language || store.getSettings().language }));
  return { reports };
});

route('GET', '/api/reports/:id/file', ({ store, params, res }) => {
  const report = store.getReport(params.id);
  if (!report) throw new HttpError(404, 'report not found');
  if (!fs.existsSync(report.path)) throw new HttpError(410, 'report file no longer exists');
  res.writeHead(200, {
    'content-type': reportContentType(report.format),
    'content-length': fs.statSync(report.path).size,
    'content-disposition': `inline; filename="${path.basename(report.path)}"`,
    'x-content-type-options': 'nosniff',
  });
  fs.createReadStream(report.path).pipe(res);
  return undefined;
});

route('DELETE', '/api/reports/:id', ({ store, params }) => {
  const report = store.deleteReport(params.id);
  if (!report) throw new HttpError(404, 'report not found');
  try { if (fs.existsSync(report.path)) fs.unlinkSync(report.path); } catch {}
  store.audit('report.deleted', report.path, report.project_id);
  return { deleted: true };
});

route('GET', '/api/settings', ({ store }) => ({ settings: publicSettings(store.getSettings()) }));

route('PUT', '/api/settings', ({ store, body = {} }) => {
  const current = store.getSettings();
  const next = { ...current };
  for (const key of ['language', 'theme', 'ui_mode', 'log_level', 'git_history_limit']) if (body[key] !== undefined) next[key] = body[key];
  if (next.ui_mode !== 'simple' && next.ui_mode !== 'advanced') next.ui_mode = 'simple';
  if (Array.isArray(body.exclusions)) next.exclusions = body.exclusions.map(String).filter(Boolean);

  const securityPatch = {};
  const aiPatch = {};
  for (const [key, value] of Object.entries(body)) {
    if (key.startsWith('security.')) securityPatch[key.slice('security.'.length)] = value;
    else if (key.startsWith('ai.')) aiPatch[key.slice('ai.'.length)] = value;
  }
  if (body.security && typeof body.security === 'object') Object.assign(securityPatch, body.security);
  if (body.ai && typeof body.ai === 'object') Object.assign(aiPatch, body.ai);

  next.security = { ...current.security, ...securityPatch };
  next.ai = normalizeAiSettings({ ...current.ai, ...aiPatch });
  const saved = store.setSettings(next);
  store.audit('settings.updated', JSON.stringify({
    language: saved.language,
    theme: saved.theme,
    host_execution: saved.security?.allow_host_execution,
    ai: {
      enabled: saved.ai.enabled,
      provider: saved.ai.provider,
      remote: saved.ai.allow_remote,
      key_set: String(saved.ai.api_key || '').length > 0,
    },
  }));
  return { settings: publicSettings(saved) };
});

route('GET', '/api/security', ({ store, dataDir, query }) => securityAudit(store, { dataDir, projectId: query.get('project_id') || undefined }));

route('GET', '/api/docker/status', () => dockerStatus());

route('POST', '/api/ai/test', async ({ store }) => testAi(store));

route('POST', '/api/ai/suggest', async ({ store, body }) => aiSuggest(store, body.subject || body));

route('GET', '/api/ai/status', ({ store }) => {
  const v = validateAi(store.getSettings().ai);
  return {
    enabled: v.settings.enabled,
    provider: v.settings.provider,
    endpoint: safeEndpoint(v.settings.base_url),
    remote: v.remote === true,
    remote_allowed: v.settings.allow_remote,
    model: v.settings.model,
    key_set: String(v.settings.api_key || '').length > 0,
    ready: v.ok,
    status: v.status,
  };
});

export async function handleApi(req, res, { store, dataDir }) {
  const url = new URL(req.url, `http://${req.headers.host || '127.0.0.1'}`);
  const method = req.method.toUpperCase();
  for (const r of ROUTES) {
    if (r.method !== method) continue;
    const m = r.re.exec(url.pathname);
    if (!m) continue;
    const params = Object.fromEntries(r.keys.map((k, i) => [k, decodeURIComponent(m[i + 1])]));
    let body = {};
    if (method === 'POST' || method === 'PUT' || method === 'PATCH') {
      body = await readJsonBody(req);
    }
    const result = await r.handler({ store, dataDir, req, res, params, query: url.searchParams, body, url });
    if (result === undefined) return true;
    sendJson(res, 200, result);
    return true;
  }
  throw new HttpError(404, `no API route for ${method} ${url.pathname}`);
}

async function readJsonBody(req) {
  const type = String(req.headers['content-type'] || '');
  if (!type.includes('application/json')) throw new HttpError(415, 'content-type must be application/json');
  const chunks = [];
  let size = 0;
  for await (const chunk of req) {
    size += chunk.length;
    if (size > 4 * 1024 * 1024) throw new HttpError(413, 'request body exceeds 4 MB');
    chunks.push(chunk);
  }
  if (!size) return {};
  try { return JSON.parse(Buffer.concat(chunks).toString('utf8')); }
  catch { throw new HttpError(400, 'invalid JSON body'); }
}

export function sendJson(res, status, value) {
  const body = JSON.stringify(value);
  res.writeHead(status, {
    'content-type': 'application/json; charset=utf-8',
    'content-length': Buffer.byteLength(body),
    'cache-control': 'no-store',
    'x-content-type-options': 'nosniff',
  });
  res.end(body);
}
