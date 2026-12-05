import { DatabaseSync } from 'node:sqlite';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const JSON_FIELDS = {
  project: { languages: [], frameworks: [], package_managers: [], entry_points: [], health: null, settings: {} },
  finding: { related: [] },
  facts: {},
  rcca: { hypotheses: [], notes: [], data_sources: [] },
  repair: { edits: [], files: [], side_effects: [], backup_paths: [], verification: null },
  report: {},
};

function parseJson(value, fallback) {
  if (value === null || value === undefined || value === '') return fallback;
  try { return JSON.parse(value); } catch { return fallback; }
}

function json(value) {
  return JSON.stringify(value ?? null);
}

function plain(row) {
  return row ? { ...row } : row;
}

export class Store {
  constructor(dbPath) {
    this.path = dbPath;
    fs.mkdirSync(path.dirname(dbPath), { recursive: true });
    this.db = new DatabaseSync(dbPath);
    this.db.exec(`
      PRAGMA journal_mode=DELETE;
      PRAGMA synchronous=NORMAL;
      PRAGMA foreign_keys=ON;
      PRAGMA temp_store=MEMORY;
    `);
    this.migrate();
    this.prepare();
  }

  migrate() {
    this.db.exec(`
CREATE TABLE IF NOT EXISTS projects (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  path TEXT NOT NULL UNIQUE,
  created_at TEXT NOT NULL,
  last_scan_at TEXT,
  status TEXT NOT NULL,
  file_count INTEGER NOT NULL DEFAULT 0,
  total_bytes INTEGER NOT NULL DEFAULT 0,
  languages TEXT NOT NULL DEFAULT '[]',
  frameworks TEXT NOT NULL DEFAULT '[]',
  package_managers TEXT NOT NULL DEFAULT '[]',
  entry_points TEXT NOT NULL DEFAULT '[]',
  health TEXT,
  settings TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS files (
  project_id TEXT NOT NULL,
  path TEXT NOT NULL,
  language TEXT NOT NULL,
  size INTEGER NOT NULL,
  lines INTEGER NOT NULL,
  hash TEXT NOT NULL,
  mtime_ms INTEGER NOT NULL,
  kind TEXT NOT NULL,
  is_test INTEGER NOT NULL,
  is_secret INTEGER NOT NULL,
  is_ignored INTEGER NOT NULL,
  facts TEXT,
  PRIMARY KEY(project_id, path)
);
CREATE INDEX IF NOT EXISTS idx_files_project ON files(project_id);
CREATE TABLE IF NOT EXISTS findings (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  file_path TEXT NOT NULL,
  line INTEGER NOT NULL,
  col INTEGER NOT NULL,
  end_line INTEGER,
  severity TEXT NOT NULL,
  category TEXT NOT NULL,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  evidence TEXT NOT NULL,
  suggestion TEXT NOT NULL,
  engine TEXT NOT NULL,
  confidence REAL NOT NULL,
  related TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_project ON findings(project_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(project_id, severity);
CREATE TABLE IF NOT EXISTS nodes (
  project_id TEXT NOT NULL,
  id TEXT NOT NULL,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  path TEXT,
  meta TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, id)
);
CREATE TABLE IF NOT EXISTS edges (
  project_id TEXT NOT NULL,
  id TEXT NOT NULL,
  src TEXT NOT NULL,
  dst TEXT NOT NULL,
  kind TEXT NOT NULL,
  provenance TEXT NOT NULL,
  meta TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, id)
);
CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(project_id, src);
CREATE INDEX IF NOT EXISTS idx_edges_dst ON edges(project_id, dst);
CREATE TABLE IF NOT EXISTS graph_meta (
  project_id TEXT PRIMARY KEY,
  cycles TEXT NOT NULL,
  stats TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS scans (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  started_at TEXT NOT NULL,
  finished_at TEXT NOT NULL,
  duration_ms INTEGER NOT NULL,
  file_count INTEGER NOT NULL,
  finding_count INTEGER NOT NULL,
  status TEXT NOT NULL,
  summary TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_scans_project ON scans(project_id, finished_at);
CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  command TEXT NOT NULL,
  status TEXT NOT NULL,
  exit_code INTEGER,
  duration_ms INTEGER NOT NULL,
  stdout TEXT NOT NULL,
  stderr TEXT NOT NULL,
  started_at TEXT NOT NULL,
  ended_at TEXT,
  timed_out INTEGER NOT NULL,
  cancelled INTEGER NOT NULL,
  isolation TEXT NOT NULL,
  notes TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_sessions_project ON sessions(project_id, started_at);
CREATE TABLE IF NOT EXISTS logs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  timestamp TEXT,
  level TEXT NOT NULL,
  message TEXT NOT NULL,
  source TEXT NOT NULL,
  trace_id TEXT,
  request_id TEXT,
  service TEXT,
  file_ref TEXT,
  line_ref INTEGER,
  stack TEXT,
  raw TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_logs_project ON logs(project_id, timestamp);
CREATE TABLE IF NOT EXISTS spans (
  project_id TEXT NOT NULL,
  trace_id TEXT NOT NULL,
  span_id TEXT NOT NULL,
  parent_span_id TEXT,
  service TEXT NOT NULL,
  name TEXT NOT NULL,
  start_ns INTEGER NOT NULL,
  end_ns INTEGER NOT NULL,
  duration_ms REAL NOT NULL,
  status TEXT NOT NULL,
  attrs TEXT NOT NULL DEFAULT '{}',
  PRIMARY KEY(project_id, trace_id, span_id)
);
CREATE TABLE IF NOT EXISTS commits (
  project_id TEXT NOT NULL,
  hash TEXT NOT NULL,
  author TEXT NOT NULL,
  date TEXT NOT NULL,
  message TEXT NOT NULL,
  files TEXT NOT NULL DEFAULT '[]',
  PRIMARY KEY(project_id, hash)
);
CREATE TABLE IF NOT EXISTS hypotheses (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  title TEXT NOT NULL,
  summary TEXT NOT NULL,
  confidence REAL NOT NULL,
  confidence_label TEXT NOT NULL,
  candidate_node TEXT,
  file_path TEXT,
  evidence TEXT NOT NULL,
  contradictions TEXT NOT NULL,
  propagation TEXT NOT NULL,
  next_action TEXT NOT NULL,
  score_breakdown TEXT NOT NULL,
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_hypotheses_project ON hypotheses(project_id, confidence);
CREATE TABLE IF NOT EXISTS rcca_meta (
  project_id TEXT PRIMARY KEY,
  generated_at TEXT NOT NULL,
  notes TEXT NOT NULL,
  data_sources TEXT NOT NULL,
  method TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS repairs (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  finding_id TEXT NOT NULL,
  title TEXT NOT NULL,
  rationale TEXT NOT NULL,
  risk TEXT NOT NULL,
  patch TEXT NOT NULL,
  edits TEXT NOT NULL,
  files TEXT NOT NULL,
  side_effects TEXT NOT NULL,
  status TEXT NOT NULL,
  verification TEXT,
  backup_paths TEXT NOT NULL DEFAULT '[]',
  created_at TEXT NOT NULL,
  applied_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_repairs_project ON repairs(project_id, created_at);
CREATE TABLE IF NOT EXISTS reports (
  id TEXT PRIMARY KEY,
  project_id TEXT NOT NULL,
  format TEXT NOT NULL,
  path TEXT NOT NULL,
  created_at TEXT NOT NULL,
  generated INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS audit (
  id TEXT PRIMARY KEY,
  at TEXT NOT NULL,
  action TEXT NOT NULL,
  detail TEXT NOT NULL,
  project_id TEXT
);
CREATE INDEX IF NOT EXISTS idx_audit_at ON audit(at);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
`);
  }

  prepare() {
    this.q = {
      insertProject: this.db.prepare(`INSERT INTO projects
        (id,name,path,created_at,last_scan_at,status,file_count,total_bytes,languages,frameworks,package_managers,entry_points,health,settings)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET name=excluded.name,path=excluded.path,last_scan_at=excluded.last_scan_at,
        status=excluded.status,file_count=excluded.file_count,total_bytes=excluded.total_bytes,languages=excluded.languages,
        frameworks=excluded.frameworks,package_managers=excluded.package_managers,entry_points=excluded.entry_points,
        health=excluded.health,settings=excluded.settings`),
      insertFile: this.db.prepare(`INSERT INTO files
        (project_id,path,language,size,lines,hash,mtime_ms,kind,is_test,is_secret,is_ignored,facts)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`),
      insertFinding: this.db.prepare(`INSERT INTO findings
        (id,project_id,file_path,line,col,end_line,severity,category,rule_id,title,description,evidence,suggestion,engine,confidence,related,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
      insertNode: this.db.prepare(`INSERT INTO nodes (project_id,id,kind,label,path,meta) VALUES (?,?,?,?,?,?)`),
      insertEdge: this.db.prepare(`INSERT INTO edges (project_id,id,src,dst,kind,provenance,meta) VALUES (?,?,?,?,?,?,?)`),
      insertScan: this.db.prepare(`INSERT INTO scans
        (id,project_id,started_at,finished_at,duration_ms,file_count,finding_count,status,summary)
        VALUES (?,?,?,?,?,?,?,?,?)`),
      insertSession: this.db.prepare(`INSERT INTO sessions
        (id,project_id,command,status,exit_code,duration_ms,stdout,stderr,started_at,ended_at,timed_out,cancelled,isolation,notes)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`),
      insertLog: this.db.prepare(`INSERT OR REPLACE INTO logs
        (id,project_id,timestamp,level,message,source,trace_id,request_id,service,file_ref,line_ref,stack,raw)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)`),
      insertSpan: this.db.prepare(`INSERT OR REPLACE INTO spans
        (project_id,trace_id,span_id,parent_span_id,service,name,start_ns,end_ns,duration_ms,status,attrs)
        VALUES (?,?,?,?,?,?,?,?,?,?,?)`),
      insertCommit: this.db.prepare(`INSERT OR REPLACE INTO commits (project_id,hash,author,date,message,files) VALUES (?,?,?,?,?,?)`),
      insertRepair: this.db.prepare(`INSERT INTO repairs
        (id,project_id,finding_id,title,rationale,risk,patch,edits,files,side_effects,status,verification,backup_paths,created_at,applied_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET status=excluded.status,verification=excluded.verification,
        backup_paths=excluded.backup_paths,applied_at=excluded.applied_at`),
      insertReport: this.db.prepare(`INSERT INTO reports (id,project_id,format,path,created_at,generated) VALUES (?,?,?,?,?,?)`),
      insertAudit: this.db.prepare(`INSERT INTO audit (id,at,action,detail,project_id) VALUES (?,?,?,?,?)`),
    };
  }

  close() { this.db.close(); }

  saveProject(project) {
    this.q.insertProject.run(
      project.id, project.name, project.path, project.created_at, project.last_scan_at ?? null,
      project.status, project.file_count ?? 0, project.total_bytes ?? 0,
      json(project.languages ?? []), json(project.frameworks ?? []), json(project.package_managers ?? []),
      json(project.entry_points ?? []), project.health ? json(project.health) : null, json(project.settings ?? {})
    );
    return this.getProject(project.id);
  }

  getProject(id) {
    const row = plain(this.db.prepare('SELECT * FROM projects WHERE id=?').get(id));
    return row ? this.#project(row) : null;
  }

  getProjectByPath(p) {
    const row = plain(this.db.prepare('SELECT * FROM projects WHERE path=?').get(p));
    return row ? this.#project(row) : null;
  }

  #project(row) {
    return {
      ...row,
      languages: parseJson(row.languages, []),
      frameworks: parseJson(row.frameworks, []),
      package_managers: parseJson(row.package_managers, []),
      entry_points: parseJson(row.entry_points, []),
      health: parseJson(row.health, null),
      settings: parseJson(row.settings, {}),
    };
  }

  listProjects() {
    return this.db.prepare('SELECT * FROM projects ORDER BY COALESCE(last_scan_at, created_at) DESC').all().map((r) => this.#project(plain(r)));
  }

  deleteProject(id) {
    const tables = ['files','findings','nodes','edges','graph_meta','scans','sessions','logs','spans','commits','hypotheses','rcca_meta','repairs','reports'];
    this.db.exec('BEGIN');
    try {
      for (const t of tables) this.db.prepare(`DELETE FROM ${t} WHERE project_id=?`).run(id);
      this.db.prepare('DELETE FROM projects WHERE id=?').run(id);
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }

  renameProject(id, name) {
    const clean = String(name || '').trim();
    if (!clean) throw new Error('project name cannot be empty');
    this.db.prepare('UPDATE projects SET name=? WHERE id=?').run(clean.slice(0, 200), id);
    return this.getProject(id);
  }

  setProjectSettings(id, settings) {
    this.db.prepare('UPDATE projects SET settings=? WHERE id=?').run(json(settings ?? {}), id);
    return this.getProject(id);
  }

  clearLogs(projectId) {
    return this.db.prepare('DELETE FROM logs WHERE project_id=?').run(projectId).changes;
  }

  clearSpans(projectId) {
    return this.db.prepare('DELETE FROM spans WHERE project_id=?').run(projectId).changes;
  }

  deleteReport(id) {
    const r = this.getReport(id);
    if (r) this.db.prepare('DELETE FROM reports WHERE id=?').run(id);
    return r;
  }

  saveScan({ project, scan, files, facts, findings, graph, rcca }) {
    this.db.exec('BEGIN');
    try {
      this.q.insertProject.run(
        project.id, project.name, project.path, project.created_at, project.last_scan_at ?? null,
        project.status, project.file_count, project.total_bytes,
        json(project.languages), json(project.frameworks), json(project.package_managers),
        json(project.entry_points), project.health ? json(project.health) : null, json(project.settings)
      );
      for (const t of ['files','findings','nodes','edges','graph_meta','hypotheses','rcca_meta']) {
        this.db.prepare(`DELETE FROM ${t} WHERE project_id=?`).run(project.id);
      }
      for (const f of files) {
        this.q.insertFile.run(
          project.id, f.path, f.language, f.size, f.lines, f.hash, f.mtime_ms, f.kind,
          f.is_test ? 1 : 0, f.is_secret ? 1 : 0, f.is_ignored ? 1 : 0,
          facts?.[f.path] ? json(facts[f.path]) : null
        );
      }
      for (const f of findings) {
        this.q.insertFinding.run(
          f.id, f.project_id ?? project.id, f.file_path, f.line, f.column, f.end_line ?? null,
          f.severity, f.category, f.rule_id, f.title, f.description, f.evidence, f.suggestion,
          f.engine, f.confidence, json(f.related ?? []), f.created_at
        );
      }
      for (const n of graph.nodes ?? []) {
        this.q.insertNode.run(project.id, n.id, n.kind, n.label, n.path ?? null, json(n.meta ?? {}));
      }
      for (const e of graph.edges ?? []) {
        this.q.insertEdge.run(project.id, e.id, e.from, e.to, e.kind, e.provenance, json(e.meta ?? {}));
      }
      this.db.prepare('INSERT OR REPLACE INTO graph_meta (project_id,cycles,stats) VALUES (?,?,?)')
        .run(project.id, json(graph.cycles ?? []), json(graph.stats ?? {}));
      this.q.insertScan.run(scan.id, project.id, scan.started_at, scan.finished_at, scan.duration_ms, scan.file_count, scan.finding_count, scan.status, scan.summary);
      if (rcca) this.#saveRccaTx(project.id, rcca);
      this.q.insertAudit.run(`audit-${Date.now()}-${Math.random().toString(36).slice(2,8)}`, new Date().toISOString(), 'scan.completed',
        `${files.length} files, ${findings.length} findings`, project.id);
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    return this.getProject(project.id);
  }

  #saveRccaTx(projectId, rcca) {
    for (const h of rcca.hypotheses ?? []) {
      this.db.prepare(`INSERT OR REPLACE INTO hypotheses
        (id,project_id,title,summary,confidence,confidence_label,candidate_node,file_path,evidence,contradictions,propagation,next_action,score_breakdown,created_at)
        VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
        h.id, projectId, h.title, h.summary, h.confidence, h.confidence_label, h.candidate_node ?? null,
        h.file_path ?? null, json(h.evidence ?? []), json(h.contradictions ?? []), json(h.propagation ?? []),
        h.next_action, json(h.score_breakdown ?? []), h.created_at
      );
    }
    this.db.prepare(`INSERT OR REPLACE INTO rcca_meta (project_id,generated_at,notes,data_sources,method) VALUES (?,?,?,?,?)`)
      .run(projectId, rcca.generated_at, json(rcca.notes ?? []), json(rcca.data_sources ?? []), rcca.method ?? '');
  }

  loadFiles(projectId) {
    return this.db.prepare('SELECT * FROM files WHERE project_id=? ORDER BY path').all(projectId).map((r) => ({
      ...plain(r), is_test: !!r.is_test, is_secret: !!r.is_secret, is_ignored: !!r.is_ignored, facts: undefined,
    }));
  }

  loadFacts(projectId) {
    const out = {};
    for (const r of this.db.prepare('SELECT path,facts FROM files WHERE project_id=? AND facts IS NOT NULL').all(projectId)) {
      out[r.path] = parseJson(r.facts, null);
    }
    return out;
  }

  getFileFacts(projectId, filePath) {
    const r = plain(this.db.prepare('SELECT facts FROM files WHERE project_id=? AND path=?').get(projectId, filePath));
    return r ? parseJson(r.facts, null) : null;
  }

  loadFindings(projectId, query = {}) {
    let sql = 'SELECT * FROM findings WHERE project_id=?';
    const args = [projectId];
    if (query.severity) { sql += ' AND severity=?'; args.push(query.severity); }
    if (query.category) { sql += ' AND category=?'; args.push(query.category); }
    if (query.file) { sql += ' AND file_path=?'; args.push(query.file); }
    if (query.text) { sql += ' AND (title LIKE ? OR description LIKE ? OR rule_id LIKE ? OR file_path LIKE ?)'; const t = `%${query.text}%`; args.push(t,t,t,t); }
    sql += ' ORDER BY CASE severity WHEN \'critical\' THEN 0 WHEN \'high\' THEN 1 WHEN \'medium\' THEN 2 WHEN \'low\' THEN 3 ELSE 4 END, file_path, line';
    return this.db.prepare(sql).all(...args).map((r) => ({ ...plain(r), column: r.col, end_line: r.end_line, related: parseJson(r.related, []) }));
  }

  getFinding(id) {
    const r = plain(this.db.prepare('SELECT * FROM findings WHERE id=?').get(id));
    return r ? { ...r, column: r.col, end_line: r.end_line, related: parseJson(r.related, []) } : null;
  }

  loadGraph(projectId) {
    const nodes = this.db.prepare('SELECT * FROM nodes WHERE project_id=?').all(projectId).map((r) => ({ ...plain(r), meta: parseJson(r.meta, {}) }));
    const edges = this.db.prepare('SELECT * FROM edges WHERE project_id=?').all(projectId).map((r) => ({ id:r.id, from:r.src, to:r.dst, kind:r.kind, provenance:r.provenance, meta: parseJson(r.meta, {}) }));
    const meta = plain(this.db.prepare('SELECT * FROM graph_meta WHERE project_id=?').get(projectId));
    return { nodes, edges, cycles: parseJson(meta?.cycles, []), stats: parseJson(meta?.stats, { nodes: nodes.length, edges: edges.length, files: 0, packages: 0, symbols: 0, cycles: 0, truncated: false }) };
  }

  loadScans(projectId, limit = 50) {
    return this.db.prepare('SELECT * FROM scans WHERE project_id=? ORDER BY finished_at DESC LIMIT ?').all(projectId, limit).map((r) => {
      const row = plain(r);
      return { ...row, summary: parseJson(row.summary, {}) };
    });
  }

  loadAllScans(limit = 100) {
    return this.db.prepare('SELECT * FROM scans ORDER BY finished_at DESC LIMIT ?').all(limit).map((r) => {
      const row = plain(r);
      return { ...row, summary: parseJson(row.summary, {}) };
    });
  }

  saveSession(s) {
    this.q.insertSession.run(s.id, s.project_id, s.command, s.status, s.exit_code ?? null, s.duration_ms, s.stdout, s.stderr,
      s.started_at, s.ended_at ?? null, s.timed_out ? 1 : 0, s.cancelled ? 1 : 0, s.isolation, json(s.notes ?? []));
    return s;
  }

  listSessions(projectId, limit = 50) {
    return this.db.prepare('SELECT * FROM sessions WHERE project_id=? ORDER BY started_at DESC LIMIT ?').all(projectId, limit).map((r) => ({
      ...plain(r), timed_out: !!r.timed_out, cancelled: !!r.cancelled, notes: parseJson(r.notes, []),
    }));
  }

  getSession(id) {
    const r = plain(this.db.prepare('SELECT * FROM sessions WHERE id=?').get(id));
    return r ? { ...r, timed_out: !!r.timed_out, cancelled: !!r.cancelled, notes: parseJson(r.notes, []) } : null;
  }

  insertLogs(events) {
    this.db.exec('BEGIN');
    try { for (const e of events) this.#insertLog(e); this.db.exec('COMMIT'); }
    catch (e) { this.db.exec('ROLLBACK'); throw e; }
    return events.length;
  }
  #insertLog(e) {
    this.q.insertLog.run(e.id, e.project_id, e.timestamp ?? null, e.level, e.message, e.source, e.trace_id ?? null,
      e.request_id ?? null, e.service ?? null, e.file_ref ?? null, e.line_ref ?? null, e.stack ?? null, e.raw);
  }

  loadLogs(projectId, limit = 500) {
    return this.db.prepare('SELECT * FROM logs WHERE project_id=? ORDER BY COALESCE(timestamp, \'\') DESC LIMIT ?').all(projectId, limit).map(plain);
  }

  insertSpans(projectId, spans) {
    this.db.exec('BEGIN');
    try {
      for (const s of spans) this.q.insertSpan.run(projectId, s.trace_id, s.span_id, s.parent_span_id ?? null, s.service, s.name,
        s.start_ns, s.end_ns, s.duration_ms, s.status, json(s.attrs ?? {}));
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
    return spans.length;
  }

  loadSpans(projectId) {
    return this.db.prepare('SELECT * FROM spans WHERE project_id=? ORDER BY start_ns').all(projectId).map((r) => ({ ...plain(r), attrs: parseJson(r.attrs, {}) }));
  }

  replaceCommits(projectId, commits) {
    this.db.exec('BEGIN');
    try {
      this.db.prepare('DELETE FROM commits WHERE project_id=?').run(projectId);
      for (const c of commits) this.q.insertCommit.run(projectId, c.hash, c.author, c.date, c.message, json(c.files ?? []));
      this.db.exec('COMMIT');
    } catch (e) { this.db.exec('ROLLBACK'); throw e; }
  }

  loadCommits(projectId, limit = 50) {
    return this.db.prepare('SELECT * FROM commits WHERE project_id=? ORDER BY date DESC LIMIT ?').all(projectId, limit).map((r) => ({ ...plain(r), files: parseJson(r.files, []) }));
  }

  loadRcca(projectId) {
    const meta = plain(this.db.prepare('SELECT * FROM rcca_meta WHERE project_id=?').get(projectId));
    if (!meta) return null;
    const hypotheses = this.db.prepare('SELECT * FROM hypotheses WHERE project_id=? ORDER BY confidence DESC').all(projectId).map((r) => ({
      ...plain(r), evidence: parseJson(r.evidence, []), contradictions: parseJson(r.contradictions, []),
      propagation: parseJson(r.propagation, []), score_breakdown: parseJson(r.score_breakdown, []),
    }));
    return {
      generated_at: meta.generated_at, hypotheses, notes: parseJson(meta.notes, []),
      data_sources: parseJson(meta.data_sources, []), method: meta.method,
    };
  }

  saveRepair(r) {
    this.q.insertRepair.run(r.id, r.project_id, r.finding_id, r.title, r.rationale, r.risk, r.patch, json(r.edits ?? []),
      json(r.files ?? []), json(r.side_effects ?? []), r.status, r.verification ? json(r.verification) : null,
      json(r.backup_paths ?? []), r.created_at, r.applied_at ?? null);
    return this.getRepair(r.id);
  }

  getRepair(id) {
    const r = plain(this.db.prepare('SELECT * FROM repairs WHERE id=?').get(id));
    if (!r) return null;
    return { ...r, edits: parseJson(r.edits, []), files: parseJson(r.files, []), side_effects: parseJson(r.side_effects, []),
      verification: parseJson(r.verification, null), backup_paths: parseJson(r.backup_paths, []) };
  }

  listRepairs(projectId) {
    return this.db.prepare('SELECT * FROM repairs WHERE project_id=? ORDER BY created_at DESC').all(projectId).map((r) => ({
      ...plain(r), edits: parseJson(r.edits, []), files: parseJson(r.files, []), side_effects: parseJson(r.side_effects, []),
      verification: parseJson(r.verification, null), backup_paths: parseJson(r.backup_paths, []),
    }));
  }

  saveReport(record) {
    this.q.insertReport.run(record.id, record.project_id, record.format, record.path, record.created_at, record.generated ? 1 : 0);
    return record;
  }
  listReports(projectId) {
    return this.db.prepare('SELECT * FROM reports WHERE project_id=? ORDER BY created_at DESC').all(projectId).map((r) => ({ ...plain(r), generated: !!r.generated }));
  }
  getReport(id) {
    const r = plain(this.db.prepare('SELECT * FROM reports WHERE id=?').get(id));
    return r ? { ...r, generated: !!r.generated } : null;
  }

  audit(action, detail, projectId = null) {
    this.q.insertAudit.run(`audit-${Date.now()}-${Math.random().toString(36).slice(2,8)}`, new Date().toISOString(), action, detail, projectId);
  }
  listAudit(limit = 100) {
    return this.db.prepare('SELECT * FROM audit ORDER BY at DESC LIMIT ?').all(limit).map(plain);
  }

  getSettings() {
    const row = plain(this.db.prepare('SELECT value FROM settings WHERE key=?').get('app'));
    const defaults = {
      language: 'en', theme: 'dark', ui_mode: 'simple',
      exclusions: ['node_modules','.git','target','dist','build','.venv','venv','__pycache__','.next','.nuxt','coverage'],
      ai: {
        enabled: false,
        provider: 'ollama',
        base_url: 'http://127.0.0.1:11434',
        model: 'llama3.2',
        api_key: '',
        allow_remote: false,
        timeout_secs: 120,
      },
      security: { allow_host_execution: false, allow_network_during_tests: false, default_timeout_secs: 120, max_file_size_kb: 2048, max_log_bytes: 2000000, keep_temp_copies: false, retention_days: 90 },
      log_level: 'info', git_history_limit: 30,
    };
    const stored = parseJson(row?.value, {});
    return {
      ...defaults,
      ...stored,
      ai: { ...defaults.ai, ...(stored.ai && typeof stored.ai === 'object' ? stored.ai : {}) },
      security: { ...defaults.security, ...(stored.security && typeof stored.security === 'object' ? stored.security : {}) },
    };
  }
  setSettings(s) {
    this.db.prepare('INSERT INTO settings (key,value) VALUES (?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value').run('app', JSON.stringify(s));
    return this.getSettings();
  }

  counts() {
    const one = (sql, ...args) => Number(this.db.prepare(sql).get(...args)?.n ?? 0);
    return {
      projects: one('SELECT COUNT(*) n FROM projects'),
      files: one('SELECT COUNT(*) n FROM files'),
      findings: one('SELECT COUNT(*) n FROM findings'),
      critical: one("SELECT COUNT(*) n FROM findings WHERE severity='critical'"),
      high: one("SELECT COUNT(*) n FROM findings WHERE severity='high'"),
      medium: one("SELECT COUNT(*) n FROM findings WHERE severity='medium'"),
      low: one("SELECT COUNT(*) n FROM findings WHERE severity='low'"),
      sessions: one('SELECT COUNT(*) n FROM sessions'),
      verified_repairs: one("SELECT COUNT(*) n FROM repairs WHERE status IN ('tested_verified','applied')"),
      scans: one('SELECT COUNT(*) n FROM scans'),
    };
  }

  severityBreakdown() {
    return Object.fromEntries(this.db.prepare('SELECT severity, COUNT(*) n FROM findings GROUP BY severity').all().map((r) => [r.severity, Number(r.n)]));
  }

  languageBreakdown() {
    return this.db.prepare(`SELECT language, COUNT(*) files, COALESCE(SUM(size),0) bytes FROM files GROUP BY language ORDER BY files DESC`).all()
      .map((r) => ({ language: r.language, files: Number(r.files), bytes: Number(r.bytes) }));
  }

  topFindings(limit = 10) {
    return this.db.prepare(`SELECT * FROM findings ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END, confidence DESC LIMIT ?`).all(limit).map((r) => ({ ...plain(r), column: r.col, related: parseJson(r.related, []) }));
  }

  recentActivity(limit = 20) {
    const audit = this.db.prepare('SELECT * FROM audit ORDER BY at DESC LIMIT ?').all(limit).map((r) => ({ at: r.at, kind: r.action, title: r.action, detail: r.detail, project_id: r.project_id }));
    return audit;
  }

  overview() {
    return {
      counts: this.counts(),
      projects: this.listProjects(),
      recent_activity: this.recentActivity(20),
      severity_breakdown: this.severityBreakdown(),
      language_breakdown: this.languageBreakdown(),
      top_findings: this.topFindings(12),
      data_note: 'All counts come from the local SQLite database. No data leaves this machine.',
    };
  }

  dbBytes() {
    try { return fs.statSync(this.path).size; } catch { return 0; }
  }

  integrity() {
    const details = [];
    let ok = true;
    try {
      const r = this.db.prepare('PRAGMA integrity_check').get();
      const value = Object.values(r ?? {})[0];
      details.push(`SQLite integrity_check: ${value}`);
      if (String(value).toLowerCase() !== 'ok') ok = false;
    } catch (e) { ok = false; details.push(`integrity_check failed: ${e.message}`); }
    const fk = this.db.prepare('PRAGMA foreign_key_check').all();
    details.push(`Foreign key violations: ${fk.length}`);
    if (fk.length) ok = false;
    return { ok, details };
  }
}

export function defaultDataDir() {
  if (process.env.ROOTTRACE_HOME) return process.env.ROOTTRACE_HOME;
  if (process.env.ROOTTRACE_PORTABLE) return path.join(process.env.ROOTTRACE_PORTABLE, 'data');
  // A portable.txt marker at or above the application directory makes the app
  // keep every byte of state next to itself, never in %LOCALAPPDATA%.
  //
  // Two starting points are checked because the entry point differs by launch
  // method: `process.execPath` is the bundled runtime inside the install folder,
  // while this module's own URL is the install folder even when the user runs
  // `node bin/roottrace.mjs` with a system-wide Node.
  const starts = [path.dirname(process.execPath)];
  try {
    starts.unshift(path.dirname(fileURLToPath(import.meta.url)));
  } catch { /* fall back to execPath only */ }

  for (const start of starts) {
    let dir = start;
    for (let i = 0; i < 4; i++) {
      if (fs.existsSync(path.join(dir, 'portable.txt'))) return path.join(dir, 'data');
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  }
  return path.join(process.env.LOCALAPPDATA || process.env.HOME || '.', 'ROOTTRACE');
}
