import fs from 'node:fs';
import path from 'node:path';
import { collectProject } from './scanner.mjs';
import { runCore } from './wasm.mjs';
import { gitHistory } from './git.mjs';
import { nowIso, rtId, toPosix } from './util.mjs';

/**
 * Real end-to-end scan: walk the project on disk, hand real file contents to
 * the Rust/WASM analysis core, then persist the returned artifacts in SQLite.
 * Nothing is sent off the machine and the project directory is never written.
 */
export async function performScan(store, { root, projectId, settings = store.getSettings(), includeGit = true, includeEvidence = true } = {}) {
  const started = Date.now();
  const startedAt = nowIso();
  const resolved = path.resolve(String(root || '').trim());
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) {
    const err = new Error(`not a directory: ${resolved}`);
    err.status = 400;
    throw err;
  }

  const existing = store.getProjectByPath(resolved);
  const id = projectId || existing?.id || rtId(['project', resolved]);

  const security = settings.security || {};
  const collected = collectProject(resolved, {
    maxFileSizeKb: security.max_file_size_kb ?? 2048,
    exclusions: settings.exclusions ?? [],
    maxFiles: settings.max_files ?? 100000,
    maxSourceBytes: settings.max_source_bytes ?? 256 * 1024 * 1024,
  });

  const commits = includeGit ? gitHistory(resolved, settings.git_history_limit ?? 30) : [];
  const evidence = includeEvidence ? {
    sessions: store.listSessions(id, 50).map((s) => ({
      id: s.id, project_id: id, command: s.command, status: s.status, exit_code: s.exit_code,
      duration_ms: s.duration_ms, stdout: s.stdout, stderr: s.stderr, started_at: s.started_at,
      ended_at: s.ended_at, timed_out: s.timed_out, cancelled: s.cancelled, isolation: s.isolation, notes: s.notes,
    })),
    logs: store.loadLogs(id, settings.security?.max_log_events ?? 5000).map((l) => ({
      id: l.id, project_id: id, timestamp: l.timestamp, level: l.level, message: l.message, source: l.source,
      trace_id: l.trace_id, request_id: l.request_id, service: l.service, file_ref: l.file_ref,
      line_ref: l.line_ref, stack: l.stack, raw: l.raw,
    })),
    spans: store.loadSpans(id).map((s) => ({
      trace_id: s.trace_id, span_id: s.span_id, parent_span_id: s.parent_span_id, service: s.service,
      name: s.name, start_ns: s.start_ns, end_ns: s.end_ns, duration_ms: s.duration_ms,
      status: s.status, attrs: s.attrs,
    })),
    commits,
  } : { sessions: [], logs: [], spans: [], commits: [] };

  const response = await runCore({
    root: resolved,
    project_id: id,
    options: {
      max_file_size_kb: security.max_file_size_kb ?? 2048,
      extra_exclusions: settings.exclusions ?? [],
      compute_hashes: true,
      workers: 0,
    },
    files: collected.files,
    evidence,
  });

  const project = {
    ...response.project,
    id,
    name: path.basename(resolved) || 'project',
    created_at: existing?.created_at ?? response.project.created_at,
    settings: {
      ...(response.project.settings || {}),
      app_language: settings.language ?? 'en',
    },
  };

  const warnings = [...(response.meta?.warnings ?? []), ...(collected.warnings ?? []), ...(response.stats?.warnings ?? [])];
  const finishedAt = nowIso();
  const duration = Date.now() - started;
  const scan = {
    id: rtId([id, 'scan', finishedAt, String(response.files.length)]),
    project_id: id,
    started_at: startedAt,
    finished_at: finishedAt,
    duration_ms: duration,
    file_count: response.files.length,
    finding_count: response.findings.length,
    status: 'completed',
    summary: JSON.stringify({
      nodes: response.graph?.nodes?.length ?? 0,
      edges: response.graph?.edges?.length ?? 0,
      cycles: response.graph?.cycles?.length ?? 0,
      hypotheses: response.rcca?.hypotheses?.length ?? 0,
      health: response.health?.score ?? null,
      warnings: warnings.slice(0, 100),
      reviewed_files: collected.files.filter((f) => f.content).length,
      skipped_secret: collected.skippedSecret,
      skipped_binary: collected.skippedBinary,
      skipped_large: collected.skippedLarge,
      skipped_excluded: collected.skippedExcluded,
      source_bytes: collected.sourceBytes,
      truncated: collected.truncated,
    }),
  };

  store.saveScan({
    project,
    scan,
    files: response.files.map((f) => ({
      ...f,
      path: toPosix(f.path),
      kind: String(f.kind),
      mtime_ms: Number(f.mtime_ms),
    })),
    facts: response.facts,
    findings: response.findings,
    graph: response.graph,
    rcca: response.rcca,
  });
  if (commits.length) store.replaceCommits(id, commits);
  store.audit('scan.completed', `${response.files.length} files, ${response.findings.length} findings in ${duration} ms`, id);

  return {
    project: store.getProject(id),
    scan: { ...scan, summary: JSON.parse(scan.summary) },
    health: response.health,
    stats: response.stats,
    graph_stats: response.graph?.stats,
    findings: response.findings.length,
    hypotheses: response.rcca?.hypotheses?.length ?? 0,
    warnings,
    reviewed_files: collected.files.filter((f) => f.content).length,
    source_bytes: collected.sourceBytes,
  };
}
