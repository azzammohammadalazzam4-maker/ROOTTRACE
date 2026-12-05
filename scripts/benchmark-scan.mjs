#!/usr/bin/env node
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { performance } from 'node:perf_hooks';

import { Store } from '../server/db.mjs';
import { performScan } from '../server/scan.mjs';

const target = process.argv[2];
if (!target) {
  console.error('usage: benchmark-scan.mjs <project-dir>');
  process.exit(2);
}

const data = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-bench-one-'));
const store = new Store(path.join(data, 'roottrace.db'));
try {
  const before = process.memoryUsage().rss;
  const started = performance.now();
  const result = await performScan(store, { root: path.resolve(target), settings: store.getSettings(), includeGit: false });
  const duration_ms = performance.now() - started;
  const after = process.memoryUsage().rss;
  console.log(JSON.stringify({
    files: result.project.file_count,
    findings: result.findings,
    hypotheses: result.hypotheses,
    nodes: result.graph_stats?.nodes ?? 0,
    edges: result.graph_stats?.edges ?? 0,
    duration_ms: Math.round(duration_ms * 100) / 100,
    rss_delta_mb: Math.round(((after - before) / 1024 / 1024) * 100) / 100,
    rss_mb: Math.round((after / 1024 / 1024) * 100) / 100,
  }));
} finally {
  store.close();
  fs.rmSync(data, { recursive: true, force: true });
}
