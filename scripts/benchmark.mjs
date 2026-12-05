#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const fixtures = path.join(root, 'tests', 'fixtures');
const outDir = path.join(root, 'benchmarks');
const wasm = path.join(root, 'runtime', 'rt-wasm.wasm');
const scanScript = path.join(root, 'scripts', 'benchmark-scan.mjs');

const targets = [
  { name: 'sample-app', dir: path.join(fixtures, 'sample-app') },
  ...fs.readdirSync(path.join(fixtures, 'failures')).sort().map((name) => ({
    name: `failure/${name}`,
    dir: path.join(fixtures, 'failures', name),
  })),
];

const cases = [];
for (const target of targets) {
  console.log(`scanning ${target.name}...`);
  const result = spawnSync(process.execPath, ['--no-warnings', scanScript, target.dir], {
    cwd: root,
    encoding: 'utf8',
    timeout: 120000,
    windowsHide: true,
  });
  if (result.status !== 0) {
    console.error(`benchmark failed for ${target.name}: ${result.stderr || result.stdout}`);
    process.exit(1);
  }
  const line = String(result.stdout).trim().split(/\r?\n/).filter(Boolean).pop();
  let metrics;
  try { metrics = JSON.parse(line); } catch { throw new Error(`invalid benchmark output for ${target.name}: ${line}`); }
  cases.push({ name: target.name, ...metrics });
}

const totalMs = cases.reduce((n, c) => n + c.duration_ms, 0);
const payload = {
  product: 'ROOTTRACE',
  generated_at: new Date().toISOString(),
  environment: { node: process.version, platform: process.platform, arch: process.arch },
  analysis_core: fs.existsSync(wasm)
    ? { bytes: fs.statSync(wasm).size, sha256: crypto.createHash('sha256').update(fs.readFileSync(wasm)).digest('hex') }
    : null,
  cases,
  summary: {
    cases: cases.length,
    total_duration_ms: Math.round(totalMs * 100) / 100,
    average_duration_ms: Math.round((totalMs / Math.max(1, cases.length)) * 100) / 100,
    slowest: cases.slice().sort((a, b) => b.duration_ms - a.duration_ms)[0] || null,
    peak_rss_mb: Math.max(...cases.map((c) => c.rss_mb)),
  },
  note: 'Each case runs in a fresh process. Measured on this machine with the bundled WASM core; results vary with hardware and project contents.',
};

fs.mkdirSync(outDir, { recursive: true });
fs.writeFileSync(path.join(outDir, 'latest.json'), `${JSON.stringify(payload, null, 2)}\n`);
console.log(JSON.stringify(payload.summary, null, 2));
console.log(`Wrote ${path.join(outDir, 'latest.json')}`);
