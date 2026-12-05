#!/usr/bin/env node
// Builds `deploy/` — a minimal, cross-platform copy of ROOTTRACE that can be
// published as a single-port HTTP service.
//
// What is deliberately left out: the bundled Windows runtime (86 MB of .exe),
// Cargo build artifacts, the local database, tests, fixtures and docs. What
// stays: the server, the built SPA, and the WASM analysis core, which is the
// only binary the app actually needs at runtime.
//
// Usage: npm run build:deploy

import fs from 'node:fs';
import path from 'node:path';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const out = path.join(root, 'deploy');

function fail(message) {
  console.error(`build-deploy: ${message}`);
  process.exit(1);
}

function copy(from, to) {
  fs.cpSync(from, to, { recursive: true });
}

// 1. Build the SPA so the deploy folder never ships a stale bundle.
const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
const build = spawnSync(npm, ['--prefix', 'apps/web', 'run', 'build'], {
  cwd: root,
  stdio: 'inherit',
  shell: process.platform === 'win32',
});
if (build.status !== 0) fail(`web build exited with ${build.status}`);

// 2. Start from a clean folder so removed files cannot linger.
fs.rmSync(out, { recursive: true, force: true });
fs.mkdirSync(out, { recursive: true });

// 3. Server code, SPA bundle and the analysis core.
copy(path.join(root, 'server'), path.join(out, 'server'));
copy(path.join(root, 'apps', 'web', 'dist'), path.join(out, 'apps', 'web', 'dist'));
fs.mkdirSync(path.join(out, 'runtime'), { recursive: true });
copy(path.join(root, 'runtime', 'rt-wasm.wasm'), path.join(out, 'runtime', 'rt-wasm.wasm'));

const wasm = path.join(out, 'runtime', 'rt-wasm.wasm');
if (!fs.existsSync(wasm)) fail('runtime/rt-wasm.wasm is missing; build the portable core first');

// 4. A manifest whose start command honours $PORT, with no dependencies to
//    install (the server only uses Node built-ins).
const pkg = {
  name: 'roottrace',
  version: JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version,
  private: true,
  type: 'module',
  description: 'ROOTTRACE — local-first project diagnostics (hosted build)',
  license: 'MIT',
  main: 'server/index.mjs',
  scripts: {
    start: 'node --disable-warning=ExperimentalWarning server/index.mjs',
  },
  engines: { node: '>=22.5.0' },
};
fs.writeFileSync(path.join(out, 'package.json'), `${JSON.stringify(pkg, null, 2)}\n`);

// 5. Report what was produced.
const bytes = fs.readdirSync(out).reduce((sum, entry) => {
  const stat = fs.statSync(path.join(out, entry));
  if (!stat.isDirectory()) return sum + stat.size;
  const walk = (dir) => fs.readdirSync(dir).reduce((acc, name) => {
    const full = path.join(dir, name);
    const st = fs.statSync(full);
    return acc + (st.isDirectory() ? walk(full) : st.size);
  }, 0);
  return sum + walk(path.join(out, entry));
}, 0);

console.log(`Deploy folder ready: ${out}`);
console.log(`  size:  ${(bytes / 1024 / 1024).toFixed(2)} MB`);
console.log('  start: node server/index.mjs   (reads PORT, binds 0.0.0.0)');
