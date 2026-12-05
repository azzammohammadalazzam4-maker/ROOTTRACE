#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const runtime = path.join(root, 'runtime');
const nodeExe = path.join(runtime, process.platform === 'win32' ? 'node.exe' : 'node');
const wasm = path.join(runtime, 'rt-wasm.wasm');

function fail(message) {
  console.error(`build-portable: ${message}`);
  process.exit(1);
}

function run(command, args) {
  console.log(`> ${command} ${args.join(' ')}`);
  const result = spawnSync(command, args, { cwd: root, stdio: 'inherit', shell: process.platform === 'win32' });
  if (result.status !== 0) fail(`${command} exited with ${result.status}`);
}

if (!fs.existsSync(path.join(root, 'portable.txt'))) fail('portable.txt is missing');
if (!fs.existsSync(path.join(root, 'START.bat'))) fail('START.bat is missing');
if (!fs.existsSync(wasm)) fail('runtime/rt-wasm.wasm is missing; build the portable Rust core first');

if (!fs.existsSync(nodeExe)) {
  if (process.platform === 'win32' && path.basename(process.execPath).toLowerCase() === 'node.exe') {
    fs.copyFileSync(process.execPath, nodeExe);
    console.log(`Copied Node runtime to ${nodeExe}`);
  } else {
    fail('runtime/node.exe is missing and the current runtime cannot be copied automatically');
  }
}

const npm = process.platform === 'win32' ? 'npm.cmd' : 'npm';
run(npm, ['--prefix', 'apps/web', 'run', 'build']);

const dist = path.join(root, 'apps', 'web', 'dist', 'index.html');
if (!fs.existsSync(dist)) fail('apps/web/dist/index.html was not produced');

fs.mkdirSync(path.join(root, 'data'), { recursive: true });

const sha256 = crypto.createHash('sha256').update(fs.readFileSync(wasm)).digest('hex');
const info = {
  product: 'ROOTTRACE',
  version: JSON.parse(fs.readFileSync(path.join(root, 'package.json'), 'utf8')).version,
  built_at: new Date().toISOString(),
  portable: true,
  data_dir: path.join(root, 'data'),
  node: { path: nodeExe, version: process.version },
  analysis_core: { path: wasm, bytes: fs.statSync(wasm).size, sha256 },
  web_ui: { path: dist, bytes: fs.statSync(dist).size },
};
fs.writeFileSync(path.join(root, 'BUILD-INFO.json'), `${JSON.stringify(info, null, 2)}\n`);
console.log(`Portable build ready: ${root}`);
console.log(`Analysis core SHA-256: ${sha256}`);
