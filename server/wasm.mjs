import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { WASI } from 'node:wasi';
import { fileURLToPath } from 'node:url';

const here = path.dirname(fileURLToPath(import.meta.url));
const defaultWasm = path.resolve(here, '..', 'runtime', 'rt-wasm.wasm');

let modulePromise = null;

function wasmPath() {
  return process.env.ROOTTRACE_WASM || defaultWasm;
}

function loadModule() {
  if (!modulePromise) {
    const file = wasmPath();
    if (!fs.existsSync(file)) {
      throw new Error(`ROOTTRACE WASM core not found at ${file}. Run "npm run build:wasm" first.`);
    }
    const bytes = fs.readFileSync(file);
    modulePromise = WebAssembly.compile(bytes).catch((e) => {
      modulePromise = null;
      throw e;
    });
  }
  return modulePromise;
}

/**
 * Execute the Rust analysis core. Input is passed on stdin and output is read
 * from a temporary stdout file, avoiding Node's incomplete WASI preopens on
 * Windows. No project files are mounted into the WASM sandbox.
 */
export async function runCore(request) {
  const dir = await fs.promises.mkdtemp(path.join(os.tmpdir(), 'roottrace-core-'));
  const inPath = path.join(dir, 'request.json');
  const outPath = path.join(dir, 'response.json');
  try {
    await fs.promises.writeFile(inPath, JSON.stringify(request));
    const inFd = fs.openSync(inPath, 'r');
    const outFd = fs.openSync(outPath, 'w');
    try {
      const wasi = new WASI({
        version: 'preview1',
        args: ['rt-wasm'],
        env: { ROOTTRACE: '1' },
        preopens: {},
        stdin: inFd,
        stdout: outFd,
        stderr: 2,
      });
      const module = await loadModule();
      const instance = await WebAssembly.instantiate(module, wasi.getImportObject());
      wasi.start(instance);
    } finally {
      try { fs.closeSync(inFd); } catch {}
      try { fs.closeSync(outFd); } catch {}
    }
    const text = await fs.promises.readFile(outPath, 'utf8');
    let parsed;
    try { parsed = JSON.parse(text); }
    catch { throw new Error(`analysis core returned invalid JSON (${text.slice(0, 200)})`); }
    if (!parsed.ok) throw new Error(parsed.error || 'analysis core failed');
    return parsed;
  } finally {
    if (!process.env.ROOTTRACE_KEEP_TEMP) {
      await fs.promises.rm(dir, { recursive: true, force: true }).catch(() => {});
    }
  }
}
