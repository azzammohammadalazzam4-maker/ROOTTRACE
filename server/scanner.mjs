import fs from 'node:fs';
import path from 'node:path';

const DEFAULT_EXCLUDES = [
  '.git','.hg','.svn','node_modules','target','dist','build','out','.next','.nuxt','.svelte-kit',
  '.venv','venv','env','__pycache__','.pytest_cache','.mypy_cache','.ruff_cache','.idea','.vscode',
  'coverage','.nyc_output','bin','obj','.gradle','.turbo','.cache','vendor','ROOTTRACE-data',
  '.roottrace-backups','runtime','.git',
];

const ASSET_EXTS = new Set([
  'png','jpg','jpeg','gif','bmp','ico','webp','avif','svg','mp3','mp4','wav','ogg','webm','mov',
  'avi','woff','woff2','ttf','otf','eot','zip','7z','rar','gz','tar','bz2','xz','exe','dll','so',
  'dylib','a','lib','class','jar','wasm','pdf','doc','docx','xls','xlsx','ppt','pptx','db','sqlite',
  'sqlite3','bin','dat','pak','node','o','pdb','lock',
]);

const TEXT_EXTS = new Set([
  'js','jsx','mjs','cjs','ts','tsx','mts','cts','py','pyi','rs','java','cs','go','rb','php','c','h',
  'cpp','hpp','cc','hh','vue','svelte','html','htm','css','scss','sass','less','json','jsonc','json5',
  'yaml','yml','toml','ini','cfg','conf','env','md','markdown','txt','rst','sql','sh','bash','ps1',
  'bat','cmd','gradle','xml','csproj','fsproj','sln','lock','gitignore','roottraceignore',
]);

function toRegex(pattern) {
  let p = pattern.replace(/\\/g, '/').trim();
  let negate = false;
  if (p.startsWith('!')) { negate = true; p = p.slice(1); }
  if (p.startsWith('/')) p = p.slice(1);
  const hasSlash = p.includes('/');
  let out = hasSlash ? '^' : '^(?:.*/)?';
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === '*') {
      if (p[i + 1] === '*') { out += '.*'; i++; if (p[i + 1] === '/') i++; }
      else out += '[^/]*';
    } else if (c === '?') out += '[^/]';
    else if ('\\^$+.()|{}[]'.includes(c)) out += `\\${c}`;
    else if (c === '/') out += '/';
    else out += c;
  }
  out += '(?:/.*)?$';
  return { re: new RegExp(out), negate };
}

function loadIgnore(root, extra = []) {
  const patterns = [];
  for (const name of ['.gitignore', '.roottraceignore']) {
    const file = path.join(root, name);
    try {
      for (const line of fs.readFileSync(file, 'utf8').split(/\r?\n/)) {
        const t = line.trim();
        if (!t || t.startsWith('#')) continue;
        patterns.push(t);
      }
    } catch {}
  }
  for (const e of extra) if (e && !patterns.includes(e)) patterns.push(e);
  return patterns.map(toRegex);
}

function ignored(rel, patterns) {
  let matched = false;
  for (const p of patterns) {
    if (p.re.test(rel)) matched = !p.negate;
  }
  return matched;
}

function looksBinary(buffer) {
  const n = Math.min(buffer.length, 8192);
  for (let i = 0; i < n; i++) if (buffer[i] === 0) return true;
  return false;
}

function extOf(name) {
  const i = name.lastIndexOf('.');
  return i >= 0 ? name.slice(i + 1).toLowerCase() : '';
}

/**
 * Walk a project and collect real file contents for the Rust core.
 * Secrets are listed but their contents are never read or sent.
 */
export function collectProject(root, options = {}) {
  const resolved = path.resolve(root);
  const stat = fs.statSync(resolved);
  if (!stat.isDirectory()) throw new Error(`not a directory: ${resolved}`);
  const maxFileSizeKb = options.maxFileSizeKb ?? 2048;
  const maxSourceBytes = options.maxSourceBytes ?? 256 * 1024 * 1024;
  const maxFiles = options.maxFiles ?? 100000;
  const patterns = loadIgnore(resolved, [...DEFAULT_EXCLUDES, ...(options.exclusions ?? [])]);
  const files = [];
  const warnings = [];
  let seen = 0, sourceBytes = 0, skippedLarge = 0, skippedBinary = 0, skippedSecret = 0, skippedExcluded = 0, truncated = false;

  const walk = (dir) => {
    if (files.length >= maxFiles) { truncated = true; return; }
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); }
    catch (e) { warnings.push(`cannot read ${dir}: ${e.message}`); return; }
    for (const entry of entries) {
      if (files.length >= maxFiles) { truncated = true; return; }
      if (entry.isSymbolicLink()) continue;
      const abs = path.join(dir, entry.name);
      const rel = path.relative(resolved, abs).split(path.sep).join('/');
      if (!rel) continue;
      if (entry.isDirectory()) {
        if (ignored(rel, patterns)) { skippedExcluded++; continue; }
        walk(abs);
        continue;
      }
      if (!entry.isFile()) continue;
      seen++;
      if (ignored(rel, patterns)) { skippedExcluded++; continue; }
      let st;
      try { st = fs.statSync(abs); }
      catch (e) { warnings.push(`cannot stat ${rel}: ${e.message}`); continue; }
      const name = entry.name;
      const ext = extOf(name);
      const isSecret = /^(\.env(\..*)?|.*\.(pem|key|p12|pfx|jks|keystore)|id_(rsa|dsa|ecdsa|ed25519)|credentials(\.json)?|secrets?\.(json|ya?ml|toml))$/i.test(name)
        || /(^|\/)(\.aws|\.ssh|\.gnupg)(\/|$)/i.test(rel);
      if (isSecret) {
        skippedSecret++;
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: true });
        continue;
      }
      if (st.size > maxFileSizeKb * 1024) {
        skippedLarge++;
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
        continue;
      }
      if (ASSET_EXTS.has(ext)) {
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
        continue;
      }
      let buf;
      try { buf = fs.readFileSync(abs); }
      catch (e) { warnings.push(`cannot read ${rel}: ${e.message}`); continue; }
      if (looksBinary(buf)) {
        skippedBinary++;
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
        continue;
      }
      if (!TEXT_EXTS.has(ext) && buf.length > 256 * 1024) {
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
        continue;
      }
      const text = buf.toString('utf8');
      if (sourceBytes + buf.length > maxSourceBytes) {
        truncated = true;
        warnings.push(`source content limit reached at ${rel}; remaining files are listed without content`);
        files.push({ path: rel, content: '', size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
        continue;
      }
      sourceBytes += buf.length;
      files.push({ path: rel, content: text, size: st.size, mtime_ms: Math.floor(st.mtimeMs), is_secret: false });
    }
  };
  walk(resolved);
  if (truncated) warnings.push(`file limit or size limit reached; scan contains ${files.length} entries`);
  return { root: resolved, files, seen, sourceBytes, skippedLarge, skippedBinary, skippedSecret, skippedExcluded, truncated, warnings };
}

export function readProjectFile(root, rel, maxBytes = 5_000_000) {
  const resolved = path.resolve(root);
  const target = path.resolve(resolved, rel.replace(/\//g, path.sep));
  if (!target.startsWith(resolved + path.sep) && target !== resolved) throw new Error('path escapes the project root');
  const st = fs.statSync(target);
  if (!st.isFile()) throw new Error('not a file');
  if (st.size > maxBytes) throw new Error(`file is too large to display (${st.size} bytes)`);
  const buf = fs.readFileSync(target);
  if (looksBinary(buf)) throw new Error('binary file');
  return buf.toString('utf8');
}
