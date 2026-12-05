import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';

export const VERSION = '1.0.0';

export function nowIso() {
  return new Date().toISOString().replace(/\.\d{3}Z$/, 'Z');
}

export function rtId(parts) {
  return crypto.createHash('sha256').update(parts.join('\0')).digest('hex').slice(0, 24);
}

export function sha256File(file) {
  const h = crypto.createHash('sha256');
  const fd = fs.openSync(file, 'r');
  try {
    const buf = Buffer.allocUnsafe(1024 * 1024);
    let n;
    while ((n = fs.readSync(fd, buf, 0, buf.length, null)) > 0) h.update(buf.subarray(0, n));
  } finally { fs.closeSync(fd); }
  return h.digest('hex');
}

export function clamp(n, min, max) {
  return Math.max(min, Math.min(max, n));
}

const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
export function severityRank(s) {
  return SEVERITY_ORDER[String(s || '').toLowerCase()] ?? 5;
}

export function escapeHtml(value) {
  return String(value ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

export function toPosix(p) {
  return String(p).replace(/\\/g, '/');
}

/** Resolve a path and refuse anything that escapes the root. */
export function resolveInside(root, relative) {
  const resolvedRoot = path.resolve(root);
  const rel = String(relative ?? '').replace(/^[\\/]+/, '').replace(/\//g, path.sep);
  const target = path.resolve(resolvedRoot, rel);
  if (target !== resolvedRoot && !target.startsWith(resolvedRoot + path.sep)) {
    throw Object.assign(new Error('path escapes the project root'), { code: 'PATH_ESCAPE' });
  }
  return target;
}

export function readJsonFile(file, fallback) {
  try { return JSON.parse(fs.readFileSync(file, 'utf8')); } catch { return fallback; }
}

export function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true });
  return dir;
}

export function humanBytes(n) {
  const v = Number(n) || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, x = v;
  while (x >= 1024 && i < units.length - 1) { x /= 1024; i++; }
  return `${x.toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
}

export class HttpError extends Error {
  constructor(status, message, details) {
    super(message);
    this.status = status;
    this.details = details;
  }
}

/** Returns a copy of settings that is safe to send to the UI or write to a log. */
export function publicSettings(settings) {
  const copy = structuredClone(settings || {});
  if (copy.ai && typeof copy.ai === 'object') {
    const key = String(copy.ai.api_key ?? '');
    copy.ai.api_key = '';
    copy.ai.key_set = key.length > 0;
    delete copy.ai.apiKey;
  }
  return copy;
}
