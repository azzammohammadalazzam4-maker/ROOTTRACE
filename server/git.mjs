import { execFileSync } from 'node:child_process';

const GIT_OPTS = { encoding: 'utf8', timeout: 30000, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'], env: { ...process.env, GIT_TERMINAL_PROMPT: '0' } };

export function gitAvailable(root) {
  try {
    const out = execFileSync('git', ['-C', root, 'rev-parse', '--is-inside-work-tree'], { ...GIT_OPTS, timeout: 10000 });
    return out.trim() === 'true';
  } catch { return false; }
}

export function gitHistory(root, limit = 30) {
  if (!gitAvailable(root)) return [];
  const n = Math.max(1, Math.min(Number(limit) || 30, 500));
  let out;
  try {
    out = execFileSync('git', [
      '-C', root, 'log', `-n${n}`, '--no-renames', '--pretty=format:%H%x1f%an%x1f%aI%x1f%s', '--name-only'
    ], { ...GIT_OPTS, maxBuffer: 16 * 1024 * 1024 });
  } catch { return []; }
  const commits = [];
  let current = null;
  for (const line of out.split(/\r?\n/)) {
    if (!line.trim()) continue;
    const parts = line.split('\x1f');
    if (parts.length >= 4) {
      if (current) commits.push(current);
      current = { hash: parts[0], author: parts[1], date: parts[2], message: parts.slice(3).join('\x1f'), files: [] };
    } else if (current) {
      current.files.push(line.trim().replace(/\\/g, '/'));
    }
  }
  if (current) commits.push(current);
  return commits;
}

export function gitDiffSince(root, hash) {
  try {
    const out = execFileSync('git', ['-C', root, 'diff', '--name-only', `${hash}..HEAD`], { encoding: 'utf8', timeout: 15000, windowsHide: true });
    return out.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
  } catch { return []; }
}
