import { spawnSync } from 'node:child_process';

let cached = null;

/**
 * Reports whether a Docker daemon is actually reachable. A missing CLI or a
 * stopped daemon is reported as unavailable; ROOTTRACE never pretends that a
 * container sandbox exists when it does not.
 */
export function dockerStatus({ refresh = false } = {}) {
  if (cached && !refresh) return cached;
  try {
    const result = spawnSync('docker', ['version', '--format', '{{.Server.Version}}'], {
      encoding: 'utf8',
      timeout: 4000,
      windowsHide: true,
    });
    if (result.error) {
      cached = { available: false, version: null, detail: `Docker CLI could not be started: ${result.error.message}` };
    } else if (result.status !== 0) {
      cached = { available: false, version: null, detail: (result.stderr || result.stdout || 'Docker daemon is not reachable').trim().slice(0, 300) };
    } else {
      const version = String(result.stdout || '').trim();
      cached = { available: Boolean(version), version: version || null, detail: version ? `Docker server ${version}` : 'Docker returned no server version' };
    }
  } catch (e) {
    cached = { available: false, version: null, detail: e.message };
  }
  return cached;
}
