import { spawn } from 'node:child_process';
import { nowIso, rtId } from './util.mjs';

const BLOCKED = [
  /\brm\s+(-[a-z]*r[a-z]*f|-[a-z]*f[a-z]*r)\s+[\\/](\s|$)/i,
  /\b(mkfs|fdisk|diskpart|format(?:\.com)?)\b/i,
  /\bshutdown\b|\breboot\b|\bpoweroff\b/i,
  /\bdel\s+\/[sqf].*[a-z]:\//i,
  /\b(rd|rmdir)\s+\/s\s+\/q\s+[a-z]:\//i,
  /\b(curl|wget)\b[^|\n]*\|\s*(sh|bash|powershell|cmd)\b/i,
  /\bInvoke-Expression\b|\biex\b/i,
  /\breg\s+delete\b/i,
  /\bnet\s+user\b.*\/add\b/i,
  /:\(\)\s*\{\s*:\|:&\s*\}\s*;:/,
];

export function commandBlockReason(command) {
  const cmd = String(command || '');
  if (!cmd.trim()) return 'empty command';
  if (cmd.length > 4000) return 'command is longer than 4000 characters';
  for (const re of BLOCKED) if (re.test(cmd)) return `command matches a destructive pattern (${re})`;
  return null;
}

const MAX_OUTPUT = 2_000_000;

function cap(text) {
  const s = String(text || '');
  return s.length > MAX_OUTPUT ? `${s.slice(0, MAX_OUTPUT)}\n...[truncated at ${MAX_OUTPUT} characters]` : s;
}

/**
 * Run one command with a hard timeout. This is NOT a sandbox: it executes with
 * the current user's privileges in the given directory. Callers must require
 * explicit user consent and the allow_host_execution setting.
 */
export async function runCommandInDir(command, cwd, { timeoutSecs = 120, isolation = 'host' } = {}) {
  const reason = commandBlockReason(command);
  if (reason) throw Object.assign(new Error(`refusing to run command: ${reason}`), { status: 400 });
  const startedAt = nowIso();
  const started = Date.now();
  const isWindows = process.platform === 'win32';
  const file = isWindows ? process.env.ComSpec || 'cmd.exe' : '/bin/sh';
  const args = isWindows ? ['/d', '/s', '/c', command] : ['-c', command];

  return await new Promise((resolve) => {
    let stdout = '', stderr = '', timedOut = false, cancelled = false, settled = false;
    const child = spawn(file, args, {
      cwd,
      windowsHide: true,
      env: { ...process.env, NO_COLOR: '1', FORCE_COLOR: '0', CI: '1', ROOTTRACE: '1' },
    });
    const timer = setTimeout(() => {
      timedOut = true;
      try {
        if (isWindows && child.pid) spawn('taskkill', ['/pid', String(child.pid), '/T', '/F'], { windowsHide: true });
        else child.kill('SIGKILL');
      } catch {}
    }, Math.max(1, Number(timeoutSecs) || 120) * 1000);

    child.stdout.on('data', (d) => { stdout = cap(stdout + d.toString('utf8')); });
    child.stderr.on('data', (d) => { stderr = cap(stderr + d.toString('utf8')); });
    child.on('error', (e) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      resolve({
        id: rtId(['session', String(Date.now()), command]), command, status: 'error', exit_code: null,
        duration_ms: Date.now() - started, stdout, stderr: cap(`${stderr}\n${e.message}`), started_at: startedAt,
        ended_at: nowIso(), timed_out: false, cancelled: false, isolation,
        notes: ['The command could not be started.'],
      });
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true; clearTimeout(timer);
      const exit = code === null ? null : code;
      const status = cancelled ? 'cancelled' : timedOut ? 'timed_out' : exit === 0 ? 'passed' : 'failed';
      resolve({
        id: rtId(['session', String(Date.now()), command, String(exit)]), command, status, exit_code: exit,
        duration_ms: Date.now() - started, stdout, stderr, started_at: startedAt, ended_at: nowIso(),
        timed_out: timedOut, cancelled, isolation,
        notes: [
          'Executed on the host with the current user account. ROOTTRACE does not provide OS-level sandboxing.',
          timedOut ? `The command exceeded the ${timeoutSecs}s timeout and its process tree was terminated.` : null,
        ].filter(Boolean),
      });
    });
  });
}

export async function runSession(store, projectId, { command, timeoutSecs, isolation = 'host' } = {}) {
  const project = store.getProject(projectId);
  if (!project) throw Object.assign(new Error('project not found'), { status: 404 });
  const settings = store.getSettings();
  if (settings.security?.allow_host_execution !== true) {
    throw Object.assign(new Error('host execution is disabled. Enable it in Settings only if you trust this project.'), { status: 403 });
  }
  const session = await runCommandInDir(command, project.path, {
    timeoutSecs: timeoutSecs ?? settings.security?.default_timeout_secs ?? 120,
    isolation,
  });
  session.project_id = projectId;
  session.notes = [
    ...(session.notes || []),
    settings.security?.allow_network_during_tests ? 'Network access is allowed by settings but not enforced by the OS.' : 'Network isolation is not enforced by the OS; do not run untrusted commands.',
  ];
  store.saveSession(session);
  store.audit('run.' + session.status, `${command} (exit ${session.exit_code ?? 'n/a'})`, projectId);
  return session;
}
