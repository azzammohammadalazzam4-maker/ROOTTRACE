import fs from 'node:fs';
import path from 'node:path';
import { collectProject } from './scanner.mjs';
import { runCore } from './wasm.mjs';
import { nowIso, rtId, resolveInside, ensureDir, severityRank, toPosix } from './util.mjs';

const BARE_EXCEPT = /^(\s*)except\s*:/;
const COPY_EXCLUDES = new Set(['node_modules', '.git', '.hg', '.svn', 'target', 'dist', 'build', 'out', '.next', '.nuxt',
  '.venv', 'venv', 'env', '__pycache__', '.pytest_cache', '.mypy_cache', '.idea', '.vscode', 'coverage', '.turbo', '.cache',
  'vendor', 'ROOTTRACE-data', '.roottrace-backups', 'runtime']);

function splitLines(content) {
  return content.split('\n').map((l) => (l.endsWith('\r') ? l.slice(0, -1) : l));
}

function removeImportName(line, name) {
  const trimmed = line.trim();
  if (!trimmed) return null;
  const open = line.indexOf('{');
  const close = line.indexOf('}');
  if (open >= 0 && close > open && (trimmed.startsWith('import') || trimmed.startsWith('export'))) {
    const names = line.slice(open + 1, close).split(',').map((s) => s.trim()).filter(Boolean);
    const before = names.length;
    const kept = names.filter((n) => {
      const base = (n.startsWith('type ') ? n.slice(5) : n).trim().split(/\s+/)[0];
      return base !== name;
    });
    if (kept.length === before) return null;
    if (!kept.length) return '';
    return `${line.slice(0, open)}{ ${kept.join(', ')} }${line.slice(close + 1)}`;
  }
  if (trimmed.startsWith('from ')) {
    const pos = line.indexOf(' import ');
    if (pos >= 0) {
      const prefix = line.slice(0, pos + ' import '.length);
      const names = line.slice(pos + ' import '.length).split(',').map((s) => s.trim()).filter(Boolean);
      const before = names.length;
      const kept = names.filter((n) => n.split(/\s+/)[0] !== name);
      if (kept.length === before) return null;
      return kept.length ? `${prefix}${kept.join(', ')}` : '';
    }
  }
  if (trimmed.startsWith('import ')) {
    const module = trimmed.slice('import '.length).trim();
    if (module === name || module.split(/\s+/)[0] === name) return '';
  }
  if ((trimmed.startsWith('import ') || trimmed.startsWith('export ')) && !trimmed.includes('{')) {
    const base = trimmed.split(' from ')[0].replace(/^import\s+/, '').replace(/^export\s+/, '').trim().split(/\s+/)[0];
    if (base === name) return '';
  }
  return null;
}

function unifiedPatch(edit) {
  return `--- a/${edit.file}\n+++ b/${edit.file}\n@@ -${edit.line},1 +${edit.line},1 @@\n-${edit.old}\n+${edit.new}\n`;
}

/**
 * Deterministic repair rule engine. It mirrors the Rust core rules and only
 * produces an edit when the exact source line still matches what was inspected.
 */
export function proposeRepair(store, projectId, findingId) {
  const project = store.getProject(projectId);
  if (!project) throw Object.assign(new Error('project not found'), { status: 404 });
  const finding = store.getFinding(findingId);
  if (!finding || finding.project_id !== projectId) throw Object.assign(new Error('finding not found for this project'), { status: 404 });
  if (finding.file_path.includes('..')) throw Object.assign(new Error('refusing a finding path containing ..'), { status: 400 });

  let file;
  try { file = resolveInside(project.path, finding.file_path); }
  catch { throw Object.assign(new Error('finding file escapes the project root'), { status: 400 }); }
  if (!fs.existsSync(file) || !fs.statSync(file).isFile()) {
    throw Object.assign(new Error('the source file no longer exists on disk; re-scan the project'), { status: 409 });
  }
  const content = fs.readFileSync(file, 'utf8');
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const lines = splitLines(content);
  const idx = Math.max(0, Number(finding.line) - 1);
  if (idx >= lines.length) throw Object.assign(new Error('finding line is outside the current file; re-scan'), { status: 409 });
  const original = lines[idx];
  let edit = null;
  let rationale = '';
  const sideEffects = [];
  let risk = finding.severity;

  if (finding.rule_id === 'maintainability.debugger') {
    if (original.includes('debugger')) {
      edit = { file: finding.file_path, line: finding.line, old: original, new: '' };
      rationale = 'Remove a standalone `debugger` statement. It only affects development tooling and is not required at runtime.';
      sideEffects.push('The source line is deleted; line numbers below it shift by one.');
      risk = 'low';
    }
  } else if (finding.rule_id === 'logic.bare-except') {
    const m = BARE_EXCEPT.exec(original);
    if (m) {
      const indent = m[1] || '';
      const newLine = `${indent}except Exception:${original.slice(m[0].length)}`;
      if (newLine !== original) {
        edit = { file: finding.file_path, line: finding.line, old: original, new: newLine };
        rationale = 'Replace a bare `except:` with `except Exception:` so process-control exceptions such as KeyboardInterrupt and SystemExit are not swallowed.';
        sideEffects.push('Exceptions that do not derive from Exception (for example KeyboardInterrupt) are now propagated.');
        risk = 'low';
      }
    }
  } else if (finding.rule_id === 'maintainability.unused-import') {
    const name = String(finding.title || '').replace(/^Unused import:\s*/, '').trim();
    if (name) {
      const newLine = removeImportName(original, name);
      if (newLine !== null) {
        edit = { file: finding.file_path, line: finding.line, old: original, new: newLine };
        rationale = `Remove the statically unused import \`${name}\`. Static analysis found no reference to it in this file.`;
        sideEffects.push('If the import existed only for a side effect, that side effect will no longer run. Review before applying.');
        risk = 'low';
        if (Number(finding.confidence) < 0.8) {
          risk = 'medium';
          sideEffects.push(`Detection confidence is ${Math.round(Number(finding.confidence) * 100)}%; verify the name is not used dynamically.`);
        }
      }
    }
  } else if (finding.rule_id === 'security.weak-hash') {
    let newLine = original;
    for (const [a, b] of [
      ['hashlib.md5(', 'hashlib.sha256('], ['hashlib.sha1(', 'hashlib.sha256('],
      ["createHash('md5')", "createHash('sha256')"], ['createHash("md5")', 'createHash("sha256")'],
      ["createHash('sha1')", "createHash('sha256')"], ['createHash("sha1")', 'createHash("sha256")'],
      ['MessageDigest.getInstance("MD5")', 'MessageDigest.getInstance("SHA-256")'],
      ['MessageDigest.getInstance("SHA-1")', 'MessageDigest.getInstance("SHA-256")'],
      ['MD5.create()', 'SHA256.create()'],
    ]) newLine = newLine.split(a).join(b);
    if (newLine !== original) {
      edit = { file: finding.file_path, line: finding.line, old: original, new: newLine };
      rationale = 'Replace a weak hash algorithm with SHA-256 in a recognized hash-construction call.';
      sideEffects.push('Existing stored hashes will not match the new algorithm. This is a compatibility change; migrate or re-hash data deliberately.');
      risk = 'medium';
    }
  } else if (finding.rule_id === 'security.insecure-http') {
    if (original.includes('http://') && !/localhost|127\.0\.0\.1|0\.0\.0\.0|::1/.test(original)) {
      edit = { file: finding.file_path, line: finding.line, old: original, new: original.split('http://').join('https://') };
      rationale = 'Upgrade a non-local HTTP URL literal to HTTPS.';
      sideEffects.push('The remote endpoint must actually support TLS, otherwise requests will fail or certificates may be rejected.');
      risk = 'medium';
    }
  }

  if (!edit) throw Object.assign(new Error('no safe deterministic repair is available for this finding'), { status: 422 });

  const proposed = {
    id: rtId([projectId, 'repair', finding.id, edit.file, String(edit.line), edit.old, edit.new]),
    project_id: projectId,
    finding_id: finding.id,
    title: `Repair: ${finding.title}`,
    rationale: `${rationale} Generated from a deterministic rule; no model or remote service was involved. Line ending style (${eol === '\r\n' ? 'CRLF' : 'LF'}) is preserved.`,
    risk,
    patch: unifiedPatch(edit),
    edits: [edit],
    files: [finding.file_path],
    side_effects: sideEffects,
    status: 'proposed',
    verification: null,
    backup_paths: [],
    created_at: nowIso(),
    applied_at: null,
  };
  store.saveRepair(proposed);
  store.audit('repair.proposed', `${proposed.title} (${finding.file_path}:${finding.line})`, projectId);
  return store.getRepair(proposed.id);
}

function validateEdits(root, repair) {
  if (!repair.edits.length) throw Object.assign(new Error('repair has no edits'), { status: 400 });
  const validated = [];
  for (const file of repair.files) {
    let target;
    try { target = resolveInside(root, file); }
    catch { throw Object.assign(new Error(`repair target escapes the project root: ${file}`), { status: 400 }); }
    if (!fs.existsSync(target) || !fs.statSync(target).isFile()) {
      throw Object.assign(new Error(`repair target no longer exists: ${file}`), { status: 409 });
    }
    const content = fs.readFileSync(target, 'utf8');
    const lines = splitLines(content);
    const edits = repair.edits.filter((e) => e.file === file).sort((a, b) => a.line - b.line);
    for (const edit of edits) {
      const idx = Number(edit.line) - 1;
      if (idx < 0 || idx >= lines.length || lines[idx] !== edit.old) {
        throw Object.assign(new Error(`repair is stale: ${file}:${edit.line} no longer matches the inspected source. Re-scan the project.`), { status: 409 });
      }
    }
    validated.push({ target, content, edits });
  }
  return validated;
}

function writeEdits(target, content, edits) {
  const eol = content.includes('\r\n') ? '\r\n' : '\n';
  const lines = splitLines(content);
  for (const edit of [...edits].sort((a, b) => b.line - a.line)) {
    const idx = Number(edit.line) - 1;
    if (edit.new === '') lines.splice(idx, 1);
    else lines[idx] = edit.new;
  }
  fs.writeFileSync(target, lines.join(eol));
}

export function applyRepair(store, repairId, { confirm, dataDir } = {}) {
  const repair = store.getRepair(repairId);
  if (!repair) throw Object.assign(new Error('repair not found'), { status: 404 });
  if (confirm !== 'APPLY') throw Object.assign(new Error('applying a repair requires the explicit confirmation value APPLY'), { status: 428 });
  if (repair.status === 'applied') throw Object.assign(new Error('this repair is already applied'), { status: 409 });
  if (repair.status === 'rolled_back') throw Object.assign(new Error('this repair was rolled back; propose a new repair'), { status: 409 });
  const project = store.getProject(repair.project_id);
  if (!project) throw Object.assign(new Error('project not found'), { status: 404 });

  const validated = validateEdits(project.path, repair);
  const backupRoot = path.join(dataDir, 'backups', repair.id);
  ensureDir(backupRoot);
  const backups = [];
  for (const { target, content } of validated) {
    const rel = path.relative(project.path, target);
    const backup = path.join(backupRoot, rel);
    ensureDir(path.dirname(backup));
    fs.writeFileSync(backup, content);
    backups.push(backup);
  }
  for (const { target, content, edits } of validated) writeEdits(target, content, edits);

  repair.status = 'applied';
  repair.applied_at = nowIso();
  repair.backup_paths = backups;
  store.saveRepair(repair);
  store.audit('repair.applied', `${repair.title}; backups: ${backups.length}`, repair.project_id);
  return store.getRepair(repair.id);
}

export function rollbackRepair(store, repairId) {
  const repair = store.getRepair(repairId);
  if (!repair) throw Object.assign(new Error('repair not found'), { status: 404 });
  if (repair.status !== 'applied') throw Object.assign(new Error('only an applied repair can be rolled back'), { status: 409 });
  if (!repair.backup_paths.length || repair.backup_paths.length !== repair.files.length) {
    throw Object.assign(new Error('backup count does not match the repaired file count; refusing a partial rollback'), { status: 409 });
  }
  const project = store.getProject(repair.project_id);
  for (const [file, backup] of repair.files.map((f, i) => [f, repair.backup_paths[i]])) {
    if (!fs.existsSync(backup)) throw Object.assign(new Error(`backup is missing: ${backup}`), { status: 409 });
    fs.copyFileSync(backup, resolveInside(project.path, file));
  }
  repair.status = 'rolled_back';
  store.saveRepair(repair);
  store.audit('repair.rolled_back', repair.title, repair.project_id);
  return store.getRepair(repair.id);
}

function dirSize(dir, cap = 250 * 1024 * 1024) {
  let total = 0;
  const walk = (d) => {
    if (total > cap) return;
    let entries;
    try { entries = fs.readdirSync(d, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      if (total > cap) return;
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) {
        if (COPY_EXCLUDES.has(e.name)) continue;
        walk(path.join(d, e.name));
      } else if (e.isFile()) {
        try { total += fs.statSync(path.join(d, e.name)).size; } catch {}
      }
    }
  };
  walk(dir);
  return total;
}

function copyProject(root, destination) {
  const size = dirSize(root);
  if (size > 250 * 1024 * 1024) {
    throw Object.assign(new Error('project is larger than the 250 MB isolated verification limit'), { status: 413 });
  }
  fs.cpSync(root, destination, {
    recursive: true,
    filter: (src) => {
      const base = path.basename(src);
      if (src === root) return true;
      return !COPY_EXCLUDES.has(base);
    },
  });
}

/**
 * Verify a repair without touching the original tree. The edits are applied to
 * an isolated temporary copy, the Rust core re-scans that copy, and the target
 * finding must disappear without a new syntax/security regression.
 */
export async function verifyRepair(store, repairId, options = {}) {
  const started = Date.now();
  const repair = store.getRepair(repairId);
  if (!repair) throw Object.assign(new Error('repair not found'), { status: 404 });
  const project = store.getProject(repair.project_id);
  if (!project) throw Object.assign(new Error('project not found'), { status: 404 });
  const settings = store.getSettings();
  const checks = [];
  const notes = [];
  let temp = null;
  let status = 'not_testable';

  try {
    temp = fs.mkdtempSync(path.join(process.env.TEMP || process.env.TMP || '/tmp', 'roottrace-verify-'));
    copyProject(project.path, temp);
    checks.push({ name: 'isolated-copy', status: 'pass', detail: `Project copied to a temporary directory (${temp}). The original was not modified.` });

    const validated = validateEdits(temp, repair);
    for (const { target, content, edits } of validated) writeEdits(target, content, edits);
    checks.push({ name: 'patch-application', status: 'pass', detail: `${repair.edits.length} edit(s) applied to the isolated copy.` });

    const baseline = store.loadFindings(repair.project_id);
    const target = baseline.find((f) => f.id === repair.finding_id);
    const collected = collectProject(temp, {
      maxFileSizeKb: settings.security?.max_file_size_kb ?? 2048,
      exclusions: settings.exclusions ?? [],
    });
    const response = await runCore({
      root: temp,
      project_id: 'verification',
      options: {
        max_file_size_kb: settings.security?.max_file_size_kb ?? 2048,
        extra_exclusions: settings.exclusions ?? [],
        compute_hashes: false,
        workers: 0,
      },
      files: collected.files,
      evidence: { sessions: [], logs: [], spans: [], commits: [] },
    });
    checks.push({ name: 'static-rescan', status: 'pass', detail: `Re-scanned the patched copy: ${response.files.length} files, ${response.findings.length} findings.` });

    let stillPresent = false;
    if (target) {
      const editedLines = new Set(repair.edits.filter((e) => e.file === target.file_path).map((e) => Number(e.line)));
      stillPresent = response.findings.some((f) => {
        if (f.rule_id !== target.rule_id || toPosix(f.file_path) !== toPosix(target.file_path)) return false;
        const line = Number(f.line);
        return [...editedLines].some((l) => Math.abs(line - l) <= 1);
      });
    }
    checks.push({
      name: 'target-finding',
      status: stillPresent ? 'fail' : 'pass',
      detail: stillPresent ? 'The target finding is still reported after the patch.' : 'The target finding is no longer reported after the patch.',
    });

    const baselineKeys = new Set(baseline.map((f) => `${f.rule_id}\0${toPosix(f.file_path)}\0${Number(f.line)}`));
    const newFindings = response.findings.filter((f) => !baselineKeys.has(`${f.rule_id}\0${toPosix(f.file_path)}\0${Number(f.line)}`));
    const introducedHigh = newFindings.filter((f) => severityRank(f.severity) <= 1);
    const syntaxFindings = response.findings.filter((f) => f.category === 'syntax');
    checks.push({
      name: 'regressions',
      status: introducedHigh.length || syntaxFindings.length ? 'fail' : 'pass',
      detail: `${newFindings.length} new finding(s), ${introducedHigh.length} high/critical, ${syntaxFindings.length} syntax.`,
    });

    let testExit = null;
    if (options.runTests) {
      const command = String(project.settings?.test_command || '').trim();
      const allowHost = settings.security?.allow_host_execution === true || project.settings?.allow_host_execution === true;
      if (!command) {
        checks.push({ name: 'test-command', status: 'skip', detail: 'No test command is configured for this project.' });
      } else if (!allowHost) {
        checks.push({ name: 'test-command', status: 'skip', detail: 'Host execution is disabled in Settings. The test command was not run.' });
        notes.push('Enable "Allow host execution" explicitly to run project tests during verification.');
      } else {
        const { runCommandInDir } = await import('./run.mjs');
        const timeoutSecs = Number(project.settings?.timeout_secs || settings.security?.default_timeout_secs || 120);
        const session = await runCommandInDir(command, temp, { timeoutSecs, isolation: 'unsandboxed-temp-copy' });
        testExit = session.exit_code;
        checks.push({
          name: 'test-command',
          status: session.status === 'passed' ? 'pass' : 'fail',
          detail: `$ ${command} exited ${session.exit_code ?? 'n/a'} in ${session.duration_ms} ms (${session.isolation}).`,
        });
      }
    }

    if (stillPresent) status = 'failed';
    else if (introducedHigh.length || syntaxFindings.length) status = 'partially_verified';
    else if (testExit !== null && testExit !== 0) status = 'failed';
    else status = 'verified';

    const verification = {
      id: rtId([repair.id, 'verification', String(Date.now())]),
      status,
      checks,
      notes: [
        'Verification runs against an isolated copy under the system temporary directory.',
        'The original project tree is never patched by verification.',
        ...notes,
      ],
      baseline_exit: null,
      patched_exit: testExit,
      baseline_output: '',
      patched_output: '',
      duration_ms: Date.now() - started,
      isolation: 'temporary-copy',
      created_at: nowIso(),
    };
    repair.verification = verification;
    repair.status = {
      verified: 'tested_verified',
      partially_verified: 'tested_partial',
      failed: 'test_failed',
      not_testable: 'not_testable',
    }[status];
    store.saveRepair(repair);
    store.audit('repair.verified', `${repair.title}: ${status}`, repair.project_id);
    return { repair: store.getRepair(repair.id), verification };
  } catch (error) {
    const verification = {
      id: rtId([repair.id, 'verification', String(Date.now())]),
      status: 'not_testable',
      checks: [...checks, { name: 'verification', status: 'fail', detail: error.message }],
      notes: ['Verification could not complete. The original project was not modified.', ...notes],
      baseline_exit: null,
      patched_exit: null,
      baseline_output: '',
      patched_output: '',
      duration_ms: Date.now() - started,
      isolation: 'temporary-copy',
      created_at: nowIso(),
    };
    repair.verification = verification;
    repair.status = 'not_testable';
    store.saveRepair(repair);
    store.audit('repair.verification_failed', `${repair.title}: ${error.message}`, repair.project_id);
    return { repair: store.getRepair(repair.id), verification, error: error.message };
  } finally {
    if (temp) fs.rmSync(temp, { recursive: true, force: true });
  }
}
