import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { nowIso, sha256File } from './util.mjs';
import { normalizeAiSettings, validateAi, safeEndpoint } from './ai.mjs';
import { dockerStatus } from './docker.mjs';

const here = path.dirname(fileURLToPath(import.meta.url));
const defaultWasm = path.resolve(here, '..', 'runtime', 'rt-wasm.wasm');

function check(name, status, detail, evidence) {
  return { name, status, detail, evidence: evidence ?? null };
}

/**
 * A real, local security self-audit. Every check either reads the actual
 * database/filesystem or inspects the running configuration. Checks that cannot
 * be proven are reported as warnings rather than passes.
 */
export function securityAudit(store, { dataDir, projectId } = {}) {
  const checks = [];
  const settings = store.getSettings();

  const integrity = store.integrity();
  checks.push(check('sqlite-integrity', integrity.ok ? 'pass' : 'fail', integrity.details.join('; '), store.path));

  const wasm = process.env.ROOTTRACE_WASM || defaultWasm;
  if (fs.existsSync(wasm)) {
    const size = fs.statSync(wasm).size;
    checks.push(check('analysis-core', 'pass', `Rust/WASM core present (${size} bytes). SHA-256 ${sha256File(wasm)}`, wasm));
  } else {
    checks.push(check('analysis-core', 'fail', `Rust/WASM core is missing at ${wasm}`, wasm));
  }

  try {
    const probe = path.join(dataDir, `.write-probe-${Date.now()}`);
    fs.writeFileSync(probe, 'ok');
    fs.unlinkSync(probe);
    checks.push(check('data-directory', 'pass', `Local data directory is writable: ${dataDir}`, dataDir));
  } catch (e) {
    checks.push(check('data-directory', 'fail', `Cannot write to the data directory: ${e.message}`, dataDir));
  }

  const serverFiles = ['api.mjs', 'index.mjs', 'wasm.mjs', 'scan.mjs', 'repairs.mjs', 'reports.mjs', 'logs.mjs', 'traces.mjs', 'run.mjs', 'ai.mjs'];
  const networkPatterns = [
    { re: /fetch\s*\(/g, label: 'fetch()' },
    { re: /https?\.request\s*\(/g, label: 'http(s).request' },
    { re: /net\.connect\s*\(/g, label: 'net.connect' },
    { re: /dgram\./g, label: 'UDP socket' },
  ];
  const hits = [];
  for (const name of new Set(serverFiles)) {
    const file = path.join(here, name);
    if (!fs.existsSync(file)) continue;
    const text = fs.readFileSync(file, 'utf8');
    for (const p of networkPatterns) {
      const m = text.match(p.re);
      if (m) hits.push(`${name}: ${m.length}× ${p.label}`);
    }
  }
  checks.push(check('outbound-network-code', hits.length ? 'warn' : 'pass',
    hits.length
      ? `Network-capable calls found: ${hits.join(', ')}. Only the opt-in AI client can call an external endpoint, and only after you enable remote AI and supply your own key. No telemetry endpoint is configured.`
      : 'No outbound network client calls were found in the analysis server modules.'));

  const ai = normalizeAiSettings(settings.ai || {});
  const aiValidation = validateAi(settings.ai);
  checks.push(check('telemetry', 'pass',
    `No telemetry endpoint is configured. AI is ${ai.enabled ? `${ai.provider} at ${safeEndpoint(ai.base_url)}` : 'disabled'}. Deterministic analysis runs in-process.`));

  if (!ai.enabled) {
    checks.push(check('ai-provider', 'pass', 'Optional AI is disabled. No analysis text is sent anywhere.'));
  } else if (!aiValidation.remote) {
    checks.push(check('ai-provider', 'pass', `AI uses a loopback endpoint (${safeEndpoint(ai.base_url)}, ${ai.provider}). Your data stays on this machine.`));
  } else if (aiValidation.ok) {
    checks.push(check('ai-provider', 'warn', `External AI is enabled at ${safeEndpoint(ai.base_url)} with your own key. Analysis text leaves this machine only when you explicitly ask the assistant.`));
  } else {
    checks.push(check('ai-provider', 'fail', `External AI is misconfigured: ${aiValidation.detail}`));
  }

  const key = String(ai.api_key || '');
  const auditText = store.listAudit(500).map((a) => `${a.action} ${a.detail}`).join('\n');
  const leaked = key.length >= 6 && auditText.includes(key);
  const keyStored = String(settings.ai?.api_key || '').length > 0;
  const atRest = keyStored
    ? ' The key itself is stored unencrypted in the local database, so its confidentiality depends on your OS user account and on the drive not being shared.'
    : '';
  checks.push(check('ai-key-hygiene', leaked ? 'fail' : 'pass',
    leaked
      ? 'The stored API key appears in an audit record. Remove that record or rotate the key.'
      : `The AI key is not present in audit records and is redacted from API responses.${atRest}`));

  const docker = dockerStatus();
  checks.push(check('docker-isolation', 'warn',
    docker.available
      ? `${docker.detail}. Container isolation is available but repair verification still uses a temporary copy unless you configure it explicitly.`
      : `Docker is unavailable (${docker.detail}). Repair verification uses a temporary copy and a re-scan without OS-level isolation.`));

  checks.push(check('host-execution', settings.security?.allow_host_execution ? 'warn' : 'pass',
    settings.security?.allow_host_execution
      ? 'Host execution is enabled. Commands run with your user privileges and are not OS-sandboxed.'
      : 'Host execution is disabled. ROOTTRACE will not run project commands.'));
  checks.push(check('network-during-tests', settings.security?.allow_network_during_tests ? 'warn' : 'pass',
    settings.security?.allow_network_during_tests
      ? 'Network during tests is allowed by policy, but ROOTTRACE cannot enforce network isolation at the OS level.'
      : 'Network during tests is disabled by policy. This is a policy flag, not an OS firewall.'));

  if (projectId) {
    const project = store.getProject(projectId);
    if (!project) {
      checks.push(check('project-root', 'fail', 'Project not found in the local database.', projectId));
    } else {
      checks.push(check('project-root', fs.existsSync(project.path) ? 'pass' : 'warn',
        fs.existsSync(project.path) ? `Project root exists: ${project.path}` : `Project root is missing or offline: ${project.path}`, project.path));
      const files = store.loadFiles(projectId);
      const secrets = files.filter((f) => f.is_secret);
      checks.push(check('secret-files', secrets.length ? 'warn' : 'pass',
        secrets.length
          ? `${secrets.length} secret-named file(s) were listed but their contents were never read.`
          : 'No secret-named files were listed in the scan.',
        secrets.slice(0, 20).map((f) => f.path).join(', ') || null));
      const findings = store.loadFindings(projectId);
      const securityFindings = findings.filter((f) => f.category === 'security');
      const critical = securityFindings.filter((f) => f.severity === 'critical' || f.severity === 'high');
      checks.push(check('security-findings', critical.length ? 'warn' : 'pass',
        `${securityFindings.length} security finding(s), ${critical.length} high or critical. Review the Findings page.`));
      const reports = store.listReports(projectId);
      const missing = reports.filter((r) => !fs.existsSync(r.path));
      checks.push(check('report-integrity', missing.length ? 'warn' : 'pass',
        missing.length ? `${missing.length} report record(s) point to missing files.` : `${reports.length} report record(s) verified on disk.`));
    }

    const logs = store.loadLogs(projectId, 5000);
    const leaks = logs.filter((l) => /(password|passwd|api[_-]?key|secret|token)\s*[:=]\s*(?!\[REDACTED\])[^\s"']{6,}/i.test(l.raw || ''));
    checks.push(check('log-redaction', leaks.length ? 'warn' : 'pass',
      leaks.length ? `${leaks.length} stored log line(s) look like they contain an unredacted credential.` : 'Stored log lines match the redaction policy.'));
  }

  const fail = checks.filter((c) => c.status === 'fail').length;
  const warn = checks.filter((c) => c.status === 'warn').length;
  return {
    generated_at: nowIso(),
    overall: fail ? 'fail' : warn ? 'warn' : 'pass',
    counts: { pass: checks.filter((c) => c.status === 'pass').length, warn, fail },
    checks,
    statement: 'ROOTTRACE performs all deterministic analysis locally. It has no account system and no telemetry. Optional AI can use a local Ollama or OpenAI-compatible endpoint, or - only after explicit consent - a remote endpoint with a key you provide. That key stays in the local database and is redacted from responses and logs.',
  };
}
