// HTTP API test.
//
// The UI is only as trustworthy as the JSON it talks to, so this boots the real
// server on an ephemeral port and drives it over HTTP exactly like the browser
// does. It also pins down the two behaviours that are easy to regress: settings
// must accept dotted keys, and the AI key must never come back out of the API.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { createServer } from '../server/index.mjs';

const FIXTURE = path.resolve('tests/fixtures/sample-app');

test('HTTP API serves the full workflow', async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-api-'));
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-api-proj-'));
  fs.cpSync(FIXTURE, project, { recursive: true });

  const app = await createServer({ dataDir, port: 0, host: '127.0.0.1' });
  const base = app.url;

  t.after(async () => {
    await app.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
    fs.rmSync(project, { recursive: true, force: true });
  });

  const call = async (method, route, body) => {
    const response = await fetch(`${base}${route}`, {
      method,
      headers: body === undefined ? undefined : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    const text = await response.text();
    let json = null;
    try { json = JSON.parse(text); } catch { /* non-JSON bodies are fine for static files */ }
    return { status: response.status, json, text };
  };

  await t.test('health and meta describe the build', async () => {
    const health = await call('GET', '/api/health');
    assert.equal(health.status, 200);
    assert.equal(health.json.ok, true);
    assert.equal(health.json.app, 'ROOTTRACE');

    const meta = await call('GET', '/api/meta');
    assert.equal(meta.status, 200);
    assert.deepEqual(meta.json.report_formats, ['html', 'markdown', 'json', 'sarif']);
    assert.equal(meta.json.settings.ui_mode, 'simple', 'first run should default to the simple UI');
    assert.equal(meta.json.settings.ai.api_key, '', 'meta must not expose the stored key');
  });

  let projectId;

  await t.test('adding a project scans it', async () => {
    const added = await call('POST', '/api/projects', { path: project, name: 'api-fixture' });
    assert.equal(added.status, 200);
    assert.equal(added.json.scanned, true);
    projectId = added.json.project.id;
    assert.ok(projectId, 'a project id should be returned');
    assert.ok(added.json.findings > 0, 'scan should report findings');
  });

  await t.test('project views are populated', async () => {
    const detail = await call('GET', `/api/projects/${projectId}`);
    assert.equal(detail.status, 200);
    assert.ok(detail.json.counts.files > 0);
    assert.ok(detail.json.counts.findings > 0);
    assert.ok(detail.json.counts.nodes > 0);

    const findings = await call('GET', `/api/projects/${projectId}/findings`);
    assert.equal(findings.status, 200);
    assert.ok(findings.json.findings.length > 0);

    const graph = await call('GET', `/api/projects/${projectId}/graph`);
    assert.equal(graph.status, 200);
    assert.ok(graph.json.nodes.length > 0);
    assert.ok(graph.json.edges.length > 0);

    const rcca = await call('GET', `/api/projects/${projectId}/rcca`);
    assert.equal(rcca.status, 200);
    assert.ok(Array.isArray(rcca.json.rcca.hypotheses));
  });

  await t.test('dotted settings keys persist', async () => {
    const saved = await call('PUT', '/api/settings', { ui_mode: 'advanced', 'security.allow_host_execution': false });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.settings.ui_mode, 'advanced');
    assert.equal(saved.json.settings.security.allow_host_execution, false);

    const reread = await call('GET', '/api/settings');
    assert.equal(reread.json.settings.ui_mode, 'advanced', 'ui_mode must survive a round trip');
  });

  await t.test('the AI key is stored but never returned', async () => {
    const secret = 'sk-test-should-never-leak-1234567890';
    const saved = await call('PUT', '/api/settings', {
      'ai.provider': 'openai-compatible',
      'ai.api_key': secret,
      'ai.base_url': 'https://api.example.test/v1',
      'ai.model': 'gpt-test',
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.settings.ai.api_key, '', 'PUT response must redact the key');
    assert.equal(saved.json.settings.ai.key_set, true, 'PUT response should flag that a key is stored');
    assert.ok(!saved.text.includes(secret), 'the raw key must not appear anywhere in the response body');

    const settings = await call('GET', '/api/settings');
    assert.ok(!settings.text.includes(secret), 'GET /api/settings must not leak the key');

    const status = await call('GET', '/api/ai/status');
    assert.equal(status.status, 200);
    assert.equal(status.json.key_set, true);
    assert.equal(status.json.remote, true, 'a non-loopback endpoint is recognised as remote');
    assert.equal(status.json.remote_allowed, false, 'remote access must stay off until explicitly enabled');
    assert.equal(status.json.ready, false, 'remote AI without consent must not be ready');
    assert.ok(!status.text.includes(secret), 'GET /api/ai/status must not leak the key');

    // Audit records are part of the API surface, so they are a leak vector too.
    const audit = await call('GET', '/api/security');
    assert.equal(audit.status, 200);
    assert.ok(!audit.text.includes(secret), 'the security audit must not echo the key');
    const hygiene = audit.json.checks.find((c) => c.name === 'ai-key-hygiene');
    assert.equal(hygiene.status, 'pass');

    // Once the user opts in to a remote endpoint, the same settings become ready.
    const enabled = await call('PUT', '/api/settings', { 'ai.enabled': true, 'ai.allow_remote': true });
    assert.equal(enabled.json.settings.ai.enabled, true);
    const ready = await call('GET', '/api/ai/status');
    assert.equal(ready.json.remote_allowed, true);
    assert.equal(ready.json.ready, true, 'opt-in remote AI with a stored key should be ready');
    assert.equal(ready.json.status, 'ready');
    assert.ok(!ready.text.includes(secret), 'the key must still be redacted when AI is enabled');

    // Leave the server in a safe state for the checks that follow.
    await call('PUT', '/api/settings', {
      'ai.enabled': false,
      'ai.allow_remote': false,
      'ai.api_key': '',
      'ai.base_url': 'http://127.0.0.1:11434',
    });
    const cleared = await call('GET', '/api/ai/status');
    assert.equal(cleared.json.key_set, false, 'the key should be clearable');
    assert.equal(cleared.json.remote, false, 'the endpoint should be back to loopback');
  });

  await t.test('a provider preset can be applied in one request', async () => {
    // This is exactly what the Settings preset dropdown sends: one nested
    // `ai` object carrying endpoint, model and the remote-consent flag.
    const saved = await call('PUT', '/api/settings', {
      ai: {
        enabled: true,
        provider: 'openai-compatible',
        base_url: 'https://api.example.test/v1',
        model: 'preset-model',
        allow_remote: true,
        api_key: 'sk-preset-0000000000000000',
      },
    });
    assert.equal(saved.status, 200);
    assert.equal(saved.json.settings.ai.base_url, 'https://api.example.test/v1');
    assert.equal(saved.json.settings.ai.model, 'preset-model');
    assert.equal(saved.json.settings.ai.allow_remote, true);
    assert.equal(saved.json.settings.ai.key_set, true);

    const status = await call('GET', '/api/ai/status');
    assert.equal(status.json.remote, true);
    assert.equal(status.json.ready, true, 'preset + key + consent must be ready to use');

    await call('PUT', '/api/settings', { ai: { enabled: false, allow_remote: false, api_key: '', base_url: 'http://127.0.0.1:11434' } });
  });

  await t.test('reports are generated and downloadable', async () => {
    const created = await call('POST', `/api/projects/${projectId}/reports`, { format: 'html' });
    assert.equal(created.status, 200);
    assert.equal(created.json.reports.length, 1);
    const reportId = created.json.reports[0].id;

    const file = await fetch(`${base}/api/reports/${reportId}/file`);
    assert.equal(file.status, 200);
    const html = await file.text();
    assert.match(html, /ROOTTRACE/i);
    assert.ok(html.length > 500, 'report body should have content');
  });

  await t.test('unknown routes and bad input fail cleanly', async () => {
    const missing = await call('GET', '/api/does-not-exist');
    assert.equal(missing.status, 404);
    assert.ok(missing.json.error);

    const noPath = await call('POST', '/api/projects', {});
    assert.equal(noPath.status, 400);
    assert.match(noPath.json.error, /path is required/);

    const badProject = await call('GET', '/api/projects/not-a-real-id/findings');
    assert.equal(badProject.status, 404);
  });

  await t.test('the single-page app is served', async () => {
    const index = await fetch(`${base}/`);
    assert.equal(index.status, 200);
    const html = await index.text();
    assert.match(html, /<div id="root">/);
  });
});
