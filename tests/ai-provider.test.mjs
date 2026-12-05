// Proves the AI provider path actually works over HTTP, not just that the
// policy checks return the right strings.
//
// A local mock speaks both dialects (Ollama and OpenAI-compatible) and enforces
// the same `Authorization: Bearer <key>` rule a real provider does. That lets us
// assert the happy path, the wrong-key path, the unreachable-endpoint path and
// the timeout path without a network connection or a paid key.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';

import { Store } from '../server/db.mjs';
import { testAi, aiSuggest, redactText } from '../server/ai.mjs';

const GOOD_KEY = 'sk-mock-valid-key-abcdefghijklmnop';
const REPLY = 'Likely cause: an unhandled rejection.\nEvidence: src/app.js:12.\nVerify: run the test suite.\nFix: add a catch handler.';

/** Minimal provider double: /v1/models, /v1/chat/completions, /api/tags, /api/generate. */
function mockProvider({ hang = false } = {}) {
  const state = { requests: [] };
  const server = http.createServer((req, res) => {
    let body = '';
    req.on('data', (chunk) => { body += chunk; });
    req.on('end', () => {
      state.requests.push({ url: req.url, auth: req.headers.authorization || '', body });

      if (hang) return; // never respond, so the client has to time out

      const send = (code, payload) => {
        res.writeHead(code, { 'content-type': 'application/json' });
        res.end(JSON.stringify(payload));
      };

      // Loopback providers still get a key here, to prove the header is sent.
      if (req.headers.authorization !== `Bearer ${GOOD_KEY}`) {
        return send(401, { error: { message: 'Incorrect API key provided.' } });
      }

      if (req.url === '/v1/models') return send(200, { data: [{ id: 'mock-model' }, { id: 'mock-model-mini' }] });
      if (req.url === '/api/tags') return send(200, { models: [{ name: 'mock-model:latest' }] });
      if (req.url === '/v1/chat/completions') return send(200, { choices: [{ message: { content: REPLY } }] });
      if (req.url === '/api/generate') return send(200, { response: REPLY });
      return send(404, { error: { message: 'not found' } });
    });
  });

  return new Promise((resolve) => {
    server.listen(0, '127.0.0.1', () => {
      const { port } = server.address();
      resolve({
        port,
        state,
        url: `http://127.0.0.1:${port}`,
        close: () => new Promise((done) => server.close(done)),
      });
    });
  });
}

function storeWith(dataDir, ai) {
  const store = new Store(path.join(dataDir, 'roottrace.db'));
  store.setSettings({
    ...store.getSettings(),
    ai: {
      enabled: true,
      provider: 'openai-compatible',
      base_url: 'http://127.0.0.1:1/v1',
      model: 'mock-model',
      api_key: '',
      allow_remote: false,
      timeout_secs: 10,
      ...ai,
    },
  });
  return store;
}

test('AI provider works against a real HTTP endpoint', async (t) => {
  const provider = await mockProvider();
  t.after(() => provider.close());

  // Each subtest gets its own database so a slow close can never leave the
  // previous one's file locked during cleanup.
  const fresh = () => {
    const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-ai-provider-'));
    return { dataDir, done: () => fs.rmSync(dataDir, { recursive: true, force: true }) };
  };

  await t.test('a key + endpoint makes the connection test pass', async () => {
    const box = fresh();
    const store = storeWith(box.dataDir, {
      base_url: `${provider.url}/v1`,
      api_key: GOOD_KEY,
      provider: 'openai-compatible',
    });
    t.after(() => { store.close(); box.done(); });

    const result = await testAi(store);
    assert.equal(result.ok, true, `expected a successful connection, got ${result.status}: ${result.detail}`);
    assert.equal(result.status, 'connected');
    assert.deepEqual(result.models, ['mock-model', 'mock-model-mini']);
    assert.equal(result.remote, false, 'a loopback endpoint is not remote');

    const sent = provider.state.requests.at(-1);
    assert.equal(sent.auth, `Bearer ${GOOD_KEY}`, 'the user key must be sent as a bearer token');
    assert.equal(sent.url, '/v1/models');
  });

  await t.test('asking for a suggestion returns model text', async () => {
    const box = fresh();
    const store = storeWith(box.dataDir, {
      base_url: `${provider.url}/v1`,
      api_key: GOOD_KEY,
      provider: 'openai-compatible',
    });
    t.after(() => { store.close(); box.done(); });

    const result = await aiSuggest(store, {
      rule_id: 'runtime.unhandled-rejection',
      file: 'src/app.js',
      line: 12,
      excerpt: 'await save();',
    });
    assert.equal(result.ok, true);
    assert.equal(result.text, REPLY);
    assert.equal(result.model, 'mock-model');
    assert.equal(result.provider, 'openai-compatible');
    assert.ok(result.duration_ms >= 0);
    assert.match(result.note, /never as verified evidence/);

    const sent = JSON.parse(provider.state.requests.at(-1).body);
    assert.equal(sent.model, 'mock-model');
    assert.equal(sent.messages[0].role, 'system');
    assert.match(sent.messages[1].content, /runtime\.unhandled-rejection/, 'the finding must reach the model');
    assert.equal(sent.temperature, 0.1);
  });

  await t.test('Ollama dialect is spoken correctly', async () => {
    const box = fresh();
    const store = storeWith(box.dataDir, {
      base_url: provider.url,
      api_key: GOOD_KEY,
      provider: 'ollama',
      model: 'mock-model:latest',
    });
    t.after(() => { store.close(); box.done(); });

    const probe = await testAi(store);
    assert.equal(probe.ok, true);
    assert.deepEqual(probe.models, ['mock-model:latest']);

    const result = await aiSuggest(store, { rule_id: 'x' });
    assert.equal(result.text, REPLY);

    const sent = JSON.parse(provider.state.requests.at(-1).body);
    assert.equal(sent.stream, false);
    assert.match(sent.prompt, /code-diagnostics assistant/);
  });

  await t.test('a wrong key fails with a readable error and no key echo', async () => {
    const box = fresh();
    const wrong = 'sk-wrong-key-0000000000000000';
    const store = storeWith(box.dataDir, {
      base_url: `${provider.url}/v1`,
      api_key: wrong,
      provider: 'openai-compatible',
    });
    t.after(() => { store.close(); box.done(); });

    const result = await testAi(store);
    assert.equal(result.ok, false);
    assert.equal(result.status, 'error');
    assert.match(result.detail, /401/);
    assert.ok(!result.detail.includes(wrong), 'the failing key must not be echoed back');

    await assert.rejects(
      () => aiSuggest(store, { rule_id: 'x' }),
      (error) => {
        assert.equal(error.status, 502);
        assert.ok(!error.message.includes(wrong), 'the failing key must not appear in the error');
        return true;
      },
    );
  });

  await t.test('an unreachable endpoint fails without crashing', async () => {
    const box = fresh();
    const store = storeWith(box.dataDir, {
      base_url: 'http://127.0.0.1:1/v1',
      api_key: GOOD_KEY,
      provider: 'openai-compatible',
    });
    t.after(() => { store.close(); box.done(); });

    const result = await testAi(store);
    assert.equal(result.ok, false);
    assert.equal(result.status, 'error');
    assert.ok(result.detail.length > 0);
  });
});

test('a slow endpoint times out instead of hanging forever', async (t) => {
  const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-ai-timeout-'));
  const provider = await mockProvider({ hang: true });
  const store = storeWith(dataDir, {
    base_url: `${provider.url}/v1`,
    api_key: GOOD_KEY,
    provider: 'openai-compatible',
    timeout_secs: 5,
  });
  t.after(async () => {
    store.close();
    await provider.close();
    fs.rmSync(dataDir, { recursive: true, force: true });
  });

  const started = Date.now();
  const result = await testAi(store);
  const elapsed = Date.now() - started;

  assert.equal(result.ok, false);
  assert.match(result.detail, /timed out after 5s/);
  assert.ok(elapsed < 15000, `should abort near the timeout, took ${elapsed}ms`);
});

test('redaction removes keys from anything a model or log could contain', () => {
  const key = GOOD_KEY;
  assert.equal(redactText(`your key is ${key} ok`, key), 'your key is [REDACTED] ok');
  assert.equal(redactText('Authorization: Bearer abcdef123456xyz'), 'Authorization: Bearer [REDACTED]');
  assert.equal(redactText('api_key=supersecretvalue'), 'api_key: [REDACTED]');
  assert.equal(redactText('token: "abc123def"'), 'token: [REDACTED]');
  assert.equal(redactText('no secrets here', key), 'no secrets here');
});
