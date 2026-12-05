import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { validateAi, redactText, normalizeAiSettings } from '../server/ai.mjs';
import { publicSettings } from '../server/util.mjs';
import { Store } from '../server/db.mjs';

test('AI is disabled by default and stays deterministic', () => {
  const v = validateAi({});
  assert.equal(v.ok, false);
  assert.equal(v.status, 'disabled');
  assert.equal(v.settings.enabled, false);
});

test('remote endpoints require explicit consent', () => {
  const v = validateAi({ enabled: true, base_url: 'https://api.example.com/v1' });
  assert.equal(v.ok, false);
  assert.equal(v.status, 'blocked');
  assert.equal(v.remote, true);
});

test('remote endpoints require a user-supplied key', () => {
  const v = validateAi({ enabled: true, base_url: 'https://api.example.com/v1', allow_remote: true });
  assert.equal(v.ok, false);
  assert.equal(v.status, 'missing_key');
  const ready = validateAi({ enabled: true, base_url: 'https://api.example.com/v1', allow_remote: true, api_key: 'sk-user-key-123' });
  assert.equal(ready.ok, true);
  assert.equal(ready.remote, true);
});

test('loopback OpenAI-compatible endpoint needs no key', () => {
  const v = validateAi({ enabled: true, provider: 'openai-compatible', base_url: 'http://127.0.0.1:8080/v1' });
  assert.equal(v.ok, true);
  assert.equal(v.remote, false);
  assert.equal(v.settings.provider, 'openai-compatible');
});

test('credentials embedded in the URL are rejected', () => {
  const v = validateAi({ enabled: true, base_url: 'https://user:pass@api.example.com/v1', allow_remote: true, api_key: 'sk-user-key-123' });
  assert.equal(v.ok, false);
  assert.equal(v.status, 'invalid_url');
});

test('normalize clamps invalid values and preserves the key', () => {
  const s = normalizeAiSettings({ provider: 'unknown', timeout_secs: -5, api_key: 'sk-abc' });
  assert.equal(s.provider, 'ollama');
  assert.equal(s.timeout_secs, 5);
  assert.equal(s.api_key, 'sk-abc');
});

test('redactText removes the key, bearer tokens and credential assignments', () => {
  const out = redactText('api_key: sk-super-secret-123\nAuthorization: Bearer abcdefghijklmnop\npassword = hunter2', 'sk-super-secret-123');
  assert.ok(!out.includes('sk-super-secret-123'));
  assert.ok(!out.includes('abcdefghijklmnop'));
  assert.ok(!out.includes('hunter2'));
  assert.ok(out.includes('[REDACTED]'));
});

test('publicSettings redacts the key and reports whether one is set', () => {
  const out = publicSettings({ ai: { enabled: true, api_key: 'sk-super-secret-123', model: 'm' } });
  assert.equal(out.ai.api_key, '');
  assert.equal(out.ai.key_set, true);
  assert.equal(out.ai.model, 'm');
});

test('settings persist the key locally and merge legacy defaults', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-ai-test-'));
  const store = new Store(path.join(dir, 'roottrace.db'));
  try {
    const before = store.getSettings();
    assert.equal(before.ai.enabled, false);
    assert.equal(before.ai.provider, 'ollama');
    assert.equal(before.ai.api_key, '');

    store.setSettings({ ...before, ai: { ...before.ai, enabled: true, provider: 'openai-compatible', api_key: 'sk-stored-key-999', allow_remote: true } });
    const after = store.getSettings();
    assert.equal(after.ai.api_key, 'sk-stored-key-999');
    assert.equal(after.ai.provider, 'openai-compatible');
    assert.equal(publicSettings(after).ai.api_key, '');

    store.setSettings({ ai: { enabled: false }, security: {} });
    const migrated = store.getSettings();
    assert.equal(migrated.ai.provider, 'ollama');
    assert.equal(migrated.ai.api_key, '');
    assert.equal(migrated.security.allow_host_execution, false);
  } finally {
    store.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
