import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { Store } from '../server/db.mjs';
import { performScan } from '../server/scan.mjs';

const FIXTURES = path.resolve('tests/fixtures/failures');

const CASES = {
  '01-unresolved-import': 'deps.unresolved-import',
  '02-circular-import': 'deps.circular-import',
  '03-hardcoded-secret': 'security.hardcoded-secret',
  '04-dynamic-eval': 'security.dynamic-eval',
  '05-python-bare-except': 'logic.bare-except',
  '06-debugger-todo': 'maintainability.debugger',
  '07-insecure-http': 'security.insecure-http',
  '08-sql-injection': 'security.sql-injection',
  '09-weak-hash': 'security.weak-hash',
  '10-invalid-config': 'config.invalid-file',
  '11-secret-file': 'security.secret-file',
};

test('known failure fixtures are detected by the real analysis core', async (t) => {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-failures-'));
  const store = new Store(path.join(data, 'roottrace.db'));
  try {
    for (const [name, expected] of Object.entries(CASES)) {
      await t.test(name, async () => {
        const root = path.join(FIXTURES, name);
        assert.ok(fs.existsSync(root), `missing fixture: ${root}`);
        const result = await performScan(store, { root, settings: store.getSettings(), includeGit: false });
        const rules = new Set(store.loadFindings(result.project.id).map((f) => f.rule_id));
        assert.ok(rules.has(expected), `${name}: expected ${expected}, got ${[...rules].join(', ') || 'no findings'}`);
      });
    }

    const secretProject = store.getProjectByPath(path.join(FIXTURES, '11-secret-file'));
    const secretFiles = store.loadFiles(secretProject.id).filter((f) => f.is_secret);
    assert.ok(secretFiles.some((f) => f.path.endsWith('.env')), 'the .env file must be marked as secret');
  } finally {
    store.close();
    fs.rmSync(data, { recursive: true, force: true });
  }
});
