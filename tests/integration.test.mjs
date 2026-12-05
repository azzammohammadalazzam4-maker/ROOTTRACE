// End-to-end pipeline test against the real analysis core.
//
// This exercises the whole deterministic path a user takes — scan, inspect,
// propose a repair, verify it on an isolated copy, apply it with an explicit
// confirmation, roll back, and produce reports — using the actual Rust/WASM
// engine rather than a stub. It is the guard that keeps "the app works" honest.

import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import { Store } from '../server/db.mjs';
import { performScan } from '../server/scan.mjs';
import { proposeRepair, verifyRepair, applyRepair, rollbackRepair } from '../server/repairs.mjs';
import { generateReport } from '../server/reports.mjs';
import { securityAudit } from '../server/security.mjs';

const FIXTURE = path.resolve('tests/fixtures/sample-app');

function sandbox() {
  const data = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-e2e-data-'));
  const project = fs.mkdtempSync(path.join(os.tmpdir(), 'rt-e2e-proj-'));
  fs.cpSync(FIXTURE, project, { recursive: true });
  return { data, project };
}

function cleanup(...dirs) {
  for (const dir of dirs) fs.rmSync(dir, { recursive: true, force: true });
}

test('scan, repair, rollback and report work end to end', async (t) => {
  const { data, project } = sandbox();
  const store = new Store(path.join(data, 'roottrace.db'));
  t.after(() => {
    try { store.close(); } catch {}
    cleanup(data, project);
  });

  await t.test('scan produces files, findings, graph and health', () => {
    return (async () => {
      const result = await performScan(store, { root: project, settings: store.getSettings() });
      const files = store.loadFiles(result.project.id);
      assert.ok(files.length >= 4, `expected at least 4 files, got ${files.length}`);
      assert.ok(result.reviewed_files >= 4, `expected at least 4 reviewed files, got ${result.reviewed_files}`);
      assert.ok(result.findings >= 3, `expected findings, got ${result.findings}`);

      const graph = store.loadGraph(result.project.id);
      assert.ok(graph.nodes.length > 0, 'dependency graph should have nodes');
      assert.ok(graph.edges.length > 0, 'dependency graph should have edges');

      const health = result.project.health ?? result.health;
      assert.ok(health, 'scan should record a health summary');
      const score = Number(health.score);
      assert.ok(score >= 0 && score <= 100, `health score out of range: ${score}`);
    })();
  });

  await t.test('repair is proposed, verified, applied and rolled back', async () => {
    const projectRow = store.listProjects().find((p) => path.resolve(p.path) === path.resolve(project));
    assert.ok(projectRow, 'scanned project should be listed');

    const findings = store.loadFindings(projectRow.id);
    const debuggerFinding = findings.find((f) => f.rule_id === 'maintainability.debugger');
    assert.ok(debuggerFinding, 'sample app should contain a debugger statement');

    const target = path.join(project, 'src', 'app.js');
    const original = fs.readFileSync(target, 'utf8');
    assert.match(original, /debugger/, 'fixture should contain a debugger statement');

    const repair = proposeRepair(store, projectRow.id, debuggerFinding.id);
    assert.ok(repair.id, 'proposal should have an id');
    assert.ok(Array.isArray(repair.edits) && repair.edits.length > 0, 'proposal should carry edits');

    // Verification must run on an isolated copy and leave the project untouched.
    const verified = await verifyRepair(store, repair.id);
    assert.equal(verified.verification.status, 'verified');
    assert.equal(fs.readFileSync(target, 'utf8'), original, 'verification must not modify the project');

    // Applying without the explicit confirmation token must be refused.
    assert.throws(
      () => applyRepair(store, repair.id, { confirm: '', dataDir: data }),
      /confirm|APPLY/i,
      'apply must require explicit confirmation',
    );
    assert.equal(fs.readFileSync(target, 'utf8'), original, 'refused apply must not modify the project');

    const applied = applyRepair(store, repair.id, { confirm: 'APPLY', dataDir: data });
    assert.equal(applied.status, 'applied');
    assert.ok(applied.backup_paths.length > 0, 'apply should create a backup');
    assert.doesNotMatch(fs.readFileSync(target, 'utf8'), /debugger/, 'apply should remove the debugger statement');

    const rolledBack = rollbackRepair(store, repair.id);
    assert.equal(rolledBack.status, 'rolled_back');
    assert.equal(fs.readFileSync(target, 'utf8'), original, 'rollback should restore the original file');
  });

  await t.test('reports are written in every advertised format', () => {
    const projectRow = store.listProjects().find((p) => path.resolve(p.path) === path.resolve(project));
    for (const format of ['html', 'markdown', 'json', 'sarif']) {
      const report = generateReport(store, projectRow.id, format, { dataDir: data });
      assert.ok(fs.existsSync(report.path), `${format} report should exist at ${report.path}`);
      assert.ok(fs.statSync(report.path).size > 0, `${format} report should not be empty`);
    }
  });

  await t.test('security audit completes and reports no failures', () => {
    const projectRow = store.listProjects().find((p) => path.resolve(p.path) === path.resolve(project));
    const audit = securityAudit(store, { dataDir: data, projectId: projectRow.id });
    assert.ok(['pass', 'warn'].includes(audit.overall), `unexpected audit verdict: ${audit.overall}`);
    assert.ok(audit.checks.length > 0, 'audit should return checks');

    const failed = audit.checks.filter((c) => c.status === 'fail');
    assert.deepEqual(failed.map((c) => c.name), [], 'no audit check should fail');
  });
});
