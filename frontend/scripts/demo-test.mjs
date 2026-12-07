// Self-test for the in-browser demo engine (the simulated backend behind the live demo).
// Bundles src/demo/engine.js with Vite (so the JSON imports work) and drives it like the UI does.
//   npm run test:demo

import assert from 'node:assert/strict';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { build } from 'vite';

const root = resolve(import.meta.dirname, '..');
const out = mkdtempSync(join(tmpdir(), 'aegis-demo-'));

await build({
  root,
  configFile: false,
  logLevel: 'silent',
  build: { ssr: 'src/demo/engine.js', outDir: out, emptyOutDir: true, minify: false, rollupOptions: { output: { entryFileNames: 'engine.mjs', format: 'esm' } } },
});
const { handle, resetDemo } = await import(pathToFileURL(join(out, 'engine.mjs')).href);

let passed = 0;
async function test(name, fn) {
  resetDemo();
  try {
    await fn();
    passed += 1;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    console.error(`  ✗ ${name}\n    ${e.stack || e}`);
    process.exitCode = 1;
  }
}
const call = (m, p, b) => handle(m, p, b);
const fails = async (promise, status, text) => {
  try {
    await promise;
  } catch (e) {
    assert.equal(e.status, status, `expected HTTP ${status}, got ${e.status}: ${e.message}`);
    if (text) assert.match(e.message, new RegExp(text));
    return e;
  }
  assert.fail(`expected HTTP ${status} but the call succeeded`);
};
const open = async () => call('GET', '/alerts?status=open&limit=200');

console.log('Demo engine');

await test('starts signed in and exposes the backend-shaped basics', async () => {
  assert.equal((await call('GET', '/auth/status')).setup_required, false);
  assert.equal((await call('GET', '/auth/me')).role, 'admin');
  assert.equal((await call('GET', '/settings/connection')).mock_mode, true);
  assert.equal((await call('GET', '/templates/s3')).profiles.length, 3);
  assert.ok((await call('GET', '/settings/policy')).Statement.length > 5);
});

await test('sign out blocks the API until you sign in again', async () => {
  await call('POST', '/auth/logout');
  await fails(call('GET', '/s3'), 401);
  await fails(call('POST', '/auth/login', { username: '', password: '' }), 401);
  await call('POST', '/auth/login', { username: 'x', password: 'y' });
  assert.deepEqual(await call('GET', '/s3'), []);
});

await test('guardrails block dangerous choices and pass the defaults', async () => {
  assert.equal((await call('POST', '/s3/preview', { bucket_name: 'cp-a1' })).can_proceed, true);
  assert.equal((await call('POST', '/s3/preview', { bucket_name: 'cp-a1', block_public_access: false })).can_proceed, false);
  assert.equal((await call('POST', '/ec2/preview', { instance_name: 'cp-x', ssh_allowed_cidrs: ['0.0.0.0/0'] })).can_proceed, false);
  assert.equal((await call('POST', '/ec2/preview', { instance_name: 'cp-x', ssh_allowed_cidrs: ['10.0.0.0/4'] })).can_proceed, false);
  assert.equal((await call('POST', '/iam/preview', { role_name: 'cp-r', allowed_actions: ['iam:Create*'], allowed_resources: ['arn:aws:iam::1:role/x'] })).can_proceed, false);
  assert.equal((await call('POST', '/iam/preview', { role_name: 'cp-r', allowed_actions: ['*'] })).can_proceed, false);
  const e = await fails(call('POST', '/s3/create', { bucket_name: 'cp-a1', enforce_https: false }), 400);
  assert.match(e.detail.errors.join(' '), /HTTPS/);
  await fails(call('POST', '/s3/preview', { bucket_name: 'Bad_Name' }), 422);
});

await test('previews show the policies and a security score', async () => {
  const iam = await call('POST', '/iam/preview', { role_name: 'cp-r', trust_type: 'account_users' });
  assert.equal(iam.merged_config.trust_policy.Statement[0].Condition.Bool['aws:MultiFactorAuthPresent'], 'true');
  assert.ok(iam.merged_config.boundary_policy && iam.policy_document.Statement.length === 2);
  const strict = await call('POST', '/s3/preview', { bucket_name: 'cp-a1', deny_unencrypted_uploads: true });
  const base = await call('POST', '/s3/preview', { bucket_name: 'cp-a1' });
  assert.equal(strict.merged_config.security_score.enabled, base.merged_config.security_score.enabled + 1);
});

await test('provisions S3, EC2 and IAM; duplicates are refused; delete works', async () => {
  const b = await call('POST', '/s3/create', { bucket_name: 'cp-data', owner: 'team' });
  const i = await call('POST', '/ec2/create', { instance_name: 'cp-node', owner: 'team' });
  const r = await call('POST', '/iam/create', { role_name: 'cp-role', owner: 'team' });
  assert.match(i.instance_id, /^i-[0-9a-f]{17}$/);
  assert.equal((await call('GET', '/s3')).length, 1);
  assert.equal((await call('GET', '/ec2'))[0].instance_name, 'cp-node');
  await fails(call('POST', '/s3/create', { bucket_name: 'cp-data' }), 409, 'already exists');
  await fails(call('POST', '/iam/create', { role_name: 'cp-role' }), 409, 'already exists');
  await fails(call('POST', '/ec2/create', { instance_name: 'cp-node' }), 409, 'already in use');
  await call('DELETE', `/s3/${b.id}`);
  await call('DELETE', `/ec2/${i.id}`);
  await call('DELETE', `/iam/${r.id}`);
  assert.equal((await call('GET', '/s3')).length + (await call('GET', '/ec2')).length + (await call('GET', '/iam')).length, 0);
  assert.ok((await call('GET', '/audit?limit=50')).some((a) => a.action === 'delete'));
});

await test('a healthy account raises no alerts', async () => {
  await call('POST', '/s3/create', { bucket_name: 'cp-data', owner: 't' });
  await call('POST', '/ec2/create', { instance_name: 'cp-node', owner: 't' });
  await call('POST', '/iam/create', { role_name: 'cp-role', owner: 't' });
  const scan = await call('POST', '/monitor/scan');
  assert.deepEqual([scan.checked, scan.problems, scan.new_alerts], [3, 0, 0]);
});

const LAB_IDS = ['s3_public_access_disabled', 's3_versioning_suspended', 'encryption_logging_off', 's3_https_policy_removed', 'sg_open_to_world', 'ec2_imdsv2_disabled', 'ec2_egress_unrestricted', 'iam_wildcard_policy', 'iam_admin_policy_attached', 'iam_boundary_removed'];

for (const id of LAB_IDS) {
  await test(`live fire: ${id} is detected, stays open, and closes only after a verified fix`, async () => {
    const r = await call('POST', `/lab/launch/${id}`);
    assert.equal(r.rule_name, id);
    assert.equal(r.created_victim, true);
    const alert = (await open()).find((a) => a.id === r.alert_id);
    assert.equal(alert.source, 'threat_lab');

    // not closed by scans or acknowledgement while the weakness is still there
    await call('POST', '/monitor/scan');
    await call('PATCH', `/alerts/${alert.id}`, { status: 'acknowledged' });
    await fails(call('POST', `/alerts/${alert.id}/verify`), 409, 'Still vulnerable');
    await fails(call('PATCH', `/alerts/${alert.id}`, { status: 'remediated' }), 422);
    assert.equal((await call('GET', '/alerts?limit=200')).find((x) => x.id === alert.id).status, 'acknowledged'); // still open: acknowledging never closes

    // remediation re-checks AWS before closing
    const fixed = await call('POST', `/alerts/${alert.id}/remediate`);
    assert.equal(fixed.status, 'remediated');
    assert.equal((await call('POST', '/monitor/scan')).problems, 0);
  });
}

await test('a victim is reused, and cleanup removes it and closes its alerts', async () => {
  const a = await call('POST', '/lab/launch/s3_versioning_suspended');
  const b = await call('POST', '/lab/launch/encryption_logging_off');
  assert.equal(b.created_victim, false);
  assert.equal(a.victim.id, b.victim.id);
  assert.equal((await call('GET', '/lab')).resources[0].open_alerts, 2);
  const c = await call('DELETE', '/lab');
  assert.equal(c.deleted.length, 1);
  assert.deepEqual(await open(), []);
  assert.equal((await call('GET', '/lab')).resources.length, 0);
});

await test('an acknowledged alert can still be remediated, and then shows as remediated', async () => {
  const r = await call('POST', '/lab/launch/iam_admin_policy_attached');
  await call('PATCH', `/alerts/${r.alert_id}`, { status: 'acknowledged' });
  assert.equal((await call('POST', `/alerts/${r.alert_id}/remediate`)).status, 'remediated');
  assert.equal((await call('GET', '/alerts?status=remediated&limit=50')).length, 1);
  await fails(call('POST', `/alerts/${r.alert_id}/remediate`), 409, 'already remediated');
});

await test('fake drills can only be dismissed, never remediated', async () => {
  const d = await call('POST', '/simulate/trigger/cloudtrail_disabled');
  assert.equal(d.status, 'alert_created');
  await fails(call('POST', `/alerts/${d.alert_id}/remediate`), 409, 'nothing to secure');
  assert.equal((await call('POST', `/alerts/${d.alert_id}/dismiss`)).status, 'dismissed');
  await fails(call('POST', '/simulate/trigger/nope'), 400);
  assert.equal((await call('GET', '/simulate/scenarios')).length, 11);
});

await test('a drill aimed at a real resource links to it and can be fixed for real', async () => {
  await call('POST', '/s3/create', { bucket_name: 'cp-data', owner: 't' });
  const d = await call('POST', '/simulate/trigger/s3_versioning_suspended?target_name=cp-data');
  assert.equal(d.linked_resource, 'cp-data');
  assert.equal((await call('POST', `/alerts/${d.alert_id}/remediate`)).status, 'remediated');
});

await test('real alerts cannot be dismissed', async () => {
  const r = await call('POST', '/lab/launch/s3_versioning_suspended');
  await fails(call('POST', `/alerts/${r.alert_id}/dismiss`), 409);
});

await test('notification channels: validated, delivered by severity, never exposing config', async () => {
  await fails(call('POST', '/notifications', { name: 'x', type: 'webhook', min_severity: 'high', config: { url: 'http://example.com/x' } }), 422, 'https');
  await fails(call('POST', '/notifications', { name: 'x', type: 'webhook', min_severity: 'high', config: { url: 'https://127.0.0.1/hook' } }), 422, 'private');
  await fails(call('POST', '/notifications', { name: 'x', type: 'sns', min_severity: 'high', config: { topic_arn: 'nope' } }), 422);
  const all = await call('POST', '/notifications', { name: 'Slack', type: 'webhook', min_severity: 'low', config: { url: 'https://hooks.example.com/secret-token' } });
  await call('POST', '/notifications', { name: 'Pager', type: 'webhook', min_severity: 'critical', config: { url: 'https://hooks.example.com/pager' } });
  assert.ok(!JSON.stringify(all).includes('secret-token'));
  const high = await call('POST', '/simulate/trigger/ec2_instance_terminated');
  assert.deepEqual(high.notified_channels, ['Slack']);
  const crit = await call('POST', '/simulate/trigger/cloudtrail_disabled');
  assert.deepEqual(crit.notified_channels.sort(), ['Pager', 'Slack']);
  assert.equal((await call('POST', `/notifications/${all.id}/test`)).status, 'ok');
  assert.equal((await call('GET', '/notifications')).find((c) => c.id === all.id).last_status, 'ok');
});

await test('deleting a resource closes its alerts (the vulnerable thing is gone)', async () => {
  const r = await call('POST', '/lab/launch/s3_public_access_disabled');
  await call('DELETE', `/s3/${r.victim.id}`);
  assert.deepEqual(await open(), []);
});

await test('users and settings behave sensibly in the demo', async () => {
  assert.equal((await call('GET', '/users')).length, 3);
  const me = (await call('GET', '/users')).find((u) => u.username === 'demo-admin');
  await fails(call('DELETE', `/users/${me.id}`), 409);
  await fails(call('PATCH', `/users/${me.id}`, { role: 'viewer' }), 409);
  await fails(call('POST', '/credentials', { label: 'k', access_key_id: 'AKIAEXAMPLE', secret_access_key: 'x' }), 422, 'browser-only demo');
  await fails(call('POST', '/settings/aws', { mock_mode: false }), 409);
});

await test('state survives within the session and reset wipes it', async () => {
  await call('POST', '/s3/create', { bucket_name: 'cp-keep', owner: 't' });
  assert.equal((await call('GET', '/s3')).length, 1);
  resetDemo();
  assert.equal((await call('GET', '/s3')).length, 0);
});

console.log(`\n${passed} passed${process.exitCode ? ' (with failures)' : ''}`);
