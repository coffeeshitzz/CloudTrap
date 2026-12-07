// In-browser stand-in for the FastAPI backend: same endpoints, same response shapes.
// api/client.js routes every request here when the app is built with VITE_DEMO=true.

import catalog from './catalog.json';
import policy from './policy.json';
import {
  ACCOUNT_ID, CLASSIFICATIONS, ValidationError, ec2Request, hasErrors, iamBoundaryPolicy, iamRequest, mergeEC2, mergeIAM, mergeS3, s3Request,
  validateEC2, validateIAM, validateS3,
} from './blueprints.js';
import * as cloud from './cloud.js';
import { DemoError, OPEN } from './cloud.js';
import { audit, load, now, reset, save, uid } from './store.js';

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const ACTOR = 'demo-admin';

export { DemoError };

export function resetDemo() {
  reset();
}

// ── Response shapes (match the backend's pydantic models) ────
const s3Item = (r) => ({ id: r.id, bucket_name: r.name, aws_arn: r.aws_arn, region: r.config.region, status: r.status, created_by: r.created_by, created_at: r.created_at, config: r.config });
const ec2Item = (r) => ({ id: r.id, instance_id: r.name, instance_name: r.config.instance_name, aws_arn: r.aws_arn, region: r.config.region, status: r.status, created_at: r.created_at, config: r.config });
const iamItem = (r) => ({ id: r.id, role_name: r.name, aws_arn: r.aws_arn, status: r.status, created_at: r.created_at, config: r.config });
const userView = (u) => ({ ...u, locked: false });
const channelView = (c) => ({ id: c.id, name: c.name, type: c.type, summary: c.summary, min_severity: c.min_severity, enabled: c.enabled, last_status: c.last_status, last_error: c.last_error, last_sent_at: c.last_sent_at, created_by: c.created_by, created_at: c.created_at });

function blocked(messages, what) {
  return new DemoError(400, { message: `Security guardrails blocked ${what}.`, errors: messages.filter((m) => m.level === 'error').map((m) => m.message) });
}

function requestOrThrow(builder, body) {
  try {
    return builder(body || {});
  } catch (e) {
    if (e instanceof ValidationError) throw new DemoError(422, e.problems.map((p) => ({ msg: p })));
    throw e;
  }
}

const SERVICES = {
  s3: { build: s3Request, validate: validateS3, merge: mergeS3, list: s3Item, what: 'this request' },
  ec2: { build: ec2Request, validate: validateEC2, merge: mergeEC2, list: ec2Item, what: 'EC2 provisioning' },
  iam: { build: iamRequest, validate: validateIAM, merge: mergeIAM, list: iamItem, what: 'IAM provisioning' },
};

function preview(svc, body) {
  const s = SERVICES[svc];
  const req = requestOrThrow(s.build, body);
  const messages = s.validate(req);
  const merged = s.merge(req);
  const out = { merged_config: merged, guardrail_messages: messages, can_proceed: !hasErrors(messages) };
  if (svc === 'iam') out.policy_document = merged.policy_document;
  return out;
}

async function create(svc, body) {
  const s = SERVICES[svc];
  const req = requestOrThrow(s.build, body);
  const messages = s.validate(req);
  if (hasErrors(messages)) throw blocked(messages, s.what);
  await sleep(svc === 'ec2' ? 1100 : 650);
  const res = cloud.provision(svc, s.merge(req), ACTOR);
  const base = { id: res.id, aws_arn: res.aws_arn, config: res.config, status: res.status, created_by: res.created_by, created_at: res.created_at };
  if (svc === 's3') return { ...base, bucket_name: res.name, region: res.config.region };
  if (svc === 'ec2') return { ...base, instance_id: res.name, instance_name: res.config.instance_name, region: res.config.region };
  return { ...base, role_name: res.name, policy_document: res.config.policy_document };
}

// ── Alerts ───────────────────────────────────────────────────
function findAlert(id) {
  const a = load().alerts.find((x) => x.id === id);
  if (!a) throw new DemoError(404, 'Alert not found');
  return a;
}

// ── Users ────────────────────────────────────────────────────
const activeAdmins = (exclude) => load().users.filter((u) => u.role === 'admin' && u.is_active && u.id !== exclude).length;

// ═════════════════════════════════════════════════════════════
// Router
// ═════════════════════════════════════════════════════════════
export async function handle(method, endpoint, body) {
  const [rawPath, qs = ''] = endpoint.split('?');
  const path = rawPath.replace(/\/+$/, '') || '/';
  const q = new URLSearchParams(qs);
  const st = load();
  await sleep(90);

  const open = ['/health', '/auth/status', '/auth/login'];
  if (!st.signedIn && !open.includes(path)) throw new DemoError(401, 'Authentication required');

  let m;
  const is = (verb, re) => method === verb && (m = re.exec(path));

  // ── public / auth ──
  if (is('GET', /^\/health$/)) return { status: 'healthy', timestamp: Math.floor(Date.now() / 1000) };
  if (is('GET', /^\/auth\/status$/)) return { setup_required: false, min_password_length: 12 };
  if (is('POST', /^\/auth\/login$/)) {
    if (!body?.username || !body?.password) throw new DemoError(401, 'Incorrect username or password.');
    st.signedIn = true;
    st.users[0].last_login_at = now();
    save();
    return userView(st.users[0]);
  }
  if (is('GET', /^\/auth\/me$/)) return userView(st.users[0]);
  if (is('POST', /^\/auth\/logout$/)) { st.signedIn = false; save(); return { message: 'Signed out' }; }
  if (is('POST', /^\/auth\/change-password$/)) {
    if ((body?.new_password || '').length < 12) throw new DemoError(422, 'Use at least 12 characters.');
    return { message: 'Password changed. (Demo: nothing is stored.)' };
  }

  // ── users ──
  if (is('GET', /^\/users$/)) return st.users.map(userView);
  if (is('POST', /^\/users$/)) {
    const username = String(body.username || '').trim().toLowerCase();
    if (!/^[a-z0-9][a-z0-9._@-]{2,63}$/.test(username)) throw new DemoError(422, 'Usernames are 3–64 characters: lowercase letters, numbers and . _ @ - (starting with a letter or number).');
    if (st.users.some((u) => u.username === username)) throw new DemoError(409, 'That username is already taken.');
    if ((body.password || '').length < 12) throw new DemoError(422, 'Use at least 12 characters.');
    const u = { id: uid(), username, role: body.role || 'viewer', is_active: true, must_change_password: body.must_change_password !== false, last_login_at: null, created_at: now() };
    st.users.push(u);
    audit(ACTOR, 'create', 'auth', null, `Created user '${username}' with role ${u.role}`);
    save();
    return userView(u);
  }
  if (is('PATCH', /^\/users\/([^/]+)$/)) {
    const u = st.users.find((x) => x.id === m[1]);
    if (!u) throw new DemoError(404, 'User not found');
    if (body.role && body.role !== u.role) {
      if (u.role === 'admin' && activeAdmins(u.id) === 0) throw new DemoError(409, 'There must always be at least one active admin.');
      u.role = body.role;
    }
    if (body.is_active !== undefined && body.is_active !== u.is_active) {
      if (!body.is_active && u.id === st.users[0].id) throw new DemoError(409, "You can't disable your own account.");
      if (!body.is_active && u.role === 'admin' && activeAdmins(u.id) === 0) throw new DemoError(409, 'There must always be at least one active admin.');
      u.is_active = body.is_active;
    }
    audit(ACTOR, 'update', 'auth', null, `Updated user '${u.username}'`);
    save();
    return userView(u);
  }
  if (is('POST', /^\/users\/([^/]+)\/reset-password$/)) {
    const u = st.users.find((x) => x.id === m[1]);
    if (!u) throw new DemoError(404, 'User not found');
    if ((body.new_password || '').length < 12) throw new DemoError(422, 'Use at least 12 characters.');
    u.must_change_password = true;
    save();
    return { message: `Password reset. ${u.username} must choose a new one at next sign-in.` };
  }
  if (is('DELETE', /^\/users\/([^/]+)$/)) {
    const u = st.users.find((x) => x.id === m[1]);
    if (!u) throw new DemoError(404, 'User not found');
    if (u.id === st.users[0].id) throw new DemoError(409, "You can't delete your own account.");
    st.users = st.users.filter((x) => x.id !== u.id);
    audit(ACTOR, 'delete', 'auth', null, `Deleted user '${u.username}'`);
    save();
    return { message: `User '${u.username}' deleted.` };
  }

  // ── credentials / settings ──
  if (is('GET', /^\/credentials$/)) return { credentials: [], source: 'default-chain', mock_mode: true };
  if (is('POST', /^\/credentials$/)) throw new DemoError(422, "This is a browser-only demo, so it can't verify or store real AWS keys. Run the app yourself (see the repo) to manage a real account.");
  if (method !== 'GET' && /^\/credentials\//.test(path)) throw new DemoError(404, 'Credential not found');
  if (is('GET', /^\/settings\/connection$/)) return { mock_mode: true, region: 'us-east-1', status: 'mock_mode', account_id: null };
  if (is('GET', /^\/settings\/aws$/)) return { mock_mode: true, aws_region: 'us-east-1', credential_source: 'default-chain', connection: { status: 'mock_mode', message: 'Browser demo: everything is simulated in your browser. Nothing reaches AWS.', region: 'us-east-1' } };
  if (is('POST', /^\/settings\/aws$/)) throw new DemoError(409, 'The browser demo always runs in simulation mode.');
  if (is('GET', /^\/settings\/policy$/)) return policy;

  // ── templates ──
  if (is('GET', /^\/templates\/([a-z0-9]+)$/)) {
    const c = catalog[m[1]];
    if (!c) throw new DemoError(404, `No templates for '${m[1]}'`);
    return c;
  }

  // ── S3 / EC2 / IAM ──
  if ((m = /^\/(s3|ec2|iam)\/(preview|create)$/.exec(path)) && method === 'POST') {
    return m[2] === 'preview' ? preview(m[1], body) : create(m[1], body);
  }
  if ((m = /^\/(s3|ec2|iam)$/.exec(path)) && method === 'GET') return cloud.resources(m[1]).map(SERVICES[m[1]].list);
  if ((m = /^\/(s3|ec2|iam)\/([^/]+)$/.exec(path)) && method === 'DELETE') {
    const res = cloud.byId(m[2]);
    if (!res || res.type !== m[1]) throw new DemoError(404, 'Resource not found');
    await sleep(500);
    cloud.deleteResource(res.id, ACTOR);
    return { message: m[1] === 'ec2' ? `Instance '${res.name}' terminated successfully.` : m[1] === 's3' ? `Bucket '${res.name}' deleted` : `IAM role '${res.name}' deleted.` };
  }

  // ── alerts ──
  if (is('GET', /^\/alerts$/)) {
    cloud.maybeScheduledScan();
    let rows = load().alerts;
    if (q.get('severity')) rows = rows.filter((a) => a.severity === q.get('severity'));
    if (q.get('status')) rows = rows.filter((a) => a.status === q.get('status'));
    return rows.slice(0, Number(q.get('limit') || 50)).map(cloud.alertView);
  }
  if (is('POST', /^\/alerts\/([^/]+)\/remediate$/)) { const a = findAlert(m[1]); await sleep(600); cloud.remediate(a, ACTOR); return cloud.alertView(a); }
  if (is('POST', /^\/alerts\/([^/]+)\/verify$/)) { const a = findAlert(m[1]); await sleep(400); cloud.recheck(a, ACTOR); return cloud.alertView(a); }
  if (is('POST', /^\/alerts\/([^/]+)\/dismiss$/)) { const a = findAlert(m[1]); cloud.dismiss(a, ACTOR); return cloud.alertView(a); }
  if (is('PATCH', /^\/alerts\/([^/]+)$/)) {
    const a = findAlert(m[1]);
    if (!OPEN.includes(a.status)) throw new DemoError(409, `This alert is already ${a.status}.`);
    if (!['acknowledged', 'open'].includes(body?.status)) throw new DemoError(422, 'String should match pattern ^(acknowledged|open)$');
    a.status = body.status;
    audit(ACTOR, 'acknowledge', 'alert', a.resource_id, `Alert '${a.rule_name}' (${a.id}) marked ${a.status}. It stays open until the problem is actually fixed.`);
    save();
    return cloud.alertView(a);
  }

  // ── audit ──
  if (is('GET', /^\/audit$/)) return load().audit.slice(0, Number(q.get('limit') || 50));

  // ── monitor ──
  if (is('GET', /^\/monitor\/status$/)) {
    cloud.maybeScheduledScan();
    save();
    return { ...load().monitor, enabled: true, interval_seconds: 300, mock_mode: true };
  }
  if (is('POST', /^\/monitor\/scan$/)) {
    await sleep(700);
    const r = cloud.runScan('manual');
    audit(ACTOR, 'scan', 'alert', null, `Manual security scan: ${r.checked} resources checked, ${r.new_alerts} new alerts, ${r.resolved} resolved`);
    save();
    return r;
  }

  // ── Threat Lab: drills ──
  if (is('GET', /^\/simulate\/scenarios$/)) return cloud.drillList();
  if (is('POST', /^\/simulate\/trigger\/([a-z0-9_]+)$/)) return cloud.runDrill(m[1], q.get('target_name'), ACTOR);

  // ── Threat Lab: live fire ──
  if (is('GET', /^\/lab\/scenarios$/)) return cloud.LAB.map(({ id, title, victim, rule, severity, description, does, danger }) => ({ id, title, victim, rule, severity, description, does, danger }));
  if (is('GET', /^\/lab$/)) {
    return {
      resources: cloud.labResources().map((r) => ({ id: r.id, type: r.type, name: r.name, created_at: r.created_at, open_alerts: load().alerts.filter((a) => a.resource_id === r.id && OPEN.includes(a.status)).length })),
      mock_mode: true,
    };
  }
  if (is('POST', /^\/lab\/launch\/([a-z0-9_]+)$/)) {
    const sc = cloud.LAB.find((s) => s.id === m[1]);
    if (sc && !cloud.labResources().some((r) => r.type === sc.victim)) await sleep(sc.victim === 'ec2' ? 1800 : 900);
    else await sleep(500);
    const { created, res, what, sc: scenario, alert } = cloud.launchLab(m[1], ACTOR);
    if (!alert) throw new DemoError(409, "The change was made in AWS but the monitor hasn't detected it yet. Click Scan now on the Monitoring page.");
    return { scenario: scenario.id, title: scenario.title, applied: what, created_victim: created, victim: { id: res.id, type: res.type, name: res.name }, alert_id: alert.id, rule_name: alert.rule_name, severity: alert.severity, detail: alert.detail };
  }
  if (is('DELETE', /^\/lab$/)) { await sleep(700); return cloud.cleanupLab(ACTOR); }

  // ── notification channels ──
  if (is('GET', /^\/notifications$/)) return st.channels.map(channelView);
  if (is('POST', /^\/notifications$/)) {
    if (!['low', 'medium', 'high', 'critical'].includes(body.min_severity)) throw new DemoError(422, 'Minimum severity must be low, medium, high or critical.');
    const summary = cloud.validateChannel(body.type, body.config || {});
    const c = { id: uid(), name: String(body.name || body.type).trim().slice(0, 80), type: body.type, summary, min_severity: body.min_severity, enabled: true, created_by: ACTOR, created_at: now(), last_status: null, last_error: null, last_sent_at: null };
    st.channels.push(c);
    audit(ACTOR, 'create', 'config', null, `Added alert channel '${c.name}' (${summary})`);
    save();
    return channelView(c);
  }
  if (is('PATCH', /^\/notifications\/([^/]+)$/)) {
    const c = st.channels.find((x) => x.id === m[1]);
    if (!c) throw new DemoError(404, 'Channel not found');
    if (body.enabled !== undefined) c.enabled = body.enabled;
    if (body.min_severity) c.min_severity = body.min_severity;
    save();
    return channelView(c);
  }
  if (is('POST', /^\/notifications\/([^/]+)\/test$/)) {
    const c = st.channels.find((x) => x.id === m[1]);
    if (!c) throw new DemoError(404, 'Channel not found');
    await sleep(500);
    c.last_status = 'ok';
    c.last_error = null;
    c.last_sent_at = now();
    save();
    return { status: 'ok', error: null }; // demo: nothing is actually sent
  }
  if (is('DELETE', /^\/notifications\/([^/]+)$/)) {
    const c = st.channels.find((x) => x.id === m[1]);
    if (!c) throw new DemoError(404, 'Channel not found');
    st.channels = st.channels.filter((x) => x.id !== c.id);
    save();
    return { message: `Channel '${c.name}' deleted.` };
  }

  throw new DemoError(404, 'Not found');
}

export const _internals = { ACCOUNT_ID, CLASSIFICATIONS, iamBoundaryPolicy };
