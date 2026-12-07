// A tiny simulated AWS account plus the product logic that runs on top of it:
// provisioning, the live drift monitor, alerts, verified remediation, the Threat Lab and
// notification channels. It is a browser port of the backend, so the live demo behaves like the real app.

import {
  ACCOUNT_ID, RESTRICTED_EGRESS, mergeEC2, mergeIAM, mergeS3, ec2Request, iamRequest, s3Request,
} from './blueprints.js';
import { audit, hex, load, now, save, uid } from './store.js';

export class DemoError extends Error {
  constructor(status, detail) {
    super(typeof detail === 'string' ? detail : JSON.stringify(detail));
    this.status = status;
    this.detail = detail;
  }
}

export const OPEN = ['open', 'acknowledged'];
const SEV = { low: 1, medium: 2, high: 3, critical: 4 };
const ADMIN_POLICIES = ['AdministratorAccess', 'PowerUserAccess', 'IAMFullAccess'];
const ALL_PAB = () => ({ BlockPublicAcls: true, IgnorePublicAcls: true, BlockPublicPolicy: true, RestrictPublicBuckets: true });
const clone = (o) => JSON.parse(JSON.stringify(o));

// ═════════════════════════════════════════════════════════════
// Resources
// ═════════════════════════════════════════════════════════════
export const resources = (type) => load().resources.filter((r) => (!type || r.type === type) && r.status !== 'deleted');
export const byId = (id) => load().resources.find((r) => r.id === id);

function awsStateFor(type, cfg, name) {
  if (type === 's3') {
    return {
      pab: ALL_PAB(), versioning: cfg.versioning_enabled ? 'Enabled' : 'Off', encryption: cfg.encryption_algorithm,
      logging: !!cfg.access_logging_enabled, policyHttps: cfg.enforce_https !== false, policyTls: !!cfg.min_tls_12,
      ownership: cfg.ownership_enforced ? 'BucketOwnerEnforced' : 'ObjectWriter',
    };
  }
  if (type === 'ec2') {
    return {
      state: 'running', imds: cfg.imdsv2_required ? 'required' : 'optional',
      sg: { id: `sg-${hex(17)}`, ingress: cfg.ssh_allowed_cidrs.filter(Boolean).map((cidr) => ({ proto: 'tcp', from: 22, to: 22, cidr })), egressAll: !cfg.restrict_egress },
      termProtection: !!cfg.termination_protection,
      publicIp: cfg.assign_public_ip ? `54.${Math.floor(Math.random() * 200 + 20)}.${Math.floor(Math.random() * 250)}.${Math.floor(Math.random() * 250)}` : null,
      profile: !!cfg.iam_instance_profile,
    };
  }
  return { trust: clone(cfg.trust_policy), boundary: !!cfg.permissions_boundary, inline: { [`${name}-policy`]: clone(cfg.policy_document) }, attached: [] };
}

export function provision(type, cfg, actor) {
  const st = load();
  let name;
  let arn;
  if (type === 's3') {
    name = cfg.bucket_name;
    if (resources('s3').some((r) => r.name === name)) throw new DemoError(409, `A bucket named '${name}' already exists in your account. Choose a different name.`);
    arn = `arn:aws:s3:::${name}`;
  } else if (type === 'ec2') {
    if (resources('ec2').some((r) => r.config.instance_name === cfg.instance_name)) {
      throw new DemoError(409, `A security group named '${cfg.instance_name}-sg' already exists. Choose a different instance name (it is already in use).`);
    }
    name = `i-${hex(17)}`;
    arn = `arn:aws:ec2:${cfg.region}:${ACCOUNT_ID}:instance/${name}`;
  } else {
    name = cfg.role_name;
    if (resources('iam').some((r) => r.name === name)) throw new DemoError(409, `An IAM role named '${name}' already exists. Choose a different name.`);
    arn = `arn:aws:iam::${ACCOUNT_ID}:role/${name}`;
  }
  const res = { id: uid(), type, name, aws_arn: arn, config: cfg, status: 'active', created_by: actor, created_at: now() };
  st.resources.unshift(res);
  st.aws[type][res.id] = awsStateFor(type, cfg, name);
  const text = {
    s3: `Created S3 bucket '${name}' with hardened config`,
    ec2: `Provisioned hardened EC2 instance '${name}' (${cfg.instance_type}) with IMDSv2 & encrypted EBS`,
    iam: `Created hardened IAM role '${name}' with least-privilege permissions`,
  }[type];
  audit(actor, 'create', type, res.id, text);
  save();
  return res;
}

export function deleteResource(id, actor) {
  const res = byId(id);
  if (!res || res.status === 'deleted') throw new DemoError(404, 'Resource not found');
  res.status = 'deleted';
  for (const a of load().alerts) {
    if (a.resource_id === id && OPEN.includes(a.status)) {
      a.status = 'resolved';
      audit('live-monitor', 'resolve', res.type, id, `Alert '${a.rule_name}' closed because ${res.name} was deleted`);
    }
  }
  const verb = res.type === 'ec2' ? `Terminated EC2 instance '${res.name}'` : res.type === 's3' ? `Bucket '${res.name}' deleted` : `Deleted IAM role '${res.name}'`;
  audit(actor, 'delete', res.type, id, verb);
  save();
  return res;
}

// ═════════════════════════════════════════════════════════════
// Alerts + notifications
// ═════════════════════════════════════════════════════════════
export function raiseAlert({ rule, severity, detail, resource_id = null, source, fingerprint = null, evidence = {}, key = '', drift = false }) {
  const st = load();
  if (fingerprint && st.alerts.some((a) => a.fingerprint === fingerprint && OPEN.includes(a.status))) return null;
  const alert = { id: uid(), resource_id, rule_name: rule, severity, detail, status: 'open', detected_at: now(), source, fingerprint, evidence, key, drift };
  st.alerts.unshift(alert);

  // "Deliver" to every enabled channel whose threshold this alert meets (nothing is actually sent in the demo).
  alert._notified = [];
  for (const ch of st.channels) {
    if (!ch.enabled || SEV[severity] < SEV[ch.min_severity]) continue;
    ch.last_status = 'ok';
    ch.last_error = null;
    ch.last_sent_at = now();
    alert._notified.push(ch.name);
  }
  return alert;
}

export const alertView = (a) => ({ id: a.id, resource_id: a.resource_id, rule_name: a.rule_name, severity: a.severity, detail: a.detail, status: a.status, detected_at: a.detected_at, source: a.source });

// ═════════════════════════════════════════════════════════════
// Live monitor: compare each resource with its stored baseline
// ═════════════════════════════════════════════════════════════
const f = (rule, severity, detail, key = '', evidence = {}) => ({ rule, severity, detail, key, evidence });

function scanS3(res, cfg, s) {
  const name = res.name;
  const out = [];
  if (cfg.block_public_access !== false) {
    const weak = Object.entries(s.pab).filter(([, v]) => v !== true).map(([k]) => k);
    if (weak.length) out.push(f('s3_public_access_disabled', 'critical', `Public access blocking on '${name}' is weakened or missing (${weak.join(', ')}). The bucket may be exposed.`));
  }
  if (!s.encryption) out.push(f('encryption_logging_off', 'high', `Default encryption was removed from '${name}'. New objects are stored unencrypted.`, 'encryption'));
  else if (cfg.encryption_algorithm === 'aws:kms' && s.encryption !== 'aws:kms') out.push(f('encryption_logging_off', 'high', `Encryption on '${name}' was downgraded from SSE-KMS to ${s.encryption}.`, 'encryption-downgrade'));
  if (cfg.access_logging_enabled && !s.logging) out.push(f('encryption_logging_off', 'high', `Access logging was turned off on '${name}'. Requests are no longer audited.`, 'logging'));
  if (cfg.versioning_enabled && s.versioning !== 'Enabled') out.push(f('s3_versioning_suspended', 'medium', `Versioning is no longer enabled on '${name}'. Deleted or overwritten objects can't be recovered.`));
  if (cfg.enforce_https !== false && !s.policyHttps) out.push(f('s3_https_policy_removed', 'high', `The HTTPS-only rule on '${name}' is gone. Plain-HTTP requests are accepted again.`, 'https'));
  if (cfg.min_tls_12 && !s.policyTls) out.push(f('s3_https_policy_removed', 'high', `The TLS 1.2 minimum on '${name}' is gone.`, 'tls12'));
  if (cfg.ownership_enforced && s.ownership !== 'BucketOwnerEnforced') out.push(f('s3_acl_enabled', 'high', `Object ACLs are enabled again on '${name}' (ownership = ${s.ownership}). Individual objects can be exposed.`));
  return out;
}

function scanEC2(res, cfg, s) {
  const label = cfg.instance_name || res.name;
  const iid = res.name;
  if (s.state === 'terminated') return [f('ec2_instance_terminated', 'high', `EC2 instance '${label}' (${iid}) was terminated outside the dashboard.`, 'gone')];
  if (s.state === 'stopped') return [f('ec2_instance_stopped', 'medium', `EC2 instance '${label}' (${iid}) is stopped.`)];
  const out = [];
  if (cfg.imdsv2_required !== false && s.imds !== 'required') out.push(f('ec2_imdsv2_disabled', 'critical', `IMDSv2 is no longer required on '${label}' (${iid}). IMDSv1 allows SSRF credential theft.`));
  for (const r of s.sg.ingress) {
    if (r.cidr === '0.0.0.0/0' || r.cidr === '::/0') {
      const ports = r.proto === '-1' ? 'all ports' : `${r.from}-${r.to}/${r.proto}`;
      out.push(f('sg_open_to_world', 'critical', `Security group ${s.sg.id} on '${label}' allows the whole internet in on ${ports}.`, `${s.sg.id}:${ports}`, { group_id: s.sg.id, protocol: r.proto, from_port: r.from, to_port: r.to }));
    }
  }
  if (cfg.restrict_egress && s.sg.egressAll) out.push(f('ec2_egress_unrestricted', 'medium', `Outbound traffic on security group ${s.sg.id} is unrestricted again.`, s.sg.id, { group_id: s.sg.id }));
  if (cfg.termination_protection && !s.termProtection) out.push(f('ec2_termination_protection_removed', 'medium', `Termination protection was removed from '${label}' (${iid}).`));
  if (cfg.assign_public_ip === false && s.publicIp) out.push(f('ec2_public_ip_unexpected', 'high', `'${label}' (${iid}) is meant to be private but now has public IP ${s.publicIp}.`));
  if (cfg.iam_instance_profile && !s.profile) out.push(f('ec2_instance_profile_removed', 'medium', `The IAM instance profile was detached from '${label}' (${iid}).`));
  return out;
}

const allowsEverything = (doc) => (doc.Statement || []).some((st) => {
  const a = [].concat(st.Action || []);
  const r = [].concat(st.Resource || []);
  return st.Effect === 'Allow' && a.includes('*') && r.includes('*');
});
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

function scanIAM(res, cfg, s) {
  const name = res.name;
  if (!s.exists && s.exists !== undefined) return [f('iam_role_deleted', 'medium', `IAM role '${name}' no longer exists. It was deleted outside the dashboard.`)];
  const out = [];
  if (cfg.trust_policy && !same(cfg.trust_policy, s.trust)) {
    const wide = (s.trust.Statement || []).some((x) => x.Principal === '*' || (x.Principal && String(x.Principal.AWS || '').includes('*')));
    out.push(f('iam_trust_policy_changed', wide ? 'critical' : 'high', `The trust policy of role '${name}' was changed${wide ? ' and now allows ANY principal to assume it.' : '.'}`, JSON.stringify(s.trust).length.toString(16)));
  }
  if (cfg.permissions_boundary && !s.boundary) out.push(f('iam_boundary_removed', 'high', `The permissions boundary was removed from role '${name}'.`));
  const expected = `${name}-policy`;
  if (cfg.policy_document) {
    if (!s.inline[expected]) out.push(f('iam_policy_modified', 'high', `The permissions policy of role '${name}' was deleted.`, 'missing', { policy_name: expected }));
    else if (!same(cfg.policy_document, s.inline[expected])) {
      const wild = allowsEverything(s.inline[expected]);
      out.push(f(wild ? 'iam_wildcard_policy' : 'iam_policy_modified', wild ? 'critical' : 'high', `The permissions policy of role '${name}' was edited and no longer matches what was provisioned.`, JSON.stringify(s.inline[expected]).length.toString(16), { policy_name: expected }));
    }
  }
  for (const [pname, doc] of Object.entries(s.inline)) {
    if (pname === expected) continue;
    if (allowsEverything(doc)) out.push(f('iam_wildcard_policy', 'critical', `Role '${name}' has an inline policy '${pname}' granting * on *.`, pname, { policy_name: pname }));
    else out.push(f('iam_policy_modified', 'high', `Role '${name}' has an unexpected inline policy '${pname}'.`, `extra:${pname}`, { policy_name: pname }));
  }
  for (const p of s.attached) {
    if (ADMIN_POLICIES.includes(p.name)) out.push(f('iam_admin_policy_attached', 'critical', `Administrator-level policy '${p.name}' is attached to role '${name}'.`, p.arn, { policy_arn: p.arn }));
    else out.push(f('iam_policy_attached', 'medium', `Managed policy '${p.name}' was attached to role '${name}'.`, p.arn, { policy_arn: p.arn }));
  }
  return out;
}

export function scanResource(res) {
  const s = load().aws[res.type][res.id];
  const fn = { s3: scanS3, ec2: scanEC2, iam: scanIAM }[res.type];
  return fn(res, res.config, s);
}

const fingerprint = (res, x) => `drift:${res.id}:${x.rule}:${x.key}`;

function scanAndAlert(res) {
  const seen = [];
  let created = 0;
  const lab = !!res.config.threat_lab;
  for (const x of scanResource(res)) {
    const fp = fingerprint(res, x);
    seen.push(fp);
    const a = raiseAlert({ rule: x.rule, severity: x.severity, detail: x.detail, resource_id: res.id, source: lab ? 'threat_lab' : 'live_scan', fingerprint: fp, evidence: x.evidence, key: x.key, drift: true });
    if (a) created += 1;
  }
  return { seen, created };
}

function autoResolve(res, seen) {
  let n = 0;
  for (const a of load().alerts) {
    if (a.resource_id === res.id && ['live_scan', 'threat_lab'].includes(a.source) && OPEN.includes(a.status) && a.fingerprint && !seen.includes(a.fingerprint)) {
      a.status = 'resolved';
      audit('live-monitor', 'resolve', res.type, res.id, `Alert '${a.rule_name}' resolved automatically: the problem is no longer present on ${res.name}`);
      n += 1;
    }
  }
  return n;
}

export function runScan(trigger = 'scheduled') {
  const st = load();
  const t0 = performance.now();
  let checked = 0;
  let problems = 0;
  let newAlerts = 0;
  let resolved = 0;
  for (const res of st.resources.filter((r) => r.status === 'active')) {
    const { seen, created } = scanAndAlert(res);
    checked += 1;
    problems += seen.length;
    newAlerts += created;
    resolved += autoResolve(res, seen);
  }
  Object.assign(st.monitor, {
    last_run_at: now(), last_duration_ms: Math.max(1, Math.round(performance.now() - t0)), last_trigger: trigger,
    checked, problems, new_alerts: newAlerts, resolved, errors: [], next_run_at: new Date(Date.now() + 300000).toISOString(),
  });
  save();
  return { skipped: false, checked, problems, new_alerts: newAlerts, resolved, errors: [] };
}

/** The real backend scans on a timer; the demo does the same lazily whenever the UI asks for status. */
export function maybeScheduledScan() {
  const st = load();
  const last = st.monitor.last_run_at ? Date.parse(st.monitor.last_run_at) : 0;
  if (Date.now() - last > 30000 && st.resources.some((r) => r.status === 'active')) runScan('scheduled');
  else if (!st.monitor.next_run_at) st.monitor.next_run_at = new Date(Date.now() + 300000).toISOString();
}

export function verifyAlert(alert) {
  const res = byId(alert.resource_id);
  if (!res || res.status !== 'active') throw new DemoError(409, "This alert isn't linked to a resource the dashboard can inspect.");
  const present = scanResource(res).filter((x) => (alert.fingerprint?.startsWith('drift:') ? fingerprint(res, x) === alert.fingerprint : x.rule === alert.rule_name));
  return present.length ? present[0].detail : null;
}

// ═════════════════════════════════════════════════════════════
// Remediation (restores the stored baseline) — closes only after verification
// ═════════════════════════════════════════════════════════════
class NotRemediable extends Error {}
const cannotUndo = (what, advice) => () => { throw new NotRemediable(`${what} can't be undone automatically. ${advice}`); };

const FIXES = {
  s3_public_access_disabled: (res, s) => { s.pab = ALL_PAB(); return `Re-enabled all four Block Public Access settings on '${res.name}'`; },
  encryption_logging_off: (res, s, ev) => {
    if (ev.key === 'logging') { s.logging = true; return `Re-enabled access logging on '${res.name}'`; }
    s.encryption = res.config.encryption_algorithm || 'AES256';
    return `Re-enabled ${s.encryption} default encryption on '${res.name}'`;
  },
  s3_versioning_suspended: (res, s) => { s.versioning = 'Enabled'; return `Re-enabled versioning on '${res.name}'`; },
  s3_https_policy_removed: (res, s) => { s.policyHttps = res.config.enforce_https !== false; s.policyTls = !!res.config.min_tls_12; return `Re-applied the HTTPS/TLS bucket policy on '${res.name}'`; },
  s3_acl_enabled: (res, s) => { s.ownership = 'BucketOwnerEnforced'; return `Disabled ACLs again (BucketOwnerEnforced) on '${res.name}'`; },
  ec2_imdsv2_disabled: (res, s) => { s.imds = 'required'; return `Required IMDSv2 again on ${res.name}`; },
  sg_open_to_world: (res, s, ev) => {
    const before = s.sg.ingress.length;
    s.sg.ingress = s.sg.ingress.filter((r) => !((r.cidr === '0.0.0.0/0' || r.cidr === '::/0') && r.proto === (ev.protocol || r.proto) && r.from === ev.from_port));
    return before === s.sg.ingress.length ? `The open rule on ${s.sg.id} was already gone` : `Revoked the open-to-internet rule on security group ${s.sg.id}`;
  },
  ec2_egress_unrestricted: (res, s) => { s.sg.egressAll = false; return `Restricted outbound traffic on ${s.sg.id} to ${RESTRICTED_EGRESS.length} rules (HTTPS, HTTP, DNS)`; },
  ec2_termination_protection_removed: (res, s) => { s.termProtection = true; return `Re-enabled termination protection on ${res.name}`; },
  ec2_instance_profile_removed: (res, s) => { s.profile = true; return `Re-attached instance profile '${res.config.iam_instance_profile}' to ${res.name}`; },
  ec2_instance_stopped: (res, s) => { s.state = 'running'; return `Started instance ${res.name}`; },
  ec2_instance_terminated: cannotUndo('A terminated instance', 'Provision a replacement from the Provision page.'),
  ec2_public_ip_unexpected: cannotUndo('Removing an Elastic IP', 'Disassociate the address in the EC2 console, then acknowledge the alert.'),
  iam_trust_policy_changed: (res, s) => { s.trust = clone(res.config.trust_policy); return `Restored the original trust policy on role '${res.name}'`; },
  iam_boundary_removed: (res, s) => { s.boundary = true; return `Re-attached the permissions boundary to role '${res.name}'`; },
  iam_policy_modified: (res, s, ev) => fixInline(res, s, ev),
  iam_wildcard_policy: (res, s, ev) => fixInline(res, s, ev),
  iam_admin_policy_attached: (res, s, ev) => detach(res, s, ev),
  iam_policy_attached: (res, s, ev) => detach(res, s, ev),
  iam_role_deleted: cannotUndo('A deleted role', 'Provision a new role from the Provision page.'),
  s3_bucket_deleted: cannotUndo('A deleted bucket', 'Provision a new bucket from the Provision page.'),
};

function fixInline(res, s, ev) {
  const expected = `${res.name}-policy`;
  const name = ev.policy_name || expected;
  if (name === expected || ev.key === 'missing') {
    s.inline[expected] = clone(res.config.policy_document);
    return `Restored the original permissions policy on role '${res.name}'`;
  }
  delete s.inline[name];
  return `Removed the unexpected inline policy '${name}' from role '${res.name}'`;
}

function detach(res, s, ev) {
  s.attached = s.attached.filter((p) => p.arn !== ev.policy_arn);
  return `Detached ${(ev.policy_arn || '').split('/').pop()} from role '${res.name}'`;
}

function closeAlert(a, status, actor, detail) {
  a.status = status;
  audit(actor, status === 'remediated' ? 'remediate' : 'resolve', 'alert', a.resource_id, detail);
  save();
}

export function remediate(alert, user) {
  if (!OPEN.includes(alert.status)) throw new DemoError(409, `This alert is already ${alert.status}.`);
  if (alert.source === 'simulation' && !alert.resource_id) {
    throw new DemoError(409, "This alert came from a simulated event about something that doesn't exist in your AWS account, so there is nothing to secure. Dismiss it — or use Live fire to create a real vulnerability and secure that.");
  }
  const res = byId(alert.resource_id);
  const fix = FIXES[alert.rule_name];
  if (!res || res.status !== 'active' || !fix) throw new DemoError(409, `There is no automatic fix for '${alert.rule_name}'. Resolve it in the AWS console, then acknowledge the alert.`);

  let action;
  try {
    action = fix(res, load().aws[res.type][res.id], { ...alert.evidence, key: alert.key });
  } catch (e) {
    if (e instanceof NotRemediable) throw new DemoError(409, e.message);
    throw e;
  }

  const still = verifyAlert(alert);
  if (still) {
    audit('auto-remediation-engine', 'remediate', 'alert', alert.resource_id, `Fix attempted for ${alert.rule_name} (${action}) but AWS still reports it: ${still}. Alert left open.`);
    save();
    throw new DemoError(409, `The fix was applied but AWS still reports: ${still} The alert stays open until the resource is really secure.`);
  }
  closeAlert(alert, 'remediated', 'auto-remediation-engine', `Automated remediation for ${alert.rule_name}: ${action} — verified secure (requested by ${user})`);
}

export function recheck(alert, user) {
  if (!OPEN.includes(alert.status)) throw new DemoError(409, `This alert is already ${alert.status}.`);
  if (!alert.resource_id) throw new DemoError(409, "This alert isn't linked to a resource the dashboard can inspect, so it can't be verified.");
  const still = verifyAlert(alert);
  if (still) throw new DemoError(409, `Still vulnerable: ${still}`);
  closeAlert(alert, 'resolved', user, `Alert '${alert.rule_name}' verified secure by ${user}: the problem is no longer present`);
}

export function dismiss(alert, user) {
  if (alert.source !== 'simulation' || alert.resource_id) throw new DemoError(409, 'Only alerts from simulated events (with nothing real behind them) can be dismissed. Real problems close when they are fixed.');
  if (!OPEN.includes(alert.status)) throw new DemoError(409, `This alert is already ${alert.status}.`);
  closeAlert(alert, 'dismissed', user, `Simulated alert '${alert.rule_name}' dismissed by ${user}`);
}

// ═════════════════════════════════════════════════════════════
// Threat Lab — detection drills (fake events)
// ═════════════════════════════════════════════════════════════
export const DRILLS = {
  s3_public_access_disabled: ['Weaken S3 public access block', 'PutPublicAccessBlock', 'critical', 'Someone turns off Block Public Access on a bucket, which could expose its data.', 'S3 bucket name', 'cp-demo-bucket', (t) => `S3 bucket '${t}' had public access blocking weakened. Disabled fields: BlockPublicAcls, IgnorePublicAcls, BlockPublicPolicy, RestrictPublicBuckets. This may expose the bucket to public access.`],
  sg_open_to_world: ['Open SSH to the internet', 'AuthorizeSecurityGroupIngress', 'critical', 'A security group rule allows port 22 from 0.0.0.0/0, inviting brute-force attacks.', 'Security group id', 'sg-cp-web-server', (t) => `Security group '${t}' opened port(s) [22] to 0.0.0.0/0 (the entire internet). This exposes SSH/RDP to brute-force attacks.`],
  iam_wildcard_policy: ['Attach an admin wildcard policy', 'PutRolePolicy', 'critical', 'A role is granted Action * on Resource *, which is full account access.', 'IAM role name', 'cp-app-role', (t) => `IAM entity '${t}' was given a policy with Action=* and Resource=* (God-mode). This violates the principle of least privilege.`],
  encryption_logging_off: ['Remove S3 encryption', 'DeleteBucketEncryption', 'high', 'Default encryption is deleted from a bucket, so new objects are stored unencrypted.', 'S3 bucket name', 'cp-demo-bucket', (t) => `Server-side encryption was removed from S3 bucket '${t}'. New objects will no longer be encrypted at rest.`],
  privileged_key_created: ['Create a long-lived access key', 'CreateAccessKey', 'high', 'A static access key is generated for a privileged user and could leak.', 'IAM user name', 'admin-user', (t) => `A new access key was created for user '${t}'. Verify that this user does not have admin-level privileges. Prefer IAM roles with short-lived credentials over access keys.`],
  ec2_instance_terminated: ['Terminate an instance', 'TerminateInstances', 'high', 'Someone terminates an EC2 instance. The workload and its data are gone.', 'Instance id', 'i-0123456789abcdef0', (t) => `EC2 instance(s) ${t} were terminated. If this wasn't planned, the workload is gone.`],
  ec2_imdsv2_disabled: ['Re-enable IMDSv1 on an instance', 'ModifyInstanceMetadataOptions', 'critical', 'IMDSv2 is made optional again, re-opening SSRF credential theft.', 'Instance id', 'i-0123456789abcdef0', (t) => `IMDSv2 was made optional on instance '${t}'. IMDSv1 is vulnerable to SSRF credential theft.`],
  s3_versioning_suspended: ['Suspend S3 versioning', 'PutBucketVersioning', 'medium', "Versioning is suspended, so overwritten or deleted objects can't be recovered.", 'S3 bucket name', 'cp-demo-bucket', (t) => `Versioning was suspended on bucket '${t}'. Overwritten or deleted objects can't be recovered.`],
  iam_trust_policy_changed: ['Let anyone assume a role', 'UpdateAssumeRolePolicy', 'critical', "A role's trust policy is rewritten to trust every principal.", 'IAM role name', 'cp-app-role', (t) => `The trust policy of role '${t}' was changed and now allows ANY principal to assume it.`],
  iam_admin_policy_attached: ['Attach AdministratorAccess to a role', 'AttachRolePolicy', 'critical', 'An administrator-level managed policy is attached to a role.', 'IAM role name', 'cp-app-role', (t) => `Administrator-level policy 'AdministratorAccess' was attached to '${t}'.`],
  cloudtrail_disabled: ['Turn off CloudTrail logging', 'StopLogging', 'critical', 'Audit logging is stopped, which blinds detection and forensics.', 'Trail name', 'management-events', (t) => `CloudTrail trail '${t}' was stopped. Auditing and detection are blind until it is restored.`],
};

export const drillList = () => Object.entries(DRILLS).map(([id, d]) => ({ id, title: d[0], event: d[1], severity: d[2], description: d[3], target_hint: d[4] }));

export function runDrill(id, target, user) {
  const d = DRILLS[id];
  if (!d) throw new DemoError(400, `Unknown simulation rule: ${id}`);
  const name = (target || '').trim() || d[5];
  const res = load().resources.find((r) => r.status !== 'deleted' && r.name === name);
  const alert = raiseAlert({ rule: id, severity: d[2], detail: d[6](name), resource_id: res ? res.id : null, source: 'simulation' });
  audit('threat-simulator', 'simulate', 'alert', alert.resource_id, `Simulated attack triggered alert: ${alert.rule_name} (${alert.severity}) — started by ${user}`);
  save();
  return { status: 'alert_created', alert_id: alert.id, rule_name: alert.rule_name, severity: alert.severity, detail: alert.detail, linked_resource: res ? res.name : null, notified_channels: alert._notified };
}

// ═════════════════════════════════════════════════════════════
// Threat Lab — live fire (real changes to disposable victims)
// ═════════════════════════════════════════════════════════════
const labScenario = (id, title, victim, severity, description, does, danger, apply) => ({ id, title, victim, rule: id, severity, description, does, danger, apply });

export const LAB = [
  labScenario('s3_public_access_disabled', 'Turn off S3 Block Public Access', 's3', 'critical', "Without the block, one wrong policy or ACL can publish a bucket's data to the internet.", 'Disables all four Block Public Access settings on a disposable lab bucket.', 'The lab bucket is empty and has no public policy, so nothing is actually exposed.', (res, s) => { s.pab = { BlockPublicAcls: false, IgnorePublicAcls: false, BlockPublicPolicy: false, RestrictPublicBuckets: false }; return `Turned off all four Block Public Access settings on bucket '${res.name}'`; }),
  labScenario('s3_versioning_suspended', 'Suspend S3 versioning', 's3', 'medium', 'Overwritten or deleted objects can no longer be recovered.', 'Suspends versioning on the lab bucket.', null, (res, s) => { s.versioning = 'Suspended'; return `Suspended versioning on bucket '${res.name}'`; }),
  labScenario('encryption_logging_off', 'Turn off S3 access logging', 's3', 'high', 'Requests to the bucket are no longer audited, so a breach leaves no trail.', 'Disables server access logging on the lab bucket.', null, (res, s) => { s.logging = false; return `Turned off access logging on bucket '${res.name}'`; }),
  labScenario('s3_https_policy_removed', 'Delete the S3 HTTPS-only policy', 's3', 'high', 'Plain-HTTP requests (and old TLS versions) are accepted again.', 'Deletes the bucket policy that denies non-HTTPS requests on the lab bucket.', null, (res, s) => { s.policyHttps = false; s.policyTls = false; return `Deleted the HTTPS/TLS bucket policy on '${res.name}'`; }),
  labScenario('sg_open_to_world', 'Open SSH to the internet', 'ec2', 'critical', 'Port 22 open to everyone invites brute-force and exploit attempts.', "Adds an ingress rule allowing 0.0.0.0/0 on port 22 to the lab instance's security group.", "The port is genuinely open to the internet until you secure it. The instance has no login key, so it can't be logged into, but fix it promptly.", (res, s) => { s.sg.ingress.push({ proto: 'tcp', from: 22, to: 22, cidr: '0.0.0.0/0' }); return `Opened SSH (port 22) to the whole internet (0.0.0.0/0) on security group ${s.sg.id}`; }),
  labScenario('ec2_imdsv2_disabled', 'Re-enable IMDSv1 on an instance', 'ec2', 'critical', "IMDSv1 lets an SSRF bug steal the instance's credentials.", "Sets the lab instance's metadata service to optional tokens (IMDSv1 allowed).", null, (res, s) => { s.imds = 'optional'; return `Made IMDSv2 optional (re-enabled IMDSv1) on instance ${res.name}`; }),
  labScenario('ec2_egress_unrestricted', 'Allow all outbound traffic', 'ec2', 'medium', 'A compromised instance could send data anywhere on any port.', "Adds an allow-all outbound rule to the lab instance's security group.", null, (res, s) => { s.sg.egressAll = true; return `Allowed all outbound traffic again on security group ${s.sg.id}`; }),
  labScenario('iam_wildcard_policy', 'Grant a role * on *', 'iam', 'critical', 'A role with Action * on Resource * is full account access.', 'Adds an inline policy granting everything to a disposable lab role.', 'The lab role can only be assumed by EC2 and is attached to no instance, so nobody can use it.', (res, s) => { s.inline['threatlab-backdoor'] = { Version: '2012-10-17', Statement: [{ Effect: 'Allow', Action: '*', Resource: '*' }] }; return `Added an inline policy granting * on * to role '${res.name}'`; }),
  labScenario('iam_admin_policy_attached', 'Attach AdministratorAccess to a role', 'iam', 'critical', 'An admin-level managed policy turns any role into a master key.', 'Attaches the AWS-managed AdministratorAccess policy to the lab role.', 'The lab role can only be assumed by EC2 and is attached to no instance, so nobody can use it.', (res, s) => { s.attached.push({ name: 'AdministratorAccess', arn: 'arn:aws:iam::aws:policy/AdministratorAccess' }); return `Attached AdministratorAccess to role '${res.name}'`; }),
  labScenario('iam_boundary_removed', 'Remove a permissions boundary', 'iam', 'high', 'Without its boundary nothing caps how much access the role could be given later.', 'Removes the permissions boundary from the lab role.', null, (res, s) => { s.boundary = false; return `Removed the permissions boundary from role '${res.name}'`; }),
];

export const labResources = () => load().resources.filter((r) => r.status === 'active' && r.config.threat_lab);

export function createVictim(type, actor) {
  const name = `cp-threatlab-${hex(6)}`;
  const common = { owner: 'threat-lab', environment: 'development', tags: { ManagedBy: 'SecureDashboard', ThreatLab: 'true' } };
  let cfg;
  if (type === 's3') cfg = mergeS3(s3Request({ bucket_name: name, ...common }));
  else if (type === 'ec2') cfg = mergeEC2(ec2Request({ instance_name: name, ...common }));
  else cfg = mergeIAM(iamRequest({ role_name: name, ...common }));
  cfg.threat_lab = true;
  const res = provision(type, cfg, actor);
  audit(actor, 'create', type, res.id, `Threat Lab created a disposable ${type.toUpperCase()} victim '${res.name}'`);
  save();
  return res;
}

export function launchLab(id, actor) {
  const sc = LAB.find((s) => s.id === id);
  if (!sc) throw new DemoError(409, `Unknown live-fire scenario: ${id}`);
  let res = labResources().find((r) => r.type === sc.victim);
  const created = !res;
  if (!res) res = createVictim(sc.victim, actor);
  const what = sc.apply(res, load().aws[res.type][res.id]);
  audit(actor, 'simulate', res.type, res.id, `Threat Lab (live fire): ${what}`);
  scanAndAlert(res);
  const alert = load().alerts.find((a) => a.resource_id === res.id && a.rule_name === sc.rule && OPEN.includes(a.status));
  save();
  return { created, res, what, sc, alert };
}

export function cleanupLab(actor) {
  const deleted = [];
  for (const res of labResources()) {
    deleteResource(res.id, actor);
    audit(actor, 'resolve', res.type, res.id, `Threat Lab victim '${res.name}' deleted; its alerts closed because the vulnerable resource no longer exists`);
    deleted.push(res.name);
  }
  save();
  return { deleted, errors: [] };
}

// ═════════════════════════════════════════════════════════════
// Notification channels
// ═════════════════════════════════════════════════════════════
const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;
const PRIVATE_HOST = /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.0\.0\.0|\[?::1\]?)/i;

export function validateChannel(type, cfg) {
  if (type === 'webhook') {
    const url = String(cfg.url || '').trim();
    if (!url) throw new DemoError(422, 'Enter the webhook URL.');
    let u;
    try { u = new URL(url); } catch { throw new DemoError(422, 'Webhook URLs must start with https://'); }
    if (u.protocol !== 'https:') throw new DemoError(422, 'Webhook URLs must start with https://');
    if (PRIVATE_HOST.test(u.hostname)) throw new DemoError(422, 'That webhook resolves to a private or internal address, which is not allowed.');
    return `Webhook to ${u.hostname}`;
  }
  if (type === 'email') {
    const to = (cfg.to_addrs || []).map((a) => String(a).trim()).filter(Boolean);
    if (!String(cfg.smtp_host || '').trim()) throw new DemoError(422, 'Enter the SMTP server.');
    if (!['starttls', 'ssl'].includes(cfg.security || 'starttls')) throw new DemoError(422, 'Email must use STARTTLS or SSL.');
    if (!EMAIL.test(String(cfg.from_addr || '').trim())) throw new DemoError(422, 'Enter a valid From address.');
    if (!to.length || !to.every((a) => EMAIL.test(a))) throw new DemoError(422, 'Enter at least one valid recipient address.');
    return `Email to ${to.join(', ')} via ${String(cfg.smtp_host).trim()}`;
  }
  if (type === 'sns') {
    const arn = String(cfg.topic_arn || '').trim();
    if (!/^arn:aws[a-z-]*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_.-]{1,256}$/.test(arn)) throw new DemoError(422, 'Enter a valid SNS topic ARN (arn:aws:sns:region:account:name).');
    return `SNS topic ${arn.split(':').pop()}`;
  }
  throw new DemoError(422, 'Unknown channel type. Use one of: webhook, email, sns.');
}
