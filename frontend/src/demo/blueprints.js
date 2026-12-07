// Browser port of the backend's templates + guardrails (backend/app/templates, backend/app/guardrails).
// The template CATALOG itself is exported from the backend (catalog.json) so it cannot drift.

import catalog from './catalog.json';

export const ACCOUNT_ID = '123456789012';
export const CLASSIFICATIONS = catalog.s3.classifications;
export const BOUNDARY_NAME = 'cp-permissions-boundary';

const msg = (level, field, message) => ({ level, field, message });
export const hasErrors = (messages) => messages.some((m) => m.level === 'error');

// ── Scoring (same as score_controls in catalog.py) ───────────
export function scoreControls(service, cfg) {
  const controls = catalog[service].controls;
  let enabled = 0;
  for (const c of controls) {
    let on;
    if (c.static) on = true;
    else {
      on = !!cfg[c.field || c.id];
      if (c.invert) on = !on;
    }
    if (on) enabled += 1;
  }
  return { enabled, total: controls.length };
}

// ── Request defaults + basic (pydantic-style) validation ─────
const S3_DEFAULTS = {
  region: 'us-east-1', versioning_enabled: true, encryption_algorithm: 'AES256', block_public_access: true,
  access_logging_enabled: true, logging_target_bucket: null, enforce_https: true, tags: { ManagedBy: 'SecureDashboard' },
  template: 'hardened', ownership_enforced: true, min_tls_12: true, lifecycle_enabled: true, deny_unencrypted_uploads: false,
  data_classification: 'internal', environment: 'production', owner: '',
};
const EC2_DEFAULTS = {
  instance_name: 'cp-web-server', region: 'us-east-1', instance_type: 't3.micro', ami_id: '', ssh_allowed_cidrs: ['10.0.0.0/16'],
  encrypted_ebs: true, imdsv2_required: true, iam_instance_profile: 'cp-ec2-profile', tags: { ManagedBy: 'SecureDashboard' },
  template: 'hardened', assign_public_ip: true, ssm_session_manager: true, detailed_monitoring: true, termination_protection: false,
  restrict_egress: true, root_volume_gb: 20, data_classification: 'internal', environment: 'production', owner: '',
};
const IAM_DEFAULTS = {
  role_name: 'cp-app-role', service_principal: 'ec2.amazonaws.com', allowed_actions: ['s3:GetObject', 's3:PutObject', 's3:ListBucket'],
  allowed_resources: ['arn:aws:s3:::cp-*/*', 'arn:aws:s3:::cp-*'], enforce_mfa: true, max_session_duration: 3600,
  tags: { ManagedBy: 'SecureDashboard', SecurityBaseline: 'LeastPrivilege' }, template: 'hardened', permission_preset: 'custom', description: '',
  trust_type: 'service', confused_deputy: true, permissions_boundary: true, require_tls: true, restrict_region: false, region: 'us-east-1',
  create_instance_profile: false, data_classification: 'internal', environment: 'production', owner: '',
};

export class ValidationError extends Error {
  constructor(problems) {
    super(problems.join('; '));
    this.problems = problems;
  }
}

export function s3Request(body) {
  const r = { ...S3_DEFAULTS, ...body, tags: { ...S3_DEFAULTS.tags, ...(body.tags || {}) } };
  const problems = [];
  if (!/^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/.test(r.bucket_name || '')) problems.push('bucket_name: String should match pattern for a valid S3 bucket name (3-63 chars, lowercase letters, numbers, dots, hyphens)');
  if (problems.length) throw new ValidationError(problems);
  return r;
}

export function ec2Request(body) {
  const r = { ...EC2_DEFAULTS, ...body, tags: { ...EC2_DEFAULTS.tags, ...(body.tags || {}) } };
  const problems = [];
  if (typeof r.instance_name !== 'string' || r.instance_name.length < 3 || r.instance_name.length > 64) problems.push('instance_name: String should have 3 to 64 characters');
  if (!(r.root_volume_gb >= 8 && r.root_volume_gb <= 200)) problems.push('root_volume_gb: Input should be between 8 and 200');
  if (problems.length) throw new ValidationError(problems);
  return r;
}

export function iamRequest(body) {
  const r = { ...IAM_DEFAULTS, ...body, tags: { ...IAM_DEFAULTS.tags, ...(body.tags || {}) } };
  const problems = [];
  if (typeof r.role_name !== 'string' || r.role_name.length < 3 || r.role_name.length > 64) problems.push('role_name: String should have 3 to 64 characters');
  if (!(r.max_session_duration >= 3600 && r.max_session_duration <= 43200)) problems.push('max_session_duration: Input should be between 3600 and 43200');
  if (problems.length) throw new ValidationError(problems);
  return r;
}

// ═════════════════════════════════════════════════════════════
// S3
// ═════════════════════════════════════════════════════════════
export function mergeS3(r) {
  const tags = { ...r.tags, Environment: r.environment, DataClassification: r.data_classification };
  if (r.owner.trim()) tags.Owner = r.owner.trim();
  const cfg = {
    versioning_enabled: r.versioning_enabled, encryption_algorithm: r.encryption_algorithm, block_public_access: r.block_public_access,
    access_logging_enabled: r.access_logging_enabled, enforce_https: r.enforce_https, ownership_enforced: r.ownership_enforced,
    min_tls_12: r.min_tls_12, lifecycle_enabled: r.lifecycle_enabled, deny_unencrypted_uploads: r.deny_unencrypted_uploads,
    tags, template: r.template, bucket_name: r.bucket_name, region: r.region, data_classification: r.data_classification,
    environment: r.environment, owner: r.owner, logging_target_bucket: r.logging_target_bucket || `${r.bucket_name}-access-logs`,
  };
  cfg.security_score = scoreControls('s3', cfg);
  return cfg;
}

export function s3BucketPolicy(cfg) {
  const bucket = cfg.bucket_name;
  const resources = [`arn:aws:s3:::${bucket}`, `arn:aws:s3:::${bucket}/*`];
  const statements = [];
  if (cfg.enforce_https !== false) statements.push({ Sid: 'DenyNonHTTPS', Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: resources, Condition: { Bool: { 'aws:SecureTransport': 'false' } } });
  if (cfg.min_tls_12) statements.push({ Sid: 'DenyTLSBelow12', Effect: 'Deny', Principal: '*', Action: 's3:*', Resource: resources, Condition: { NumericLessThan: { 's3:TlsVersion': '1.2' } } });
  if (cfg.deny_unencrypted_uploads) statements.push({ Sid: 'DenyUnencryptedUploads', Effect: 'Deny', Principal: '*', Action: 's3:PutObject', Resource: `arn:aws:s3:::${bucket}/*`, Condition: { StringNotEquals: { 's3:x-amz-server-side-encryption': cfg.encryption_algorithm || 'AES256' } } });
  return statements.length ? { Version: '2012-10-17', Statement: statements } : null;
}

export function validateS3(r) {
  const m = [];
  if (!r.block_public_access) m.push(msg('error', 'block_public_access', 'Disabling Block Public Access is not allowed. S3 buckets must have public access blocked to prevent accidental data exposure.'));
  if (!['AES256', 'aws:kms'].includes(r.encryption_algorithm)) m.push(msg('error', 'encryption_algorithm', `Unsupported encryption algorithm '${r.encryption_algorithm}'. Use 'AES256' (SSE-S3) or 'aws:kms' (SSE-KMS).`));
  if (!r.enforce_https) m.push(msg('error', 'enforce_https', 'HTTPS enforcement cannot be disabled. All bucket access must use TLS to protect data in transit.'));
  if (!r.ownership_enforced) m.push(msg('error', 'ownership_enforced', 'Object ACLs cannot be enabled. Access must be governed by policies only (BucketOwnerEnforced) so individual objects can\'t be made public.'));

  if (!CLASSIFICATIONS.includes(r.data_classification)) {
    m.push(msg('error', 'data_classification', `Unknown data classification '${r.data_classification}'. Use one of: ${CLASSIFICATIONS.join(', ')}.`));
  } else if (r.data_classification === 'restricted') {
    if (r.encryption_algorithm !== 'aws:kms') m.push(msg('error', 'encryption_algorithm', 'Restricted data requires SSE-KMS encryption.'));
    if (!r.versioning_enabled) m.push(msg('error', 'versioning_enabled', 'Restricted data requires versioning so it can be recovered.'));
    if (!r.access_logging_enabled) m.push(msg('error', 'access_logging_enabled', 'Restricted data requires access logging for auditability.'));
  } else if (r.data_classification === 'confidential' && r.encryption_algorithm !== 'aws:kms') {
    m.push(msg('warning', 'encryption_algorithm', 'Confidential data should use SSE-KMS rather than SSE-S3 for key-level audit and control.'));
  }
  if (r.deny_unencrypted_uploads && r.encryption_algorithm === 'aws:kms') m.push(msg('warning', 'deny_unencrypted_uploads', 'With SSE-KMS, clients must send the x-amz-server-side-encryption: aws:kms header on every upload or it will be rejected.'));

  if (!r.min_tls_12) m.push(msg('warning', 'min_tls_12', 'TLS 1.0 and 1.1 are still accepted. Enable the TLS 1.2 minimum unless a legacy client needs them.'));
  if (!r.lifecycle_enabled) m.push(msg('warning', 'lifecycle_enabled', 'No lifecycle rules: failed uploads and old object versions will accumulate and cost money.'));
  if (!r.owner.trim()) m.push(msg('warning', 'owner', 'No owner tag. Tag an owning team so someone is accountable for this bucket.'));
  if (!r.versioning_enabled) m.push(msg('warning', 'versioning_enabled', 'Versioning is disabled. This means deleted or overwritten objects cannot be recovered. Consider keeping it enabled.'));
  if (!r.access_logging_enabled) m.push(msg('warning', 'access_logging_enabled', 'Access logging is disabled. Without logs, it is harder to audit who accessed the bucket. Consider keeping it enabled.'));
  return m;
}

// ═════════════════════════════════════════════════════════════
// EC2
// ═════════════════════════════════════════════════════════════
export const RESTRICTED_EGRESS = [['tcp', 443], ['tcp', 80], ['tcp', 53], ['udp', 53]];

export function mergeEC2(r) {
  const tags = { ...r.tags, Name: r.instance_name, Environment: r.environment, DataClassification: r.data_classification };
  if (r.owner.trim()) tags.Owner = r.owner.trim();
  const cfg = {
    instance_type: r.instance_type, encrypted_ebs: r.encrypted_ebs, imdsv2_required: r.imdsv2_required, iam_instance_profile: r.iam_instance_profile,
    ssh_allowed_cidrs: [...r.ssh_allowed_cidrs], tags, template: r.template, instance_name: r.instance_name, region: r.region, ami_id: r.ami_id,
    assign_public_ip: r.assign_public_ip, ssm_session_manager: r.ssm_session_manager, detailed_monitoring: r.detailed_monitoring,
    termination_protection: r.termination_protection, restrict_egress: r.restrict_egress, root_volume_gb: r.root_volume_gb,
    data_classification: r.data_classification, environment: r.environment, owner: r.owner,
  };
  cfg.security_score = scoreControls('ec2', cfg);
  return cfg;
}

function parseCidr(c) {
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:\/(\d{1,2}))?$/.exec(c);
  if (v4) {
    const o = v4.slice(1, 5).map(Number);
    const prefix = v4[5] === undefined ? 32 : Number(v4[5]);
    if (o.some((n) => n > 255) || prefix > 32) return null;
    return { v: 4, o, prefix };
  }
  const v6 = /^[0-9a-fA-F:]+(?:\/(\d{1,3}))?$/.exec(c);
  if (v6 && c.includes(':')) {
    const prefix = v6[1] === undefined ? 128 : Number(v6[1]);
    return prefix <= 128 ? { v: 6, prefix, text: c } : null;
  }
  return null;
}

const isPrivate = (p) => {
  if (!p) return false;
  if (p.v === 6) return /^(fc|fd|fe80|::1)/i.test(p.text);
  const [a, b] = p.o;
  return a === 10 || a === 127 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254);
};

export function validateEC2(r) {
  const m = [];
  for (const cidr of r.ssh_allowed_cidrs) {
    if (['0.0.0.0/0', '::/0'].includes(cidr.trim())) {
      m.push(msg('error', 'ssh_allowed_cidrs', `Opening SSH access to '${cidr.trim()}' (the entire internet) is strictly forbidden. Specify a restricted corporate CIDR (e.g., 10.0.0.0/16 or your specific IP /32).`));
    }
  }
  if (!r.encrypted_ebs) m.push(msg('error', 'encrypted_ebs', 'Disabling EBS volume encryption is not allowed. All EC2 storage volumes must be encrypted at rest to safeguard data.'));
  if (!r.imdsv2_required) m.push(msg('error', 'imdsv2_required', 'Disabling IMDSv2 is strictly blocked. IMDSv1 is vulnerable to SSRF credential theft. IMDSv2 session tokens are mandatory.'));

  for (const cidr of r.ssh_allowed_cidrs) {
    const c = cidr.trim();
    if (!c || ['0.0.0.0/0', '::/0'].includes(c)) continue;
    const p = parseCidr(c);
    if (!p) {
      m.push(msg('error', 'ssh_allowed_cidrs', `'${c}' is not a valid CIDR block. Use a form like 203.0.113.25/32 or 10.0.0.0/16.`));
      continue;
    }
    const min = p.v === 4 ? 8 : 32;
    if (p.prefix < min) m.push(msg('error', 'ssh_allowed_cidrs', `'${c}' is effectively the whole internet. Use a narrower range (at least /${min}).`));
  }

  if (!CLASSIFICATIONS.includes(r.data_classification)) {
    m.push(msg('error', 'data_classification', `Unknown data classification '${r.data_classification}'. Use one of: ${CLASSIFICATIONS.join(', ')}.`));
  } else if (r.data_classification === 'restricted') {
    if (r.assign_public_ip) m.push(msg('error', 'assign_public_ip', 'Restricted workloads must not have a public IP address.'));
    if (!r.restrict_egress) m.push(msg('error', 'restrict_egress', 'Restricted workloads require outbound traffic to be restricted.'));
  }

  const publicSsh = r.ssh_allowed_cidrs.map((c) => c.trim()).filter((c) => c && !['0.0.0.0/0', '::/0'].includes(c) && parseCidr(c) && !isPrivate(parseCidr(c)));
  if (r.assign_public_ip && publicSsh.length) m.push(msg('warning', 'ssh_allowed_cidrs', `SSH is reachable from the public internet for ${publicSsh.join(', ')}. Prefer Session Manager and an empty SSH list.`));
  if (r.data_classification === 'confidential' && r.assign_public_ip) m.push(msg('warning', 'assign_public_ip', 'Confidential workloads should not have a public IP address.'));
  if (!r.assign_public_ip && r.ssm_session_manager) m.push(msg('warning', 'assign_public_ip', 'With no public IP, Session Manager only connects if the VPC has a NAT gateway or SSM VPC endpoints.'));
  if (!r.ssm_session_manager && !r.ssh_allowed_cidrs.some((c) => c.trim())) m.push(msg('warning', 'ssm_session_manager', 'No SSH CIDRs and no Session Manager: there will be no way to log in to this instance.'));
  if (!r.restrict_egress) m.push(msg('warning', 'restrict_egress', 'Outbound traffic is unrestricted. A compromised instance could reach any host on any port.'));
  if (!r.detailed_monitoring) m.push(msg('warning', 'detailed_monitoring', 'Detailed monitoring is off: metrics are 5-minute averages, which can hide short incidents.'));
  if (!r.owner.trim()) m.push(msg('warning', 'owner', 'No owner tag. Tag an owning team so someone is accountable for this instance.'));
  if (['2xlarge', '4xlarge', '8xlarge', 'metal', 'p3', 'p4', 'g4', 'g5'].some((t) => r.instance_type.toLowerCase().includes(t))) m.push(msg('warning', 'instance_type', `Selected instance type '${r.instance_type}' is high-cost. Ensure this workload requires heavy compute resources.`));
  if (!r.iam_instance_profile || !r.iam_instance_profile.trim()) m.push(msg('warning', 'iam_instance_profile', 'No IAM instance profile specified. Running EC2 instances without an IAM role often tempts users to store static AWS credentials on disk.'));
  return m;
}

// ═════════════════════════════════════════════════════════════
// IAM
// ═════════════════════════════════════════════════════════════
const ESCALATION = [
  'iam:CreateAccessKey', 'iam:CreateLoginProfile', 'iam:UpdateLoginProfile', 'iam:PutRolePolicy', 'iam:PutUserPolicy', 'iam:PutGroupPolicy',
  'iam:AttachRolePolicy', 'iam:AttachUserPolicy', 'iam:AttachGroupPolicy', 'iam:CreatePolicy', 'iam:CreatePolicyVersion', 'iam:SetDefaultPolicyVersion',
  'iam:UpdateAssumeRolePolicy', 'iam:AddUserToGroup', 'iam:CreateUser', 'iam:CreateRole', 'iam:PutRolePermissionsBoundary',
  'iam:DeleteRolePermissionsBoundary', 'iam:PutUserPermissionsBoundary', 'iam:DeleteUserPermissionsBoundary', 'organizations:*', 'account:*',
].map((a) => a.toLowerCase());
const GLOBAL_SERVICES = new Set(['iam', 'sts', 'route53', 'cloudfront', 'organizations', 'account', 'waf', 'budgets']);
const SOURCE_ACCOUNT_SERVICES = new Set(['ecs-tasks.amazonaws.com']);

const globToRegex = (g) => new RegExp(`^${g.replace(/[.+^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*').replace(/\?/g, '.')}$`, 'i');
const matchingEscalation = (action) => {
  const low = action.toLowerCase();
  return ESCALATION.find((esc) => low === esc || globToRegex(low).test(esc) || globToRegex(esc).test(low)) || null;
};

export function iamTrustPolicy({ service_principal, trust_type, confused_deputy, enforce_mfa }, account = ACCOUNT_ID) {
  let statement;
  if (trust_type === 'account_users') {
    statement = { Effect: 'Allow', Principal: { AWS: `arn:aws:iam::${account}:root` }, Action: 'sts:AssumeRole' };
    if (enforce_mfa) statement.Condition = { Bool: { 'aws:MultiFactorAuthPresent': 'true' } };
  } else {
    statement = { Effect: 'Allow', Principal: { Service: service_principal }, Action: 'sts:AssumeRole' };
    if (confused_deputy && SOURCE_ACCOUNT_SERVICES.has(service_principal)) statement.Condition = { StringEquals: { 'aws:SourceAccount': account } };
  }
  return { Version: '2012-10-17', Statement: [statement] };
}

export function iamPermissionsPolicy(r) {
  const allow = { Sid: 'LeastPrivilegeAppAccess', Effect: 'Allow', Action: r.allowed_actions, Resource: r.allowed_resources };
  if (r.restrict_region) allow.Condition = { StringEquals: { 'aws:RequestedRegion': r.region } };
  const statements = [allow];
  if (r.require_tls) statements.push({ Sid: 'DenyInsecureTransport', Effect: 'Deny', Action: '*', Resource: '*', Condition: { Bool: { 'aws:SecureTransport': 'false' } } });
  return { Version: '2012-10-17', Statement: statements };
}

export function iamBoundaryPolicy() {
  return {
    Version: '2012-10-17',
    Statement: [
      { Sid: 'AllowCommonWorkloadServices', Effect: 'Allow', Action: ['s3:*', 'logs:*', 'cloudwatch:*', 'sqs:*', 'sns:*', 'dynamodb:*', 'secretsmanager:GetSecretValue', 'secretsmanager:DescribeSecret', 'ssm:Get*', 'ssm:Describe*', 'ssm:List*', 'kms:Decrypt', 'kms:Encrypt', 'kms:GenerateDataKey', 'kms:DescribeKey', 'xray:Put*', 'lambda:InvokeFunction', 'events:PutEvents', 'ec2:Describe*', 'sts:GetCallerIdentity'], Resource: '*' },
      { Sid: 'DenyIdentityAndAccountManagement', Effect: 'Deny', Action: ['iam:*', 'organizations:*', 'account:*', 'sts:AssumeRole', 'billing:*', 'aws-portal:*'], Resource: '*' },
    ],
  };
}

export function mergeIAM(r) {
  const tags = { ...r.tags, Environment: r.environment, DataClassification: r.data_classification };
  if (r.owner.trim()) tags.Owner = r.owner.trim();
  const cfg = {
    service_principal: r.service_principal, allowed_actions: [...r.allowed_actions], allowed_resources: [...r.allowed_resources],
    enforce_mfa: r.enforce_mfa, max_session_duration: r.max_session_duration, tags, template: r.template, permission_preset: r.permission_preset,
    role_name: r.role_name, description: r.description, trust_type: r.trust_type, confused_deputy: r.confused_deputy,
    permissions_boundary: r.permissions_boundary, require_tls: r.require_tls, restrict_region: r.restrict_region, region: r.region,
    create_instance_profile: r.create_instance_profile, data_classification: r.data_classification, environment: r.environment, owner: r.owner,
  };
  cfg.policy_document = iamPermissionsPolicy(r);
  cfg.trust_policy = iamTrustPolicy(r);
  if (r.permissions_boundary) cfg.boundary_policy = iamBoundaryPolicy();
  cfg.security_score = scoreControls('iam', cfg);
  return cfg;
}

export function validateIAM(r) {
  const m = [];
  const services = new Set();
  for (const raw of r.allowed_actions) {
    const act = raw.trim();
    if (act === '*' || act === '*:*' || act.endsWith(':*')) {
      m.push(msg('error', 'allowed_actions', `Wildcard action '${act}' is strictly forbidden. Least-privilege requires explicit API actions (e.g., 's3:GetObject', not 's3:*').`));
      continue;
    }
    if (!/^[A-Za-z0-9-]+:[A-Za-z0-9*?]+$/.test(act)) {
      m.push(msg('error', 'allowed_actions', `'${act}' is not a valid action. Use the form service:Action, e.g. s3:GetObject.`));
      continue;
    }
    services.add(act.split(':')[0].toLowerCase());
    const esc = matchingEscalation(act);
    if (esc) {
      m.push(msg('error', 'allowed_actions', `'${act}' would let this role grant itself more access (${esc}). Privilege-escalation actions are not allowed.`));
      continue;
    }
    if (act.includes('*') || act.includes('?')) m.push(msg('warning', 'allowed_actions', `'${act}' is a partial wildcard and may grant more than you intend. Prefer listing exact actions.`));
    if (act.toLowerCase() === 'iam:passrole') m.push(msg('warning', 'allowed_actions', 'iam:PassRole lets the role hand its permissions to other services. Scope its resource to specific role ARNs.'));
    if (act.toLowerCase() === 'sts:assumerole') m.push(msg('warning', 'allowed_actions', 'sts:AssumeRole allows role chaining. Scope its resource to the exact roles it may assume.'));
  }
  for (const raw of r.allowed_resources) {
    const res = raw.trim();
    if (res === '*') m.push(msg('error', 'allowed_resources', "Wildcard resource '*' is strictly forbidden. Policies must scope permissions to specific resource ARNs or ARN prefixes."));
    else if (!res.startsWith('arn:')) m.push(msg('error', 'allowed_resources', `'${res}' is not an ARN. Resources must look like arn:aws:s3:::my-bucket/*.`));
    else if (/^arn:aws[a-z-]*:[a-z0-9-]+:[^:]*:[^:]*:\*$/.test(res)) m.push(msg('warning', 'allowed_resources', `'${res}' covers every resource of that service. Narrow it to a name prefix such as cp-*.`));
  }
  if (!['service', 'account_users'].includes(r.trust_type)) m.push(msg('error', 'trust_type', 'Trusted entity must be an AWS service or users in this account.'));
  if (!CLASSIFICATIONS.includes(r.data_classification)) {
    m.push(msg('error', 'data_classification', `Unknown data classification '${r.data_classification}'. Use one of: ${CLASSIFICATIONS.join(', ')}.`));
  } else if (r.data_classification === 'restricted') {
    if (!r.permissions_boundary) m.push(msg('error', 'permissions_boundary', 'Restricted data requires the permissions boundary.'));
    if (!r.require_tls) m.push(msg('error', 'require_tls', 'Restricted data requires TLS to be enforced.'));
    if (!r.restrict_region) m.push(msg('error', 'restrict_region', 'Restricted data requires the role to be limited to one region.'));
  }
  if (r.max_session_duration > 14400) m.push(msg('warning', 'max_session_duration', `Session duration of ${Math.floor(r.max_session_duration / 3600)} hours is high. Recommend 1 hour (3600s) for temporary privilege containment.`));
  if (r.trust_type === 'account_users' && !r.enforce_mfa) m.push(msg('warning', 'enforce_mfa', 'People can assume this role without multi-factor authentication. High-assurance roles should require MFA.'));
  if (!r.permissions_boundary) m.push(msg('warning', 'permissions_boundary', "No permissions boundary: nothing caps this role's access if its policy is later widened."));
  if (!r.require_tls) m.push(msg('warning', 'require_tls', 'Requests made without TLS are not blocked for this role.'));
  const globals = [...services].filter((s) => GLOBAL_SERVICES.has(s)).sort();
  if (r.restrict_region && globals.length) m.push(msg('warning', 'restrict_region', `The region lock will break global services (${globals.join(', ')}); they don't report a region.`));
  if (r.create_instance_profile && r.trust_type === 'service' && r.service_principal !== 'ec2.amazonaws.com') m.push(msg('warning', 'create_instance_profile', 'An instance profile is only useful for roles trusted by Amazon EC2.'));
  if (!r.owner.trim()) m.push(msg('warning', 'owner', 'No owner tag. Tag an owning team so someone is accountable for this role.'));
  return m;
}
