import React, { useState } from 'react';
import { AlertCircle, ArrowRight } from 'lucide-react';
import { api } from '../api/client';
import DryRunModal from './DryRunModal';
import { ControlsChecklist, TemplatePicker, useCatalog } from './TemplateControls';
import { Field, RegionSelect, Spinner } from './ui';
import { useProvisioner } from './useProvisioner';

const NAME_RE = /^[A-Za-z0-9+=,.@_-]{3,64}$/;
const split = (s) => s.split(',').map((x) => x.trim()).filter(Boolean);

const HARDENED = {
  template: 'hardened',
  permissions_boundary: true,
  require_tls: true,
  restrict_region: false,
  confused_deputy: true,
  enforce_mfa: true,
  data_classification: 'internal',
};

export default function IAMForm({ onResourceCreated, defaultRegion = 'us-east-1' }) {
  const { catalog, error: catalogError } = useCatalog('iam');
  const [form, setForm] = useState({
    role_name: '',
    description: '',
    trust_type: 'service',
    service_principal: 'ec2.amazonaws.com',
    permission_preset: 's3_rw',
    allowed_actions: 's3:GetObject, s3:PutObject, s3:ListBucket',
    allowed_resources: 'arn:aws:s3:::cp-*, arn:aws:s3:::cp-*/*',
    max_session_duration: 3600,
    region: defaultRegion || 'us-east-1',
    create_instance_profile: false,
    environment: 'production',
    owner: '',
    ...HARDENED,
  });
  const set = (patch) => setForm((f) => ({ ...f, ...patch }));

  const name = form.role_name.trim();
  const nameValid = NAME_RE.test(name);
  const presets = catalog?.presets || [];
  const activePreset = presets.find((p) => p.id === form.permission_preset);

  const applyPreset = (id) => {
    const p = presets.find((x) => x.id === id);
    if (!p) return set({ permission_preset: id });
    if (id === 'custom') return set({ permission_preset: id });
    set({ permission_preset: id, allowed_actions: p.actions.join(', '), allowed_resources: p.resources.join(', ') });
  };

  const prov = useProvisioner({
    service: api.iam,
    label: 'IAM role',
    buildPayload: () => ({
      ...form,
      role_name: name,
      owner: form.owner.trim(),
      description: form.description.trim(),
      allowed_actions: split(form.allowed_actions),
      allowed_resources: split(form.allowed_resources),
      max_session_duration: Number(form.max_session_duration),
    }),
    onCreated: onResourceCreated,
    onReset: () => set({ role_name: '', description: '' }),
  });

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Create a least-privilege IAM role</h2>
          <p>Start from a security template, say what the role must do, and review the trust and permissions policies before anything is created.</p>
        </div>
      </div>
      <div className="card-body">
        {(prov.error || catalogError) && (
          <div className="callout callout-error" style={{ marginBottom: '1rem' }}>
            <AlertCircle size={16} />
            <span>{prov.error || `Could not load templates: ${catalogError}`}</span>
          </div>
        )}

        <div className="step-head"><span className="step-num">1</span><div><h3>Choose a security template</h3><p>Sets the permissions boundary, TLS and region rules below. You can still adjust individual controls.</p></div></div>
        <TemplatePicker catalog={catalog} form={form} onPick={(t) => set({ ...t.values, template: t.id })} />

        <div className="step-head"><span className="step-num">2</span><div><h3>What should the role do?</h3><p>Pick a use case to fill in the permissions, or choose Custom.</p></div></div>
        <div className="form-grid">
          <Field label="Role name" htmlFor="iam-role-name" required hint="Must not already exist in the account.">
            <input id="iam-role-name" className={`input ${name && !nameValid ? 'invalid' : ''}`} value={form.role_name} onChange={(e) => set({ role_name: e.target.value })} placeholder="cp-api-service-role" autoComplete="off" />
            {name && !nameValid && <span className="hint" style={{ color: 'var(--danger)' }}>3–64 characters: letters, numbers and + = , . @ _ -</span>}
          </Field>
          <Field label="Use case" htmlFor="iam-preset" hint={activePreset?.description}>
            <select id="iam-preset" className="select" value={form.permission_preset} onChange={(e) => applyPreset(e.target.value)}>
              {(presets.length ? presets : [{ id: 'custom', name: 'Custom' }]).map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
            </select>
          </Field>
          <Field label="Who can use this role" htmlFor="iam-trust" hint={form.trust_type === 'service' ? 'An AWS service assumes the role (typical for apps).' : 'People and roles in this AWS account assume it (MFA can be required).'}>
            <select id="iam-trust" className="select" value={form.trust_type} onChange={(e) => set({ trust_type: e.target.value })}>
              <option value="service">An AWS service</option>
              <option value="account_users">People in this account</option>
            </select>
          </Field>
          {form.trust_type === 'service' ? (
            <Field label="AWS service" htmlFor="iam-principal">
              <select id="iam-principal" className="select" value={form.service_principal} onChange={(e) => set({ service_principal: e.target.value })}>
                <option value="ec2.amazonaws.com">Amazon EC2</option>
                <option value="lambda.amazonaws.com">AWS Lambda</option>
                <option value="ecs-tasks.amazonaws.com">Amazon ECS tasks</option>
              </select>
            </Field>
          ) : (
            <Field label="Sign-in requirement" hint="Controlled by the “MFA to assume the role” switch below.">
              <input className="input" value={form.enforce_mfa ? 'MFA required' : 'No MFA required'} disabled readOnly />
            </Field>
          )}
          <Field className="full" label="Allowed actions" htmlFor="iam-actions" hint="Comma-separated, exact API actions (service:Action). Wildcards and privilege-escalation actions are rejected.">
            <input id="iam-actions" className="input mono" value={form.allowed_actions} onChange={(e) => set({ allowed_actions: e.target.value, permission_preset: 'custom' })} />
          </Field>
          <Field className="full" label="Allowed resources (ARNs)" htmlFor="iam-resources" hint="Comma-separated ARNs. For S3 include both the bucket and its objects (…/*).">
            <input id="iam-resources" className="input mono" value={form.allowed_resources} onChange={(e) => set({ allowed_resources: e.target.value, permission_preset: 'custom' })} />
          </Field>
          <Field className="full" label="Description (optional)" htmlFor="iam-description">
            <input id="iam-description" className="input" value={form.description} maxLength={200} onChange={(e) => set({ description: e.target.value })} placeholder="What this role is used for" />
          </Field>
          <Field label="Max session duration" htmlFor="iam-duration" hint="AWS allows 1 to 12 hours.">
            <select id="iam-duration" className="select" value={form.max_session_duration} onChange={(e) => set({ max_session_duration: Number(e.target.value) })}>
              <option value={3600}>1 hour (recommended)</option>
              <option value={7200}>2 hours</option>
              <option value={14400}>4 hours</option>
              <option value={43200}>12 hours</option>
            </select>
          </Field>
          {form.restrict_region && (
            <Field label="Allowed region" htmlFor="iam-region" hint="The role's permissions only apply in this region.">
              <RegionSelect id="iam-region" value={form.region} onChange={(region) => set({ region })} />
            </Field>
          )}
          <Field label="Data classification" htmlFor="iam-classification" hint="“Restricted” requires the boundary, TLS and a region lock.">
            <select id="iam-classification" className="select" value={form.data_classification} onChange={(e) => set({ data_classification: e.target.value })}>
              {(catalog?.classifications || ['public-approved', 'internal', 'confidential', 'restricted']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Environment" htmlFor="iam-environment">
            <select id="iam-environment" className="select" value={form.environment} onChange={(e) => set({ environment: e.target.value })}>
              {(catalog?.environments || ['production', 'staging', 'development']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Owner (team or person)" htmlFor="iam-owner" hint="Becomes the Owner tag.">
            <input id="iam-owner" className="input" value={form.owner} onChange={(e) => set({ owner: e.target.value })} placeholder="platform-team" autoComplete="off" />
          </Field>
        </div>

        <div className="step-head"><span className="step-num">3</span><div><h3>Security controls</h3><p>Locked controls can’t be switched off. Everything else is yours to tune.</p></div></div>
        <ControlsChecklist catalog={catalog} form={form} onToggle={(k, v) => set({ [k]: v })} />

        <div className="row spread wrap" style={{ marginTop: '1.5rem' }}>
          <span className="small muted">The review step shows the exact trust policy, permissions policy and boundary.</span>
          <button id="iam-review-btn" className="btn btn-primary" onClick={prov.review} disabled={!name || !nameValid || prov.loading}>
            {prov.loading ? <Spinner /> : null} Review &amp; deploy <ArrowRight size={15} />
          </button>
        </div>
      </div>

      <DryRunModal isOpen={prov.open} onClose={() => prov.setOpen(false)} onConfirm={prov.deploy} title="Review: IAM role" data={prov.previewData} isDeploying={prov.deploying} />
    </div>
  );
}
