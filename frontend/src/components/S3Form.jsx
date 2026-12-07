import React, { useEffect, useState } from 'react';
import { AlertCircle, ArrowRight } from 'lucide-react';
import { api } from '../api/client';
import DryRunModal from './DryRunModal';
import { ControlsChecklist, TemplatePicker, useCatalog } from './TemplateControls';
import { Field, RegionSelect, Spinner } from './ui';
import { useProvisioner } from './useProvisioner';

const NAME_RE = /^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$/;

// Starts as the recommended "Hardened" template (same values the backend serves).
const HARDENED = {
  template: 'hardened',
  encryption_algorithm: 'AES256',
  block_public_access: true,
  enforce_https: true,
  ownership_enforced: true,
  min_tls_12: true,
  deny_unencrypted_uploads: false,
  versioning_enabled: true,
  lifecycle_enabled: true,
  access_logging_enabled: true,
  data_classification: 'internal',
};

export default function S3Form({ onResourceCreated, defaultRegion = 'us-east-1' }) {
  const { catalog, error: catalogError } = useCatalog('s3');
  const [form, setForm] = useState({
    bucket_name: '',
    region: defaultRegion || 'us-east-1',
    environment: 'production',
    owner: '',
    ...HARDENED,
  });
  const set = (patch) => setForm((f) => ({ ...f, ...patch }));

  useEffect(() => {
    if (defaultRegion) set({ region: defaultRegion });
  }, [defaultRegion]);

  const name = form.bucket_name.trim();
  const nameValid = NAME_RE.test(name);

  const p = useProvisioner({
    service: api.s3,
    label: 'S3 bucket',
    buildPayload: () => ({ ...form, bucket_name: name, owner: form.owner.trim() }),
    onCreated: onResourceCreated,
    onReset: () => set({ bucket_name: '' }),
  });

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Create a secure S3 bucket</h2>
          <p>Start from a security template, name the bucket, and review every control before anything is created.</p>
        </div>
      </div>
      <div className="card-body">
        {(p.error || catalogError) && (
          <div className="callout callout-error" style={{ marginBottom: '1rem' }}>
            <AlertCircle size={16} />
            <span>{p.error || `Could not load templates: ${catalogError}`}</span>
          </div>
        )}

        <div className="step-head"><span className="step-num">1</span><div><h3>Choose a security template</h3><p>Sets the encryption, versioning, TLS and upload rules below. You can still adjust individual controls.</p></div></div>
        <TemplatePicker catalog={catalog} form={form} onPick={(t) => set({ ...t.values, template: t.id })} />

        <div className="step-head"><span className="step-num">2</span><div><h3>Bucket details</h3></div></div>
        <div className="form-grid">
          <Field label="Bucket name" htmlFor="s3-bucket-name" required hint="Globally unique across all of AWS. Lowercase letters, numbers, dots and hyphens. Any name works; “cp-” is the suggested prefix.">
            <input id="s3-bucket-name" className={`input ${name && !nameValid ? 'invalid' : ''}`} value={form.bucket_name} onChange={(e) => set({ bucket_name: e.target.value.toLowerCase() })} placeholder="cp-team-reports" autoComplete="off" />
            {name && !nameValid && <span className="hint" style={{ color: 'var(--danger)' }}>3–63 characters: lowercase letters, numbers, dots and hyphens; must start and end with a letter or number.</span>}
          </Field>
          <Field label="Region" htmlFor="s3-region" hint="Where the bucket’s data is stored.">
            <RegionSelect id="s3-region" value={form.region} onChange={(region) => set({ region })} />
          </Field>
          <Field label="Encryption at rest" htmlFor="s3-encryption" hint="SSE-KMS uses the AWS-managed aws/s3 key and gives key-level audit in CloudTrail.">
            <select id="s3-encryption" className="select" value={form.encryption_algorithm} onChange={(e) => set({ encryption_algorithm: e.target.value })}>
              <option value="AES256">SSE-S3 (AES-256)</option>
              <option value="aws:kms">SSE-KMS (aws/s3 key)</option>
            </select>
          </Field>
          <Field label="Data classification" htmlFor="s3-classification" hint="“Restricted” requires KMS, versioning and logging.">
            <select id="s3-classification" className="select" value={form.data_classification} onChange={(e) => set({ data_classification: e.target.value })}>
              {(catalog?.classifications || ['public-approved', 'internal', 'confidential', 'restricted']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Environment" htmlFor="s3-environment">
            <select id="s3-environment" className="select" value={form.environment} onChange={(e) => set({ environment: e.target.value })}>
              {(catalog?.environments || ['production', 'staging', 'development']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Owner (team or person)" htmlFor="s3-owner" hint="Becomes the Owner tag so someone is accountable.">
            <input id="s3-owner" className="input" value={form.owner} onChange={(e) => set({ owner: e.target.value })} placeholder="platform-team" autoComplete="off" />
          </Field>
        </div>

        <div className="step-head"><span className="step-num">3</span><div><h3>Security controls</h3><p>Locked controls can’t be switched off. Everything else is yours to tune.</p></div></div>
        <ControlsChecklist catalog={catalog} form={form} onToggle={(k, v) => set({ [k]: v })} />

        <div className="row spread wrap" style={{ marginTop: '1.5rem' }}>
          <span className="small muted">Next you’ll review the exact configuration and bucket policy before anything is created.</span>
          <button id="s3-review-btn" className="btn btn-primary" onClick={p.review} disabled={!name || !nameValid || p.loading}>
            {p.loading ? <Spinner /> : null} Review &amp; deploy <ArrowRight size={15} />
          </button>
        </div>
      </div>

      <DryRunModal isOpen={p.open} onClose={() => p.setOpen(false)} onConfirm={p.deploy} title="Review: S3 bucket" data={p.previewData} isDeploying={p.deploying} />
    </div>
  );
}
