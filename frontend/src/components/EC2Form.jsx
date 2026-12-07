import React, { useEffect, useState } from 'react';
import { AlertCircle, ArrowRight } from 'lucide-react';
import { api } from '../api/client';
import { DEMO } from '../demoMode';
import DryRunModal from './DryRunModal';
import { ControlsChecklist, TemplatePicker, useCatalog } from './TemplateControls';
import { Field, RegionSelect, Spinner } from './ui';
import { useProvisioner } from './useProvisioner';

const NAME_RE = /^[A-Za-z0-9][A-Za-z0-9._-]{2,62}$/;

const HARDENED = {
  template: 'hardened',
  assign_public_ip: true,
  ssm_session_manager: true,
  instance_connect: false,
  detailed_monitoring: true,
  termination_protection: false,
  restrict_egress: true,
  ssh_allowed_cidrs: '10.0.0.0/16',
  data_classification: 'internal',
};

const splitCidrs = (s) => s.split(',').map((c) => c.trim()).filter(Boolean);

export default function EC2Form({ onResourceCreated, defaultRegion = 'us-east-1' }) {
  const { catalog, error: catalogError } = useCatalog('ec2');
  const [form, setForm] = useState({
    instance_name: '',
    region: defaultRegion || 'us-east-1',
    instance_type: 't3.micro',
    ami_id: '',
    root_volume_gb: 20,
    encrypted_ebs: true,
    imdsv2_required: true,
    iam_instance_profile: 'cp-ec2-profile',
    environment: 'production',
    owner: '',
    ...HARDENED,
  });
  const set = (patch) => setForm((f) => ({ ...f, ...patch }));

  useEffect(() => {
    if (defaultRegion) set({ region: defaultRegion });
  }, [defaultRegion]);

  const name = form.instance_name.trim();
  const nameValid = NAME_RE.test(name);

  const pickTemplate = (t) => {
    const values = { ...t.values, template: t.id };
    if (Array.isArray(values.ssh_allowed_cidrs)) values.ssh_allowed_cidrs = values.ssh_allowed_cidrs.join(', ');
    set(values);
  };

  const p = useProvisioner({
    service: api.ec2,
    label: 'EC2 instance',
    buildPayload: () => ({
      ...form,
      instance_name: name,
      owner: form.owner.trim(),
      root_volume_gb: Number(form.root_volume_gb) || 20,
      ssh_allowed_cidrs: splitCidrs(form.ssh_allowed_cidrs),
      instance_connect: !DEMO && form.assign_public_ip && form.instance_connect,
    }),
    onCreated: onResourceCreated,
    onReset: () => set({ instance_name: '' }),
  });

  // The checklist/picker compare against array-valued template values.
  const formForCatalog = { ...form, ssh_allowed_cidrs: splitCidrs(form.ssh_allowed_cidrs) };

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Launch a hardened EC2 instance</h2>
          <p>Start from a security template, then review every control and the exact configuration before anything is launched.</p>
        </div>
      </div>
      <div className="card-body">
        {(p.error || catalogError) && (
          <div className="callout callout-error" style={{ marginBottom: '1rem' }}>
            <AlertCircle size={16} />
            <span>{p.error || `Could not load templates: ${catalogError}`}</span>
          </div>
        )}

        <div className="step-head"><span className="step-num">1</span><div><h3>Choose a security template</h3><p>Sets networking, access and protection defaults. You can still adjust individual controls.</p></div></div>
        <TemplatePicker catalog={catalog} form={formForCatalog} onPick={pickTemplate} />

        <div className="step-head"><span className="step-num">2</span><div><h3>Instance details</h3></div></div>
        <div className="form-grid">
          <Field label="Instance name" htmlFor="ec2-name" required hint="Also names the dedicated security group (“<name>-sg”).">
            <input id="ec2-name" className={`input ${name && !nameValid ? 'invalid' : ''}`} value={form.instance_name} onChange={(e) => set({ instance_name: e.target.value })} placeholder="cp-web-node" autoComplete="off" />
            {name && !nameValid && <span className="hint" style={{ color: 'var(--danger)' }}>3–63 characters: letters, numbers, dots, hyphens or underscores.</span>}
          </Field>
          <Field label="Region" htmlFor="ec2-region">
            <RegionSelect id="ec2-region" value={form.region} onChange={(region) => set({ region })} />
          </Field>
          <Field label="Instance type" htmlFor="ec2-type" hint="t3.micro is free-tier eligible in many accounts.">
            <select id="ec2-type" className="select" value={form.instance_type} onChange={(e) => set({ instance_type: e.target.value })}>
              <option value="t3.micro">t3.micro — 2 vCPU, 1 GiB</option>
              <option value="t3.small">t3.small — 2 vCPU, 2 GiB</option>
              <option value="t3.medium">t3.medium — 2 vCPU, 4 GiB</option>
              <option value="t3.large">t3.large — 2 vCPU, 8 GiB</option>
              <option value="c5.large">c5.large — compute optimized</option>
            </select>
          </Field>
          <Field label="Root volume (GiB)" htmlFor="ec2-volume" hint="Encrypted gp3 volume, 8–200 GiB.">
            <input id="ec2-volume" className="input" type="number" min={8} max={200} value={form.root_volume_gb} onChange={(e) => set({ root_volume_gb: e.target.value })} />
          </Field>
          <Field className="full" label="SSH access (CIDR blocks)" htmlFor="ec2-ssh-cidr" hint="Comma-separated, e.g. 203.0.113.25/32. 0.0.0.0/0 is rejected. Leave empty to omit CIDR-based SSH.">
            <input id="ec2-ssh-cidr" className="input mono" value={form.ssh_allowed_cidrs} onChange={(e) => set({ ssh_allowed_cidrs: e.target.value })} placeholder="(no CIDR rules)" />
          </Field>
          <Field label="Machine image (AMI)" htmlFor="ec2-ami" hint="Empty = latest Amazon Linux 2023 in the region.">
            <input id="ec2-ami" className="input" value={form.ami_id} onChange={(e) => set({ ami_id: e.target.value.trim() })} placeholder="Latest Amazon Linux 2023 (automatic)" autoComplete="off" />
          </Field>
          <Field label="IAM instance profile" htmlFor="ec2-profile" hint="Created if missing. Replaces stored access keys.">
            <input id="ec2-profile" className="input" value={form.iam_instance_profile} onChange={(e) => set({ iam_instance_profile: e.target.value })} />
          </Field>
          <Field label="Data classification" htmlFor="ec2-classification" hint="“Restricted” requires no public IP and restricted egress.">
            <select id="ec2-classification" className="select" value={form.data_classification} onChange={(e) => set({ data_classification: e.target.value })}>
              {(catalog?.classifications || ['public-approved', 'internal', 'confidential', 'restricted']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Environment" htmlFor="ec2-environment">
            <select id="ec2-environment" className="select" value={form.environment} onChange={(e) => set({ environment: e.target.value })}>
              {(catalog?.environments || ['production', 'staging', 'development']).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </Field>
          <Field label="Owner (team or person)" htmlFor="ec2-owner" hint="Becomes the Owner tag.">
            <input id="ec2-owner" className="input" value={form.owner} onChange={(e) => set({ owner: e.target.value })} placeholder="platform-team" autoComplete="off" />
          </Field>
        </div>

        <div className="step-head"><span className="step-num">3</span><div><h3>Security controls</h3><p>Locked controls can’t be switched off. Everything else is yours to tune.</p></div></div>
        <ControlsChecklist catalog={catalog} form={formForCatalog} onToggle={(k, v) => set({ [k]: v })} />
        {!DEMO && form.assign_public_ip && (
          <Field label="EC2 Instance Connect" htmlFor="ec2-instance-connect" hint="Allow browser SSH from the regional AWS-managed prefix list. Connect from the AWS EC2 console.">
            <input id="ec2-instance-connect" type="checkbox" checked={form.instance_connect} onChange={(e) => set({ instance_connect: e.target.checked })} />
          </Field>
        )}

        <div className="row spread wrap" style={{ marginTop: '1.5rem' }}>
          <span className="small muted">A running instance incurs AWS charges until you terminate it in Inventory.</span>
          <button id="ec2-review-btn" className="btn btn-primary" onClick={p.review} disabled={!name || !nameValid || p.loading}>
            {p.loading ? <Spinner /> : null} Review &amp; deploy <ArrowRight size={15} />
          </button>
        </div>
      </div>

      <DryRunModal isOpen={p.open} onClose={() => p.setOpen(false)} onConfirm={p.deploy} title="Review: EC2 instance" data={p.previewData} isDeploying={p.deploying} />
    </div>
  );
}
