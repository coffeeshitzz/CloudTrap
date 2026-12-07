import React from 'react';
import { ArrowRight, Check, Database, KeyRound, Server } from 'lucide-react';
import { Badge } from './ui';
import { useAuth } from '../auth';
import { DEMO } from '../demoMode';
import ResourceList from './ResourceList';

const STEPS = [
  { t: 'Configure', d: 'Pick S3, EC2 or IAM and fill in a short form. Only the essentials are asked — the rest is a secure default.' },
  { t: 'Guardrails check', d: 'Your input is validated before anything is created. Dangerous choices (public buckets, open SSH, wildcard IAM) are hard-blocked; weaker-but-allowed choices raise advisories.' },
  { t: 'Review & deploy', d: 'A dry run shows the exact configuration and IAM policy. On confirm, the backend creates the resources in AWS with boto3 and records them.' },
  { t: 'Monitor & remediate', d: 'Detection rules watch for risky changes (CloudTrail events). Each hit becomes an alert you can fix in one click, and everything lands in the audit log.' },
];

const BASELINES = [
  { icon: Database, cls: 's3', title: 'Amazon S3', items: ['All four Block Public Access settings on', 'Default encryption (SSE-S3 or KMS)', 'Policy denying non-HTTPS requests', 'Versioning and access logging', 'Rollback if setup fails midway'] },
  { icon: Server, cls: 'ec2', title: 'Amazon EC2', items: ['IMDSv2 required, hop limit 1', 'Encrypted gp3 root volume', 'Dedicated security group, SSH never open to 0.0.0.0/0', 'IAM instance profile instead of stored keys', 'Latest Amazon Linux 2023 by default'] },
  { icon: KeyRound, cls: 'iam', title: 'AWS IAM', items: ['No wildcard actions or resources', 'Trust policy limited to one AWS service', 'Optional MFA condition in the policy', 'Short sessions (1 hour recommended)', 'Refuses to overwrite an existing role'] },
];

export default function Overview({ go, health, conn, counts, alerts, resources }) {
  const { can } = useAuth();
  const sim = DEMO;
  const connected = DEMO || conn?.status === 'connected';
  const total = counts.s3 + counts.ec2 + counts.iam;
  const open = alerts.filter((a) => a.status === 'open').length;
  const fixed = alerts.filter((a) => a.status === 'remediated').length;

  const checklist = [
    {
      done: connected,
      title: sim ? 'Browser demo is active' : 'Connect an AWS account',
      text: connected
        ? sim
          ? 'You’re using the safe local emulator. Switch to a real account anytime in Settings.'
          : `Connected to account ${conn?.account_id ?? 'your AWS account'} in ${health.region}.`
        : 'Add AWS credentials in Settings.',
      cta: 'Settings',
      to: 'settings',
    },
    { done: total > 0, title: 'Provision your first resource', text: 'Create an S3 bucket, EC2 instance or IAM role from the hardened templates.', cta: 'Provision', to: 'provision' },
    { done: alerts.length > 0, title: 'Try the Threat Lab', text: DEMO ? 'Simulate a risky change and watch the detection rules raise an alert.' : 'Launch a safe, reversible attack and watch the monitor raise an alert.', cta: 'Open Threat Lab', to: 'monitoring', arg: 'lab' },
    { done: fixed > 0, title: 'Remediate an alert', text: 'Use Auto-remediate to reverse the change and restore the secure baseline.', cta: 'View alerts', to: 'monitoring', arg: 'alerts' },
  ];

  return (
    <div className="stack">
      {/* Intro */}
      <div className="card card-pad" style={{ background: 'linear-gradient(135deg,#eef2ff 0%,#ffffff 60%)' }}>
        <div className="row spread wrap" style={{ alignItems: 'flex-start', gap: '1.5rem' }}>
          <div style={{ maxWidth: 680 }}>
            <Badge tone="accent">Secure-by-default cloud provisioning</Badge>
            <h1 style={{ fontSize: '1.7rem', margin: '0.7rem 0 0.4rem' }}>Create AWS infrastructure without creating security debt.</h1>
            <p className="muted" style={{ fontSize: '0.95rem' }}>
              CloudTrap lets you launch S3 buckets, EC2 instances and IAM roles from hardened templates, blocks the risky
              choices before they reach AWS, and keeps watching afterwards — with one-click remediation and a full audit trail.
            </p>
          </div>
          <div className="row">
            {can.write && (
              <button className="btn btn-primary" onClick={() => go('provision')}>
                Provision a resource <ArrowRight size={15} />
              </button>
            )}
            <button className="btn btn-secondary" onClick={() => go('monitoring', 'lab')}>Try the Threat Lab</button>
          </div>
        </div>
      </div>

      {/* Live numbers */}
      <div className="grid grid-4">
        <div className="card stat">
          <div className="stat-label">Environment</div>
          <div className="stat-value" style={{ fontSize: '1.25rem', marginTop: '0.5rem' }}>
            {health.status === 'offline' ? 'Backend offline' : health.status === 'connecting' ? 'Connecting…' : sim ? 'Browser demo' : connected ? 'Live AWS' : 'AWS disconnected'}
          </div>
          <div className="stat-sub">{sim ? 'Browser demo' : conn?.account_id ? `Account ${conn.account_id}` : health.region}</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Managed resources</div>
          <div className="stat-value">{total}</div>
          <div className="stat-sub">{counts.s3} S3 · {counts.ec2} EC2 · {counts.iam} IAM</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Open alerts</div>
          <div className="stat-value" style={{ color: open ? 'var(--danger)' : undefined }}>{open}</div>
          <div className="stat-sub">{open ? 'Need attention' : 'All clear'}</div>
        </div>
        <div className="card stat">
          <div className="stat-label">Remediated</div>
          <div className="stat-value">{fixed}</div>
          <div className="stat-sub">of {alerts.length} total alerts</div>
        </div>
      </div>

      <div className="grid grid-2" style={{ alignItems: 'start' }}>
        {/* How it works */}
        <div className="card">
          <div className="card-head"><h2>How it works</h2></div>
          <div className="card-body stack" style={{ gap: '1.1rem' }}>
            {STEPS.map((s, i) => (
              <div className="step" key={s.t}>
                <div className="step-num">{i + 1}</div>
                <div>
                  <h4>{s.t}</h4>
                  <p>{s.d}</p>
                </div>
              </div>
            ))}
          </div>
        </div>

        {/* Getting started */}
        <div className="card">
          <div className="card-head">
            <div>
              <h2>Getting started</h2>
              <p>{checklist.filter((c) => c.done).length} of {checklist.length} complete</p>
            </div>
          </div>
          <div className="card-body" style={{ paddingTop: '0.4rem', paddingBottom: '0.4rem' }}>
            {checklist.map((c) => (
              <div className="check" key={c.title}>
                <div className={`check-mark ${c.done ? 'done' : ''}`}>{c.done && <Check size={13} strokeWidth={3} />}</div>
                <div className="check-text">
                  <strong>{c.title}</strong>
                  <span>{c.text}</span>
                </div>
                {(c.to === 'settings' ? can.admin : c.to === 'provision' ? can.write : true) && (
                  <button className="btn btn-secondary btn-sm" onClick={() => go(c.to, c.arg)}>{c.cta}</button>
                )}
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Baselines */}
      <div>
        <div className="section-title" style={{ marginTop: 0 }}>What every resource gets by default</div>
        <div className="grid grid-3">
          {BASELINES.map((b) => (
            <div className="card card-pad" key={b.title}>
              <div className="row">
                <span className={`svc-icon ${b.cls}`}><b.icon size={18} /></span>
                <h3>{b.title}</h3>
              </div>
              <ul className="feature-list">
                {b.items.map((i) => (
                  <li key={i}><Check size={14} strokeWidth={3} />{i}</li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>

      {total > 0 && <ResourceList {...resources} compact onGoProvision={() => go('provision')} />}
    </div>
  );
}
