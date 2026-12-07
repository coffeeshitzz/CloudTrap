import React, { useState } from 'react';
import { Database, KeyRound, Layers, RefreshCw, Server, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { DEMO } from '../demoMode';
import { useAuth } from '../auth';
import { Badge, Empty, Spinner, useUI } from './ui';

const ICONS = { s3: Database, ec2: Server, iam: KeyRound };
const LABELS = { s3: 'S3 bucket', ec2: 'EC2 instance', iam: 'IAM role' };

function posture(item) {
  const c = item.config || {};
  if (item.type === 's3') {
    return [
      c.block_public_access && 'Public access blocked',
      c.encryption_algorithm && `Encrypted (${c.encryption_algorithm === 'aws:kms' ? 'KMS' : 'SSE-S3'})`,
      c.enforce_https && (c.min_tls_12 ? 'TLS 1.2+ only' : 'HTTPS only'),
      c.ownership_enforced && 'ACLs off',
      c.versioning_enabled && 'Versioned',
      c.lifecycle_enabled && 'Lifecycle rules',
      c.access_logging_enabled && 'Access logs',
      c.deny_unencrypted_uploads && 'Encrypted uploads only',
    ];
  }
  if (item.type === 'ec2') {
    return [
      c.imdsv2_required && 'IMDSv2 only',
      c.encrypted_ebs && 'Encrypted EBS',
      c.assign_public_ip === false && 'Private (no public IP)',
      c.restrict_egress && 'Egress restricted',
      c.ssm_session_manager && 'Session Manager',
      c.instance_connect && 'Browser SSH configured',
      c.termination_protection && 'Termination protection',
      c.detailed_monitoring && 'Detailed monitoring',
      c.instance_type,
    ];
  }
  return [
    'Least privilege',
    c.permissions_boundary && 'Permissions boundary',
    c.require_tls && 'TLS required',
    c.restrict_region && `Region: ${c.region}`,
    c.trust_type === 'account_users' && c.enforce_mfa && 'MFA to assume',
    c.create_instance_profile && 'Instance profile',
    c.max_session_duration && `${c.max_session_duration / 3600}h sessions`,
  ];
}

export default function ResourceList({ s3List = [], ec2List = [], iamList = [], onRefresh, onGoProvision, compact }) {
  const ui = useUI();
  const { can } = useAuth();
  const [filter, setFilter] = useState('all');
  const [deletingId, setDeletingId] = useState(null);
  const [connectingId, setConnectingId] = useState(null);

  const all = [
    ...s3List.map((r) => ({ ...r, type: 's3', name: r.bucket_name, arn: r.aws_arn || `arn:aws:s3:::${r.bucket_name}` })),
    ...ec2List.map((r) => ({ ...r, type: 'ec2', name: r.instance_name, sub: r.instance_id, arn: r.aws_arn || r.instance_id })),
    ...iamList.map((r) => ({ ...r, type: 'iam', name: r.role_name, arn: r.aws_arn })),
  ].sort((a, b) => new Date(b.created_at) - new Date(a.created_at));

  const rows = (filter === 'all' ? all : all.filter((r) => r.type === filter)).slice(0, compact ? 5 : undefined);

  const enableBrowserSSH = async (item) => {
    const ok = await ui.confirm({
      title: 'Enable browser SSH?',
      message: `Allow EC2 Instance Connect to reach ${item.name} on SSH using the regional AWS-managed prefix list.`,
      confirmLabel: 'Enable browser SSH',
    });
    if (!ok) return;
    setConnectingId(item.id);
    try {
      ui.success((await api.ec2.enableInstanceConnect(item.id)).message);
      onRefresh?.();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setConnectingId(null);
    }
  };

  const remove = async (item) => {
    if (item.config?.imported) {
      const ok = await ui.confirm({
        title: `Stop monitoring ${LABELS[item.type]}?`,
        message: (
          <>
            <strong>{item.name}</strong> will no longer be checked or alerted on. It is <strong>not deleted</strong>: it stays in AWS exactly as it is.
          </>
        ),
        confirmLabel: 'Stop monitoring',
      });
      if (!ok) return;
      setDeletingId(item.id);
      try {
        ui.success((await api[item.type].delete(item.id)).message);
        onRefresh?.();
      } catch (err) {
        ui.error(`Could not stop monitoring: ${err.message}`);
      } finally {
        setDeletingId(null);
      }
      return;
    }
    const detail =
      item.type === 'ec2'
        ? 'The instance will be terminated and its dedicated security group removed.'
        : item.type === 's3'
          ? 'The bucket, all object versions in it, and its access-log bucket will be permanently deleted.'
          : 'The role and its inline policies will be deleted.';
    const ok = await ui.confirm({
      title: `Delete ${LABELS[item.type]}?`,
      message: (
        <>
          <strong>{item.name}</strong> will be removed from AWS. {detail} This can’t be undone.
        </>
      ),
      confirmLabel: item.type === 'ec2' ? 'Terminate' : 'Delete',
      danger: true,
    });
    if (!ok) return;
    setDeletingId(item.id);
    try {
      const res = await api[item.type].delete(item.id);
      ui.success(res.message);
      onRefresh?.();
    } catch (err) {
      ui.error(`Delete failed: ${err.message}`);
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>{compact ? 'Recently provisioned' : 'Managed resources'}</h2>
          <p>Resources created through CloudTrap, plus existing ones you added for monitoring.</p>
        </div>
        <div className="row">
          {!compact && (
            <div className="seg">
              {['all', 's3', 'ec2', 'iam'].map((t) => (
                <button key={t} id={`tab-${t}`} className={filter === t ? 'active' : ''} onClick={() => setFilter(t)}>
                  {t === 'all' ? 'All' : t.toUpperCase()}
                </button>
              ))}
            </div>
          )}
          <button className="btn btn-secondary btn-icon" onClick={onRefresh} title="Refresh" aria-label="Refresh">
            <RefreshCw size={15} />
          </button>
        </div>
      </div>

      {rows.length === 0 ? (
        <Empty
          icon={Layers}
          title="Nothing provisioned yet"
          action={onGoProvision && can.write && <button className="btn btn-primary" onClick={onGoProvision}>Provision a resource</button>}
        >
          Resources you create appear here with the security controls that were applied to them.
        </Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th>Resource</th>
                <th>Security posture</th>
                <th>Location</th>
                <th>Created</th>
                <th style={{ textAlign: 'right' }}> </th>
              </tr>
            </thead>
            <tbody>
              {rows.map((item) => {
                const Icon = ICONS[item.type];
                return (
                  <tr key={item.id}>
                    <td>
                      <div className="row" style={{ alignItems: 'flex-start' }}>
                        <span className={`svc-icon ${item.type}`} style={{ width: 30, height: 30 }}>
                          <Icon size={15} />
                        </span>
                        <div>
                          <div className="res-name">{item.name}</div>
                          <div className="small dim">{LABELS[item.type]}{item.sub ? ` · ${item.sub}` : ''}</div>
                        </div>
                      </div>
                    </td>
                    <td>
                      <div className="tags">
                        {item.config?.imported ? <Badge tone="warn">existing · monitored</Badge> : item.config?.template && <Badge tone="accent">{item.config.template}</Badge>}
                        {item.config?.security_score && <Badge tone="info">{item.config.security_score.enabled}/{item.config.security_score.total} controls</Badge>}
                        {posture(item).filter(Boolean).map((t, i) => (
                          <Badge key={i} tone="ok">{t}</Badge>
                        ))}
                      </div>
                    </td>
                    <td>
                      <div className="small">{item.region || 'global'}</div>
                      <div className="arn">{item.arn}</div>
                    </td>
                    <td className="small muted" style={{ whiteSpace: 'nowrap' }}>{new Date(item.created_at).toLocaleString()}</td>
                    <td style={{ textAlign: 'right' }}>
                      {!DEMO && !compact && can.write && item.type === 'ec2' && item.status === 'active'
                        && !item.config?.imported && !item.config?.threat_lab && !item.config?.instance_connect
                        && item.config?.assign_public_ip !== false && item.config?.data_classification !== 'restricted' && (
                          <button className="btn btn-secondary btn-sm" disabled={connectingId !== null || deletingId !== null} onClick={() => enableBrowserSSH(item)}>
                            {connectingId === item.id ? <Spinner /> : <KeyRound size={14} />} Enable browser SSH
                          </button>
                        )}
                      {can.write && <button
                        id={`delete-btn-${item.id}`}
                        className="btn btn-danger btn-sm"
                        disabled={deletingId === item.id || connectingId === item.id}
                        onClick={() => remove(item)}
                        title={item.config?.imported ? 'Stop monitoring (the resource is left untouched in AWS)' : item.type === 'ec2' ? 'Terminate' : 'Delete'}
                      >
                        {deletingId === item.id ? <Spinner /> : <Trash2 size={14} />}
                        {item.config?.imported ? 'Stop monitoring' : item.type === 'ec2' ? 'Terminate' : 'Delete'}
                      </button>}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}
