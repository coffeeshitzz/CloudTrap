import React, { useState } from 'react';
import { CheckCircle2, ChevronDown, ChevronRight, RefreshCw, ShieldCheck, Wrench, X } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../auth';
import { SHOW_SIMULATION } from '../features';
import { Badge, Empty, Spinner, severityTone, statusTone, useUI } from './ui';

const RULE_INFO = {
  blocked_s3_request: 'Insecure S3 request blocked by guardrails',
  blocked_ec2_request: 'Insecure EC2 request blocked by guardrails',
  blocked_iam_request: 'Insecure IAM request blocked by guardrails',
  s3_public_access_disabled: 'S3 public access block weakened',
  s3_bucket_public: 'S3 bucket is publicly accessible',
  s3_bucket_deleted: 'S3 bucket deleted',
  s3_versioning_suspended: 'S3 versioning suspended',
  s3_https_policy_removed: 'S3 HTTPS/TLS policy removed',
  s3_policy_removed: 'S3 bucket policy deleted',
  s3_acl_enabled: 'S3 object ACLs re-enabled',
  s3_access_lost: 'Lost access to an S3 bucket',
  encryption_logging_off: 'S3 encryption or logging disabled',
  sg_open_to_world: 'Security group open to the internet',
  ec2_instance_terminated: 'EC2 instance terminated',
  ec2_instance_stopped: 'EC2 instance stopped',
  ec2_imdsv2_disabled: 'IMDSv2 no longer required',
  ec2_egress_unrestricted: 'Outbound traffic unrestricted again',
  ec2_termination_protection_removed: 'Termination protection removed',
  ec2_public_ip_unexpected: 'Private instance has a public IP',
  ec2_instance_profile_removed: 'Instance profile detached',
  iam_wildcard_policy: 'IAM policy grants * on *',
  iam_admin_policy_attached: 'Administrator policy attached',
  iam_policy_attached: 'Unexpected managed policy attached',
  iam_policy_modified: 'IAM permissions changed',
  iam_trust_policy_changed: 'IAM trust policy changed',
  iam_boundary_removed: 'Permissions boundary removed',
  iam_role_deleted: 'IAM role deleted',
  privileged_key_created: 'Long-lived access key created',
  cloudtrail_disabled: 'CloudTrail logging turned off',
};

const SOURCE = {
  live_scan: ['info', 'live scan'],
  cloudtrail: ['accent', 'CloudTrail'],
  simulation: ['warn', 'simulation (fake)'],
  threat_lab: ['danger', 'Threat Lab · real'],
  api: ['neutral', 'api'],
  blocked: ['warn', 'blocked attempt'],
};

export default function AlertFeed({ alerts = [], onAlertUpdated, onGoLab }) {
  const ui = useUI();
  const { can } = useAuth();
  const [sev, setSev] = useState('all');
  const [status, setStatus] = useState('open');
  const [expanded, setExpanded] = useState(null);
  const [busy, setBusy] = useState(null);

  const rows = alerts.filter((a) => (sev === 'all' || a.severity === sev) && (status === 'all' || a.status === status));

  const remediate = async (id) => {
    setBusy(id);
    try {
      await api.alerts.remediate(id);
      ui.success('Fixed and verified: AWS now shows the resource is secure, so the alert is closed.');
      onAlertUpdated?.();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setBusy(null);
    }
  };

  const recheck = async (id) => {
    setBusy(id);
    try {
      await api.alerts.verify(id);
      ui.success('Verified: the resource is secure again, so the alert is resolved.');
      onAlertUpdated?.();
    } catch (err) {
      err.status === 409 ? ui.error(err.message) : ui.error(`Re-check failed: ${err.message}`);
    } finally {
      setBusy(null);
    }
  };

  const dismiss = async (id) => {
    try {
      await api.alerts.dismiss(id);
      ui.success('Alert dismissed.');
      onAlertUpdated?.();
    } catch (err) {
      ui.error(err.message);
    }
  };

  const acknowledge = async (id) => {
    try {
      await api.alerts.update(id, 'acknowledged');
      onAlertUpdated?.();
    } catch (err) {
      ui.error(err.message);
    }
  };

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Security alerts</h2>
          <p>Detections from the monitoring rules. Auto-remediate reverses the risky change in AWS.</p>
        </div>
        <div className="row">
          <select id="filter-severity-select" className="select" style={{ width: 'auto' }} value={sev} onChange={(e) => setSev(e.target.value)}>
            <option value="all">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
          </select>
          <select id="filter-status-select" className="select" style={{ width: 'auto' }} value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="open">Open</option>
            <option value="acknowledged">Acknowledged</option>
            <option value="remediated">Remediated</option>
            <option value="resolved">Resolved (verified secure)</option>
            <option value="dismissed">{SHOW_SIMULATION ? 'Dismissed (simulation)' : 'Dismissed'}</option>
            <option value="all">All statuses</option>
          </select>
        </div>
      </div>

      {rows.length === 0 ? (
        <Empty
          icon={ShieldCheck}
          title={status === 'open' ? 'No open alerts' : 'No alerts match these filters'}
          action={onGoLab && <button className="btn btn-secondary" onClick={onGoLab}>Open the Threat Lab</button>}
        >
          Nothing risky has been detected. {SHOW_SIMULATION ? 'Use the Threat Lab to simulate an attack and see detection and remediation in action.' : 'Use the Threat Lab to launch a safe, reversible attack and see detection and remediation in action.'}
        </Empty>
      ) : (
        rows.map((a) => {
          const isOpen = expanded === a.id;
          return (
            <div key={a.id} className={`alert-item ${a.severity} ${a.status}`}>
              <div className="row spread wrap" style={{ alignItems: 'flex-start' }}>
                <div style={{ flex: 1, minWidth: 260 }}>
                  <div className="row wrap" style={{ gap: '0.5rem' }}>
                    <span className="alert-title">{a.rule_name}</span>
                    <Badge tone={severityTone[a.severity] || 'neutral'}>{a.severity}</Badge>
                    <Badge tone={statusTone[a.status] || 'neutral'}>{a.status}</Badge>
                    {SOURCE[a.source] && (SHOW_SIMULATION || a.source !== 'simulation') && <Badge tone={SOURCE[a.source][0]}>{SOURCE[a.source][1]}</Badge>}
                  </div>
                  <div className="small muted" style={{ marginTop: 2 }}>{RULE_INFO[a.rule_name]}</div>
                  <p style={{ marginTop: '0.45rem', fontSize: '0.86rem' }}>{a.detail}</p>
                  {(a.status === 'open' || a.status === 'acknowledged') && (a.resource_id || !['simulation', 'blocked'].includes(a.source)) && (
                    <p className="small dim" style={{ marginTop: 2 }}>
                      {a.status === 'acknowledged' ? 'Acknowledged, but still open — ' : ''}This alert closes only when the resource is verified secure.
                    </p>
                  )}
                  <div className="small dim" style={{ marginTop: '0.35rem' }}>{new Date(a.detected_at).toLocaleString()} · {a.id.slice(0, 8)}</div>
                </div>
                <div className="row">
                  {(a.status === 'open' || a.status === 'acknowledged') && can.write && (
                    (a.source === 'simulation' || a.source === 'blocked') && !a.resource_id ? (
                      <button id={`dismiss-btn-${a.id}`} className="btn btn-secondary btn-sm" onClick={() => dismiss(a.id)}>
                        <X size={14} /> Dismiss
                      </button>
                    ) : (
                      <>
                        <button id={`remediate-btn-${a.id}`} className="btn btn-primary btn-sm" disabled={busy === a.id} onClick={() => remediate(a.id)}>
                          {busy === a.id ? <Spinner /> : <Wrench size={14} />} Auto-remediate
                        </button>
                        {a.resource_id && (
                          <button id={`recheck-btn-${a.id}`} className="btn btn-secondary btn-sm" disabled={busy === a.id} onClick={() => recheck(a.id)} title="Look at AWS again and close the alert if it is secure">
                            <RefreshCw size={14} /> Re-check
                          </button>
                        )}
                        {a.status === 'open' && <button id={`ack-btn-${a.id}`} className="btn btn-secondary btn-sm" onClick={() => acknowledge(a.id)}>Acknowledge</button>}
                      </>
                    )
                  )}
                  {a.status === 'remediated' && <Badge tone="ok"><CheckCircle2 size={12} /> Fixed &amp; verified</Badge>}
                  {a.status === 'resolved' && <Badge tone="ok"><CheckCircle2 size={12} /> Verified secure</Badge>}
                  {a.raw_event_json && (
                    <button className="btn btn-ghost btn-sm" onClick={() => setExpanded(isOpen ? null : a.id)}>
                      {isOpen ? <ChevronDown size={14} /> : <ChevronRight size={14} />} Event
                    </button>
                  )}
                </div>
              </div>
              {isOpen && a.raw_event_json && (
                <pre className="code" style={{ marginTop: '0.8rem' }}>{JSON.stringify(JSON.parse(a.raw_event_json), null, 2)}</pre>
              )}
            </div>
          );
        })
      )}
    </div>
  );
}
