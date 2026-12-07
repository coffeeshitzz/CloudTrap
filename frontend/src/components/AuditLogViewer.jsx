import React from 'react';
import { History, RefreshCw } from 'lucide-react';
import { Badge, Empty } from './ui';

const TONES = { create: 'ok', delete: 'danger', remediate: 'accent', simulate: 'warn', update: 'info', acknowledge: 'neutral' };
const LABELS = { simulate: 'threat lab' };

export default function AuditLogViewer({ logs = [], onRefresh }) {
  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Audit log</h2>
          <p>Every provisioning, import, deletion, settings change, threat-lab run and remediation, newest first.</p>
        </div>
        <button className="btn btn-secondary btn-icon" onClick={onRefresh} title="Refresh" aria-label="Refresh">
          <RefreshCw size={15} />
        </button>
      </div>

      {logs.length === 0 ? (
        <Empty icon={History} title="No activity yet">Actions you take in CloudTrap will be recorded here.</Empty>
      ) : (
        logs.map((l) => (
          <div key={l.id} className="audit-row">
            <div className="audit-time">
              {new Date(l.timestamp).toLocaleDateString()}
              <br />
              {new Date(l.timestamp).toLocaleTimeString()}
            </div>
            <div style={{ flex: 1 }}>
              <div className="row wrap" style={{ gap: '0.5rem' }}>
                <Badge tone={TONES[l.action] || 'neutral'}>{LABELS[l.action] || l.action}</Badge>
                <span style={{ fontSize: '0.88rem' }}>{l.detail}</span>
              </div>
              <div className="audit-actor">by {l.actor}</div>
            </div>
          </div>
        ))
      )}
    </div>
  );
}
