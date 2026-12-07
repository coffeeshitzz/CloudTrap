import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, BellRing, Mail, Plus, Send, Trash2, Webhook } from 'lucide-react';
import { api } from '../api/client';
import { PasswordInput } from './AuthScreens';
import { Badge, Empty, Field, Modal, Spinner, useUI } from './ui';

const TYPES = {
  webhook: { label: 'Slack / Teams / webhook', icon: Webhook, hint: 'Posts a message to an incoming-webhook URL (Slack, Microsoft Teams, Discord, ntfy…).' },
  email: { label: 'Email (SMTP)', icon: Mail, hint: 'Sends an email through your SMTP server (Gmail, SES, Office 365, …).' },
  sns: { label: 'Amazon SNS', icon: BellRing, hint: 'Publishes to an SNS topic using the stored AWS key. The topic ARN must be in a cp-* topic if you use the recommended IAM policy.' },
};
const SEVERITIES = [['low', 'Everything'], ['medium', 'Medium and above'], ['high', 'High and critical (recommended)'], ['critical', 'Critical only']];

function AddChannelModal({ onClose, onAdded }) {
  const [type, setType] = useState('webhook');
  const [name, setName] = useState('');
  const [minSeverity, setMinSeverity] = useState('high');
  const [url, setUrl] = useState('');
  const [mail, setMail] = useState({ smtp_host: '', smtp_port: 587, security: 'starttls', username: '', password: '', from_addr: '', to: '' });
  const [topic, setTopic] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const config = () => {
    if (type === 'webhook') return { url: url.trim() };
    if (type === 'sns') return { topic_arn: topic.trim() };
    return { ...mail, smtp_port: Number(mail.smtp_port), to_addrs: mail.to.split(',').map((s) => s.trim()).filter(Boolean) };
  };

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const created = await api.notifications.add({ name: name || TYPES[type].label, type, min_severity: minSeverity, config: config() });
      onAdded(created);
    } catch (err) {
      setError(err.message);
      setMail((m) => ({ ...m, password: '' }));
    } finally {
      setBusy(false);
    }
  };

  const Icon = TYPES[type].icon;
  return (
    <Modal
      title="Add an alert channel"
      subtitle="Alerts that meet the threshold are delivered here. Settings are encrypted and can’t be viewed again."
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>Cancel</button>
          <button form="channel-form" id="add-channel-submit" type="submit" className="btn btn-primary" disabled={busy}>
            {busy ? <Spinner /> : <Plus size={15} />} Add channel
          </button>
        </>
      }
    >
      <form id="channel-form" onSubmit={submit} className="stack" style={{ gap: '1rem' }} autoComplete="off">
        {error && <div className="callout callout-error" role="alert"><AlertCircle size={16} /><span>{error}</span></div>}

        <div className="seg" role="tablist" style={{ width: '100%' }}>
          {Object.entries(TYPES).map(([k, v]) => (
            <button type="button" key={k} id={`channel-type-${k}`} className={type === k ? 'active' : ''} onClick={() => setType(k)} style={{ flex: 1 }}>
              {k === 'webhook' ? 'Webhook' : k === 'email' ? 'Email' : 'SNS'}
            </button>
          ))}
        </div>
        <div className="callout callout-info"><Icon size={16} /><span>{TYPES[type].hint}</span></div>

        <div className="form-grid">
          <Field label="Name" htmlFor="ch-name" hint="Shown in the dashboard, e.g. “#security-alerts”.">
            <input id="ch-name" className="input" value={name} onChange={(e) => setName(e.target.value)} maxLength={80} placeholder={TYPES[type].label} />
          </Field>
          <Field label="Send me" htmlFor="ch-sev">
            <select id="ch-sev" className="select" value={minSeverity} onChange={(e) => setMinSeverity(e.target.value)}>
              {SEVERITIES.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
            </select>
          </Field>
        </div>

        {type === 'webhook' && (
          <Field label="Webhook URL" htmlFor="ch-url" hint="Must be https:// and publicly reachable. Treat it like a password.">
            <PasswordInput id="ch-url" value={url} onChange={setUrl} autoComplete="off" spellCheck={false} placeholder="https://hooks.slack.com/services/…" />
          </Field>
        )}

        {type === 'sns' && (
          <Field label="SNS topic ARN" htmlFor="ch-topic">
            <input id="ch-topic" className="input mono" value={topic} onChange={(e) => setTopic(e.target.value)} placeholder="arn:aws:sns:us-east-1:123456789012:cp-alerts" spellCheck={false} />
          </Field>
        )}

        {type === 'email' && (
          <div className="form-grid">
            <Field label="SMTP server" htmlFor="ch-host"><input id="ch-host" className="input" value={mail.smtp_host} onChange={(e) => setMail({ ...mail, smtp_host: e.target.value })} placeholder="smtp.gmail.com" /></Field>
            <Field label="Port / security" htmlFor="ch-port">
              <div className="row">
                <input id="ch-port" className="input" type="number" value={mail.smtp_port} onChange={(e) => setMail({ ...mail, smtp_port: e.target.value })} style={{ width: 90 }} />
                <select className="select" value={mail.security} onChange={(e) => setMail({ ...mail, security: e.target.value, smtp_port: e.target.value === 'ssl' ? 465 : 587 })}>
                  <option value="starttls">STARTTLS</option>
                  <option value="ssl">SSL/TLS</option>
                </select>
              </div>
            </Field>
            <Field label="Username" htmlFor="ch-user"><input id="ch-user" className="input" value={mail.username} onChange={(e) => setMail({ ...mail, username: e.target.value })} autoComplete="off" /></Field>
            <Field label="Password" htmlFor="ch-pass"><PasswordInput id="ch-pass" value={mail.password} onChange={(v) => setMail({ ...mail, password: v })} autoComplete="new-password" /></Field>
            <Field label="From" htmlFor="ch-from"><input id="ch-from" className="input" value={mail.from_addr} onChange={(e) => setMail({ ...mail, from_addr: e.target.value })} placeholder="alerts@example.com" /></Field>
            <Field label="To (comma-separated)" htmlFor="ch-to"><input id="ch-to" className="input" value={mail.to} onChange={(e) => setMail({ ...mail, to: e.target.value })} placeholder="oncall@example.com, team@example.com" /></Field>
          </div>
        )}
      </form>
    </Modal>
  );
}

export default function AlertChannels() {
  const ui = useUI();
  const [channels, setChannels] = useState(null);
  const [adding, setAdding] = useState(false);
  const [busyId, setBusyId] = useState(null);

  const load = useCallback(async () => {
    try {
      setChannels(await api.notifications.list());
    } catch (err) {
      ui.error(err.message);
    }
  }, [ui]);

  useEffect(() => {
    load();
  }, [load]);

  const test = async (c) => {
    setBusyId(c.id);
    try {
      const r = await api.notifications.test(c.id);
      r.status === 'ok' ? ui.success(`Test message delivered to “${c.name}”.`) : ui.error(`Delivery to “${c.name}” failed: ${r.error}`);
      await load();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const toggle = async (c) => {
    try {
      await api.notifications.update(c.id, { enabled: !c.enabled });
      load();
    } catch (err) {
      ui.error(err.message);
    }
  };

  const remove = async (c) => {
    const ok = await ui.confirm({ title: 'Delete alert channel?', message: <><strong>{c.name}</strong> will stop receiving alerts.</>, confirmLabel: 'Delete channel', danger: true });
    if (!ok) return;
    try {
      ui.success((await api.notifications.delete(c.id)).message);
      load();
    } catch (err) {
      ui.error(err.message);
    }
  };

  const added = async (c) => {
    setAdding(false);
    ui.success(`Channel “${c.name}” added. Sending a test message…`);
    await load();
    test(c);
  };

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>Alert notifications</h2>
          <p>Get told the moment a resource is misconfigured, weakened, stopped, terminated or deleted. Channel settings are encrypted at rest.</p>
        </div>
        <button id="add-channel-btn" className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={15} /> Add channel</button>
      </div>

      {!channels ? (
        <div className="empty"><Spinner /></div>
      ) : channels.length === 0 ? (
        <Empty icon={BellRing} title="No channels yet">Alerts currently only show on the Monitoring page. Add Slack/Teams, email or SNS so nobody has to be watching.</Empty>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead><tr><th>Channel</th><th>Sends</th><th>Last delivery</th><th style={{ textAlign: 'right' }}> </th></tr></thead>
            <tbody>
              {channels.map((c) => {
                const Icon = TYPES[c.type]?.icon || BellRing;
                return (
                  <tr key={c.id}>
                    <td>
                      <div className="row" style={{ alignItems: 'flex-start' }}>
                        <span className="svc-icon ec2" style={{ width: 30, height: 30 }}><Icon size={15} /></span>
                        <div>
                          <div className="res-name">{c.name} {!c.enabled && <Badge tone="neutral">paused</Badge>}</div>
                          <div className="small dim">{c.summary}</div>
                        </div>
                      </div>
                    </td>
                    <td className="small">{SEVERITIES.find(([v]) => v === c.min_severity)?.[1] || c.min_severity}</td>
                    <td className="small">
                      {c.last_status === 'ok' && <Badge tone="ok">delivered</Badge>}
                      {c.last_status === 'error' && <><Badge tone="danger">failed</Badge><div className="small dim" style={{ maxWidth: 260 }}>{c.last_error}</div></>}
                      {!c.last_status && <span className="dim">not used yet</span>}
                      {c.last_sent_at && <div className="small dim">{new Date(c.last_sent_at).toLocaleString()}</div>}
                    </td>
                    <td style={{ textAlign: 'right' }}>
                      <div className="row" style={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                        <button className="btn btn-secondary btn-sm" onClick={() => test(c)} disabled={busyId === c.id}>{busyId === c.id ? <Spinner /> : <Send size={13} />} Send test</button>
                        <button className="btn btn-secondary btn-sm" onClick={() => toggle(c)}>{c.enabled ? 'Pause' : 'Resume'}</button>
                        <button className="btn btn-danger btn-sm" onClick={() => remove(c)} aria-label={`Delete ${c.name}`}><Trash2 size={13} /></button>
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {adding && <AddChannelModal onClose={() => setAdding(false)} onAdded={added} />}
    </div>
  );
}
