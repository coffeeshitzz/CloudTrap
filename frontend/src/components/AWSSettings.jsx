import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Cloud, FileCode, FlaskConical, KeyRound, Plus, RefreshCw, ShieldCheck, Trash2 } from 'lucide-react';
import { api } from '../api/client';
import { DEMO } from '../demoMode';
import { PasswordInput } from './AuthScreens';
import { Badge, Empty, Field, Modal, RegionSelect, Spinner, useUI } from './ui';

const SOURCE_TEXT = {
  vault: ['ok', 'Encrypted vault'],
  env: ['warn', 'Plain-text environment (.env)'],
  'default-chain': ['info', 'Default AWS chain (IAM role / profile)'],
};

function AddKeyModal({ onClose, onAdded }) {
  const [form, setForm] = useState({ label: '', access_key_id: '', secret_access_key: '', session_token: '', activate: true });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);
  const set = (p) => setForm((f) => ({ ...f, ...p }));

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.credentials.add({ ...form, session_token: form.session_token || null });
      onAdded();
    } catch (err) {
      setError(err.message);
      set({ secret_access_key: '', session_token: '' }); // never keep a secret in the form after a failure
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      title="Add an AWS access key"
      subtitle="The key is checked with AWS first, then encrypted. The secret can’t be viewed again."
      onClose={onClose}
      footer={
        <>
          <button type="button" className="btn btn-secondary" onClick={onClose}>Cancel</button>
          <button form="add-key-form" id="add-key-submit" className="btn btn-primary" type="submit" disabled={busy || !form.label || !form.access_key_id || !form.secret_access_key}>
            {busy ? <Spinner /> : <ShieldCheck size={15} />} Verify &amp; store
          </button>
        </>
      }
    >
      <form id="add-key-form" onSubmit={submit} className="stack" style={{ gap: '1rem' }} autoComplete="off">
        {error && <div className="callout callout-error" role="alert"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Label" htmlFor="ak-label" hint="So you can tell keys apart, e.g. “Production deploy user”.">
          <input id="ak-label" className="input" value={form.label} onChange={(e) => set({ label: e.target.value })} maxLength={80} autoFocus />
        </Field>
        <Field label="Access key ID" htmlFor="ak-id" hint="Starts with AKIA (long-lived) or ASIA (temporary).">
          <input id="ak-id" className="input mono" value={form.access_key_id} onChange={(e) => set({ access_key_id: e.target.value.trim().toUpperCase() })} autoComplete="off" spellCheck={false} placeholder="AKIA…" />
        </Field>
        <Field label="Secret access key" htmlFor="ak-secret" hint="40 characters. Paste it here; it is sent over your HTTPS connection and encrypted before storage.">
          <PasswordInput id="ak-secret" value={form.secret_access_key} onChange={(v) => set({ secret_access_key: v.trim() })} autoComplete="off" spellCheck={false} />
        </Field>
        <Field label="Session token (temporary keys only)" htmlFor="ak-token">
          <PasswordInput id="ak-token" value={form.session_token} onChange={(v) => set({ session_token: v.trim() })} autoComplete="off" spellCheck={false} />
        </Field>
        <label className="toggle on" htmlFor="ak-activate">
          <input id="ak-activate" type="checkbox" checked={form.activate} onChange={(e) => set({ activate: e.target.checked })} />
          <div><strong>Use this key now</strong><span className="sub">Make it the active key for all AWS calls.</span></div>
        </label>
      </form>
    </Modal>
  );
}

function AccessKeys() {
  const ui = useUI();
  const [data, setData] = useState(null);
  const [adding, setAdding] = useState(false);
  const [busyId, setBusyId] = useState(null);

  const load = useCallback(async () => {
    try {
      setData(await api.credentials.list());
    } catch (err) {
      ui.error(err.message);
    }
  }, [ui]);

  useEffect(() => {
    load();
  }, [load]);

  const act = async (id, fn, okMsg) => {
    setBusyId(id);
    try {
      const res = await fn();
      ui.success(typeof okMsg === 'function' ? okMsg(res) : okMsg);
      await load();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setBusyId(null);
    }
  };

  const remove = async (c) => {
    const ok = await ui.confirm({
      title: 'Delete this access key?',
      message: <><strong>{c.label}</strong> ({c.access_key_id_masked}) is removed from the vault.{c.is_active ? ' It is the active key, so AWS calls will stop working until you activate another.' : ''} This does not delete the key in AWS — do that in the IAM console.</>,
      confirmLabel: 'Delete key',
      danger: true,
    });
    if (ok) act(c.id, () => api.credentials.delete(c.id), (r) => r.message);
  };

  const [tone, sourceLabel] = SOURCE_TEXT[data?.source] || ['neutral', '…'];

  return (
    <div className="card">
      <div className="card-head">
        <div>
          <h2>AWS access keys</h2>
          <p>Keys are encrypted at rest and never shown again. Only administrators can manage them.</p>
        </div>
        <div className="row">
          <button className="btn btn-secondary btn-icon" onClick={load} aria-label="Refresh"><RefreshCw size={15} /></button>
          <button id="add-key-btn" className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={15} /> Add key</button>
        </div>
      </div>

      <div className="card-body" style={{ paddingBottom: 0 }}>
        <div className="row wrap" style={{ gap: '0.5rem' }}>
          <span className="small muted">Currently using:</span>
          {data && <Badge tone={tone}>{sourceLabel}</Badge>}
        </div>
        {data?.source === 'env' && (
          <div className="callout callout-warn" style={{ marginTop: '0.8rem' }}>
            <AlertCircle size={16} />
            <span>AWS keys were found in the environment or <code>.env</code> file as plain text. Add the key below to move it into the encrypted vault, then remove it from <code>.env</code>.</span>
          </div>
        )}
        {data?.source === 'default-chain' && (
          <div className="callout callout-info" style={{ marginTop: '0.8rem' }}>
            <KeyRound size={16} />
            <span>No stored key. The server’s own AWS identity (IAM role or profile) is used — the most secure setup when hosted on AWS. Add a key only if you need one.</span>
          </div>
        )}
      </div>

      {!data ? (
        <div className="empty"><Spinner /></div>
      ) : data.credentials.length === 0 ? (
        <Empty icon={KeyRound} title="No keys stored">Add an access key for the IAM user CloudTrap should act as.</Empty>
      ) : (
        <div className="table-wrap" style={{ marginTop: '0.8rem' }}>
          <table className="table">
            <thead><tr><th>Key</th><th>AWS identity</th><th>Added</th><th style={{ textAlign: 'right' }}> </th></tr></thead>
            <tbody>
              {data.credentials.map((c) => (
                <tr key={c.id}>
                  <td>
                    <div className="res-name">{c.label} {c.is_active && <Badge tone="ok">active</Badge>} {c.is_temporary && <Badge tone="warn">temporary</Badge>}</div>
                    <div className="mono small muted">{c.access_key_id_masked}</div>
                  </td>
                  <td>
                    <div className="small">Account <code>{c.account_id || '—'}</code></div>
                    <div className="arn">{c.principal_arn || ''}</div>
                  </td>
                  <td className="small muted">
                    {new Date(c.created_at).toLocaleDateString()} by {c.created_by}
                    <div className="dim">{c.last_verified_at ? `verified ${new Date(c.last_verified_at).toLocaleString()}` : 'not verified'}</div>
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    <div className="row" style={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                      {!c.is_active && (
                        <button className="btn btn-secondary btn-sm" disabled={busyId === c.id} onClick={() => act(c.id, () => api.credentials.activate(c.id), `“${c.label}” is now the active key.`)}>Use this key</button>
                      )}
                      <button
                        className="btn btn-secondary btn-sm"
                        disabled={busyId === c.id}
                        onClick={() => act(c.id, async () => { const r = await api.credentials.test(c.id); if (r.status !== 'connected') throw new Error(r.error_message || 'AWS rejected the key'); return r; }, 'AWS accepted this key.')}
                      >
                        {busyId === c.id ? <Spinner /> : null} Test
                      </button>
                      <button className="btn btn-danger btn-sm" disabled={busyId === c.id} onClick={() => remove(c)} aria-label={`Delete ${c.label}`}><Trash2 size={13} /></button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="card-body">
        <div className="callout callout-info">
          <ShieldCheck size={16} />
          <div>
            <strong>Good practice</strong>
            <ul>
              <li>Create a dedicated IAM user for CloudTrap with only the recommended policy (below) — never use root keys.</li>
              <li>Rotate keys regularly: add the new key, make it active, confirm things work, then delete the old key here <em>and</em> in AWS.</li>
              <li>On AWS, prefer an IAM role and store no keys at all.</li>
            </ul>
          </div>
        </div>
      </div>

      {adding && <AddKeyModal onClose={() => setAdding(false)} onAdded={() => { setAdding(false); ui.success('Key verified with AWS and stored encrypted.'); load(); }} />}
    </div>
  );
}

export default function AWSSettings({ onSettingsUpdated }) {
  const ui = useUI();
  const [data, setData] = useState(null);
  const [loading, setLoading] = useState(true);
  const [saving, setSaving] = useState(false);
  const [region, setRegion] = useState('us-east-1');
  const [policy, setPolicy] = useState(null);
  const [showPolicy, setShowPolicy] = useState(false);

  const load = useCallback(async () => {
    setLoading(true);
    try {
      const res = await api.settings.get();
      setData(res);
      setRegion(res.aws_region || 'us-east-1');
    } catch (err) {
      ui.error(`Could not load settings: ${err.message}`);
    } finally {
      setLoading(false);
    }
  }, [ui]);

  useEffect(() => {
    load();
  }, [load]);

  const togglePolicy = async () => {
    if (!showPolicy && !policy) {
      try {
        setPolicy(await api.settings.policy());
      } catch (err) {
        ui.error(err.message);
        return;
      }
    }
    setShowPolicy(!showPolicy);
  };

  const save = async () => {
    setSaving(true);
    try {
      setData(await api.settings.update({ aws_region: region }));
      ui.success('Settings saved and applied.');
      onSettingsUpdated?.();
    } catch (err) {
      ui.error(`Could not save: ${err.message}`);
    } finally {
      setSaving(false);
    }
  };

  const conn = data?.connection;
  const connected = conn?.status === 'connected';
  const dirty = data && !DEMO && data.aws_region !== region;
  const sim = DEMO;

  return (
    <div className="stack">
      <div className="card card-pad">
        <div className="row spread wrap">
          <div className="row" style={{ alignItems: 'flex-start' }}>
            <span className="svc-icon" style={{ background: sim ? '#faf5ff' : connected ? 'var(--ok-soft)' : 'var(--danger-soft)', color: sim ? '#7e22ce' : connected ? 'var(--ok)' : 'var(--danger)' }}>
              {sim ? <FlaskConical size={18} /> : <Cloud size={18} />}
            </span>
            <div>
              <div className="row" style={{ gap: '0.5rem' }}>
                <h2 style={{ fontSize: '1.05rem' }}>
                  {loading && !data ? 'Checking connection…' : sim ? 'Browser demo' : connected ? 'Connected to AWS' : 'Not connected to AWS'}
                </h2>
                {data && <Badge tone={sim ? 'accent' : connected ? 'ok' : 'danger'}>{sim ? 'mock' : connected ? 'live' : 'error'}</Badge>}
              </div>
              <p className="small muted" style={{ marginTop: 2 }}>
                {sim
                  ? 'This demo uses a simulated AWS account in your browser.'
                  : connected
                    ? <>Account <code>{conn.account_id}</code> as <code>{conn.arn}</code></>
                    : conn?.error_message || 'Add an access key below.'}
              </p>
            </div>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={load} disabled={loading}>
            {loading ? <Spinner /> : <RefreshCw size={14} />} Re-check
          </button>
        </div>
      </div>

      <div className="card">
        <div className="card-head">
          <div>
            <h2>Region</h2>
            <p>{DEMO ? 'The demo uses a fixed AWS region.' : 'Resources are created in your AWS account and may be billed.'}</p>
          </div>
          <button className="btn btn-secondary btn-sm" onClick={togglePolicy}>
            <FileCode size={14} /> {showPolicy ? 'Hide' : 'Show'} recommended IAM policy
          </button>
        </div>
        <div className="card-body">
          {showPolicy && policy && (
            <div style={{ marginBottom: '1.25rem' }}>
              <div className="callout callout-info" style={{ marginBottom: '0.6rem' }}>
                <span>Attach this policy to the IAM user whose key you store. It limits S3 and IAM actions to <code>cp-*</code> resources.</span>
              </div>
              <pre className="code" style={{ maxHeight: 280 }}>{JSON.stringify(policy, null, 2)}</pre>
            </div>
          )}

          <div className="form-grid">
            <Field label="Default region" htmlFor="aws-region-input">
              {DEMO ? <span>{region}</span> : <RegionSelect id="aws-region-input" value={region} onChange={setRegion} />}
            </Field>
          </div>

          {!DEMO && <div className="row" style={{ justifyContent: 'flex-end', marginTop: '1.25rem' }}>
            <button id="save-settings-btn" className="btn btn-primary" onClick={save} disabled={saving || !dirty}>
              {saving ? <Spinner /> : <CheckCircle2 size={15} />} Save &amp; apply
            </button>
          </div>}
        </div>
      </div>

      {!DEMO && <AccessKeys />}
    </div>
  );
}
