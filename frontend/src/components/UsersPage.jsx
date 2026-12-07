import React, { useCallback, useEffect, useState } from 'react';
import { AlertCircle, KeyRound, Plus, RefreshCw, Trash2, UserCheck, UserX } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../auth';
import { PasswordInput, PasswordRules } from './AuthScreens';
import { Badge, Empty, Field, Modal, Spinner, useUI } from './ui';

const ROLE_INFO = {
  viewer: 'Read-only: can see resources, alerts and the audit log.',
  operator: 'Can provision and delete resources, run the Threat Lab and remediate alerts.',
  admin: 'Everything, plus users, AWS access keys and settings.',
};
const ROLE_TONE = { admin: 'accent', operator: 'info', viewer: 'neutral' };

function NewUserModal({ onClose, onCreated }) {
  const { minPassword } = useAuth();
  const [form, setForm] = useState({ username: '', password: '', role: 'viewer' });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.users.create({ ...form, must_change_password: true });
      onCreated();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      small
      title="Add a user"
      subtitle="They’ll be asked to choose their own password at first sign-in."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-secondary" type="button" onClick={onClose}>Cancel</button>
          <button form="new-user-form" id="new-user-submit" className="btn btn-primary" type="submit" disabled={busy || form.username.length < 3 || form.password.length < minPassword}>
            {busy ? <Spinner /> : null} Create user
          </button>
        </>
      }
    >
      <form id="new-user-form" onSubmit={submit} className="stack" style={{ gap: '0.9rem' }}>
        {error && <div className="callout callout-error"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Username" htmlFor="nu-username" hint="Lowercase letters, numbers and . _ @ -">
          <input id="nu-username" className="input" value={form.username} onChange={(e) => setForm({ ...form, username: e.target.value })} autoComplete="off" autoCapitalize="none" spellCheck={false} autoFocus />
        </Field>
        <Field label="Role" htmlFor="nu-role" hint={ROLE_INFO[form.role]}>
          <select id="nu-role" className="select" value={form.role} onChange={(e) => setForm({ ...form, role: e.target.value })}>
            <option value="viewer">Viewer</option>
            <option value="operator">Operator</option>
            <option value="admin">Admin</option>
          </select>
        </Field>
        <Field label="Temporary password" htmlFor="nu-password" hint="Share it securely; it must be changed at first sign-in.">
          <PasswordInput id="nu-password" value={form.password} onChange={(password) => setForm({ ...form, password })} autoComplete="new-password" />
          <PasswordRules password={form.password} username={form.username} min={minPassword} />
        </Field>
      </form>
    </Modal>
  );
}

function ResetPasswordModal({ user, onClose, onDone }) {
  const { minPassword } = useAuth();
  const [pw, setPw] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.users.resetPassword(user.id, pw);
      onDone();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      small
      title={`Reset password for ${user.username}`}
      subtitle="Their active sessions end now, and they must choose a new password at next sign-in."
      onClose={onClose}
      footer={
        <>
          <button className="btn btn-secondary" type="button" onClick={onClose}>Cancel</button>
          <button form="reset-pw-form" className="btn btn-primary" type="submit" disabled={busy || pw.length < minPassword}>
            {busy ? <Spinner /> : null} Reset password
          </button>
        </>
      }
    >
      <form id="reset-pw-form" onSubmit={submit} className="stack" style={{ gap: '0.9rem' }}>
        {error && <div className="callout callout-error"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Temporary password" htmlFor="rp-password">
          <PasswordInput id="rp-password" value={pw} onChange={setPw} autoComplete="new-password" autoFocus />
          <PasswordRules password={pw} username={user.username} min={minPassword} />
        </Field>
      </form>
    </Modal>
  );
}

export default function UsersPage() {
  const ui = useUI();
  const { user: me } = useAuth();
  const [users, setUsers] = useState(null);
  const [adding, setAdding] = useState(false);
  const [resetting, setResetting] = useState(null);

  const load = useCallback(async () => {
    try {
      setUsers(await api.users.list());
    } catch (err) {
      ui.error(err.message);
    }
  }, [ui]);

  useEffect(() => {
    load();
  }, [load]);

  const patch = async (u, data, okMsg) => {
    try {
      await api.users.update(u.id, data);
      ui.success(okMsg);
      load();
    } catch (err) {
      ui.error(err.message);
    }
  };

  const remove = async (u) => {
    const ok = await ui.confirm({
      title: 'Delete user?',
      message: <><strong>{u.username}</strong> will lose access immediately. Their past actions stay in the audit log.</>,
      confirmLabel: 'Delete user',
      danger: true,
    });
    if (!ok) return;
    try {
      ui.success((await api.users.delete(u.id)).message);
      load();
    } catch (err) {
      ui.error(err.message);
    }
  };

  return (
    <div className="stack">
      <div className="card">
        <div className="card-head">
          <div>
            <h2>Users</h2>
            <p>Who can sign in, and what they may do. Changing a role or disabling an account signs that person out immediately.</p>
          </div>
          <div className="row">
            <button className="btn btn-secondary btn-icon" onClick={load} aria-label="Refresh"><RefreshCw size={15} /></button>
            <button id="add-user-btn" className="btn btn-primary" onClick={() => setAdding(true)}><Plus size={15} /> Add user</button>
          </div>
        </div>

        {!users ? (
          <div className="empty"><Spinner /></div>
        ) : users.length === 0 ? (
          <Empty icon={UserCheck} title="No users">Add the first user.</Empty>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr><th>User</th><th>Role</th><th>Status</th><th>Last sign-in</th><th style={{ textAlign: 'right' }}> </th></tr>
              </thead>
              <tbody>
                {users.map((u) => {
                  const self = u.id === me?.id;
                  return (
                    <tr key={u.id}>
                      <td>
                        <div className="res-name">{u.username} {self && <Badge tone="neutral">you</Badge>}</div>
                        <div className="small dim">Added {new Date(u.created_at).toLocaleDateString()}</div>
                      </td>
                      <td>
                        <select
                          className="select"
                          style={{ width: 'auto', padding: '0.3rem 0.5rem' }}
                          value={u.role}
                          aria-label={`Role for ${u.username}`}
                          onChange={(e) => patch(u, { role: e.target.value }, `${u.username} is now ${e.target.value}.`)}
                        >
                          <option value="viewer">Viewer</option>
                          <option value="operator">Operator</option>
                          <option value="admin">Admin</option>
                        </select>
                        <div className="small dim" style={{ marginTop: 3, maxWidth: 240 }}>{ROLE_INFO[u.role]}</div>
                      </td>
                      <td>
                        <div className="tags">
                          <Badge tone={u.is_active ? 'ok' : 'neutral'}>{u.is_active ? 'active' : 'disabled'}</Badge>
                          {u.locked && <Badge tone="danger">locked</Badge>}
                          {u.must_change_password && <Badge tone="warn">must change password</Badge>}
                        </div>
                      </td>
                      <td className="small muted">{u.last_login_at ? new Date(u.last_login_at).toLocaleString() : 'never'}</td>
                      <td style={{ textAlign: 'right' }}>
                        <div className="row" style={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                          <button className="btn btn-secondary btn-sm" onClick={() => setResetting(u)}><KeyRound size={13} /> Reset password</button>
                          {!self && (
                            <button className="btn btn-secondary btn-sm" onClick={() => patch(u, { is_active: !u.is_active }, `${u.username} ${u.is_active ? 'disabled' : 'enabled'}.`)}>
                              {u.is_active ? <UserX size={13} /> : <UserCheck size={13} />} {u.is_active ? 'Disable' : 'Enable'}
                            </button>
                          )}
                          {!self && (
                            <button className="btn btn-danger btn-sm" onClick={() => remove(u)} aria-label={`Delete ${u.username}`}><Trash2 size={13} /></button>
                          )}
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </div>

      <div className="card card-pad">
        <h3 style={{ fontSize: '0.95rem', marginBottom: '0.6rem' }}>Roles</h3>
        <div className="grid grid-3">
          {Object.entries(ROLE_INFO).map(([r, text]) => (
            <div key={r}><Badge tone={ROLE_TONE[r]}>{r}</Badge><p className="small muted" style={{ marginTop: 6 }}>{text}</p></div>
          ))}
        </div>
      </div>

      {adding && <NewUserModal onClose={() => setAdding(false)} onCreated={() => { setAdding(false); ui.success('User created.'); load(); }} />}
      {resetting && <ResetPasswordModal user={resetting} onClose={() => setResetting(null)} onDone={() => { ui.success(`Password reset for ${resetting.username}.`); setResetting(null); load(); }} />}
    </div>
  );
}
