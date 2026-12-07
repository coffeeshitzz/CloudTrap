import React, { useState } from 'react';
import { AlertCircle, Check, Eye, EyeOff, Lock, Shield, X } from 'lucide-react';
import { useAuth } from '../auth';
import { DEMO } from '../demoMode';
import { api } from '../api/client';
import { Field, Modal, Spinner, useUI } from './ui';

function AuthFrame({ title, subtitle, children, footer }) {
  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <div className="auth-brand">
          <div className="sb-logo"><Shield size={20} /></div>
          <div>
            <div className="auth-name">CloudTrap</div>
            <div className="auth-tag">Secure AWS provisioning</div>
          </div>
        </div>
        <h1>{title}</h1>
        {subtitle && <p className="muted auth-sub">{subtitle}</p>}
        {children}
      </div>
      {footer && <div className="auth-foot">{footer}</div>}
    </div>
  );
}

export function PasswordInput({ id, value, onChange, autoComplete, placeholder, ...rest }) {
  const [show, setShow] = useState(false);
  return (
    <div className="pw-wrap">
      <input
        id={id}
        className="input"
        type={show ? 'text' : 'password'}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        autoComplete={autoComplete}
        placeholder={placeholder}
        {...rest}
      />
      <button type="button" className="pw-toggle" onClick={() => setShow(!show)} aria-label={show ? 'Hide password' : 'Show password'} tabIndex={-1}>
        {show ? <EyeOff size={16} /> : <Eye size={16} />}
      </button>
    </div>
  );
}

/** Live checklist so people know why a password is rejected before they submit. */
export function PasswordRules({ password, username = '', min }) {
  const rules = [
    [password.length >= min, `At least ${min} characters`],
    [!username || !password.toLowerCase().includes(username.toLowerCase()), 'Doesn’t contain the username'],
    [new Set(password).size >= 5, 'Not repetitive'],
  ];
  return (
    <ul className="pw-rules">
      {rules.map(([ok, text]) => (
        <li key={text} className={ok ? 'ok' : ''}>
          {ok ? <Check size={13} strokeWidth={3} /> : <X size={13} />} {text}
        </li>
      ))}
    </ul>
  );
}

export function LoginScreen() {
  const { signIn, notice } = useAuth();
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await signIn(username, password);
    } catch (err) {
      setError(err.message);
      setPassword('');
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame
      title="Sign in"
      subtitle="Use the account an administrator created for you."
      footer={<span><Lock size={12} /> Sessions end after inactivity. Repeated failed attempts lock the account temporarily.</span>}
    >
      <form onSubmit={submit} className="stack" style={{ gap: '1rem' }}>
        {DEMO && <div className="callout callout-ok"><AlertCircle size={16} /><span><strong>Demo:</strong> enter any username and password to come back in.</span></div>}
        {notice && !error && <div className="callout callout-info"><AlertCircle size={16} /><span>{notice}</span></div>}
        {error && <div className="callout callout-error" role="alert"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Username" htmlFor="login-username">
          <input id="login-username" className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" autoCorrect="off" spellCheck={false} autoFocus required />
        </Field>
        <Field label="Password" htmlFor="login-password">
          <PasswordInput id="login-password" value={password} onChange={setPassword} autoComplete="current-password" required />
        </Field>
        <button id="login-submit" className="btn btn-primary" type="submit" disabled={busy || !username || !password}>
          {busy ? <Spinner /> : null} Sign in
        </button>
      </form>
    </AuthFrame>
  );
}

export function SetupScreen() {
  const { completeSetup, minPassword } = useAuth();
  const [code, setCode] = useState('');
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const mismatch = confirm && confirm !== password;
  const ready = code && username.trim().length >= 3 && password.length >= minPassword && password === confirm;

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await completeSetup({ setup_code: code, username, password });
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <AuthFrame
      title="Create the admin account"
      subtitle="First-time setup. The setup code is printed in the backend’s terminal log — it proves you control the server."
    >
      <form onSubmit={submit} className="stack" style={{ gap: '1rem' }}>
        {error && <div className="callout callout-error" role="alert"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Setup code" htmlFor="setup-code" hint="Looks like A1B2-C3D4-E5F6-0718">
          <input id="setup-code" className="input mono" value={code} onChange={(e) => setCode(e.target.value)} autoComplete="off" autoCapitalize="characters" spellCheck={false} autoFocus required />
        </Field>
        <Field label="Admin username" htmlFor="setup-username" hint="Lowercase letters, numbers and . _ @ -">
          <input id="setup-username" className="input" value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" autoCapitalize="none" spellCheck={false} required />
        </Field>
        <Field label="Password" htmlFor="setup-password">
          <PasswordInput id="setup-password" value={password} onChange={setPassword} autoComplete="new-password" required />
          <PasswordRules password={password} username={username} min={minPassword} />
        </Field>
        <Field label="Confirm password" htmlFor="setup-confirm">
          <PasswordInput id="setup-confirm" value={confirm} onChange={setConfirm} autoComplete="new-password" required />
          {mismatch && <span className="hint" style={{ color: 'var(--danger)' }}>Passwords don’t match.</span>}
        </Field>
        <button id="setup-submit" className="btn btn-primary" type="submit" disabled={busy || !ready}>
          {busy ? <Spinner /> : null} Create admin &amp; sign in
        </button>
      </form>
    </AuthFrame>
  );
}

/** Used both voluntarily (user menu) and when an admin forced a reset (`forced`). */
export function ChangePasswordModal({ forced = false, onClose }) {
  const { user, minPassword, refresh, signOut } = useAuth();
  const ui = useUI();
  const [current, setCurrent] = useState('');
  const [next, setNext] = useState('');
  const [confirm, setConfirm] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState(null);

  const ready = current && next.length >= minPassword && next === confirm;

  const submit = async (e) => {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      await api.auth.changePassword({ current_password: current, new_password: next });
      ui.success('Password changed. Other devices were signed out.');
      await refresh();
      onClose?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setBusy(false);
    }
  };

  return (
    <Modal
      small
      title={forced ? 'Choose a new password' : 'Change password'}
      subtitle={forced ? 'An administrator requires you to set your own password before continuing.' : undefined}
      onClose={forced ? undefined : onClose}
      footer={
        <>
          {forced ? (
            <button type="button" className="btn btn-secondary" onClick={signOut}>Sign out</button>
          ) : (
            <button type="button" className="btn btn-secondary" onClick={onClose}>Cancel</button>
          )}
          <button form="change-pw-form" id="change-pw-submit" className="btn btn-primary" type="submit" disabled={busy || !ready}>
            {busy ? <Spinner /> : null} Change password
          </button>
        </>
      }
    >
      <form id="change-pw-form" onSubmit={submit} className="stack" style={{ gap: '0.9rem' }}>
        {error && <div className="callout callout-error" role="alert"><AlertCircle size={16} /><span>{error}</span></div>}
        <Field label="Current password" htmlFor="cp-current">
          <PasswordInput id="cp-current" value={current} onChange={setCurrent} autoComplete="current-password" autoFocus />
        </Field>
        <Field label="New password" htmlFor="cp-new">
          <PasswordInput id="cp-new" value={next} onChange={setNext} autoComplete="new-password" />
          <PasswordRules password={next} username={user?.username} min={minPassword} />
        </Field>
        <Field label="Confirm new password" htmlFor="cp-confirm">
          <PasswordInput id="cp-confirm" value={confirm} onChange={setConfirm} autoComplete="new-password" />
          {confirm && confirm !== next && <span className="hint" style={{ color: 'var(--danger)' }}>Passwords don’t match.</span>}
        </Field>
      </form>
    </Modal>
  );
}
