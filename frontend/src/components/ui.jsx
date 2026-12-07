import React, { createContext, useCallback, useContext, useRef, useState } from 'react';
import { AlertCircle, AlertTriangle, CheckCircle2, Info, X } from 'lucide-react';

/* ── Toasts + confirm dialog (replaces window.alert / window.confirm) ───── */
const UIContext = createContext(null);
export const useUI = () => useContext(UIContext);

export function UIProvider({ children }) {
  const [toasts, setToasts] = useState([]);
  const [dialog, setDialog] = useState(null);
  const idRef = useRef(0);

  const dismiss = useCallback((id) => setToasts((t) => t.filter((x) => x.id !== id)), []);

  const toast = useCallback(
    (type, message, ms = 5000) => {
      const id = ++idRef.current;
      setToasts((t) => [...t, { id, type, message }]);
      setTimeout(() => dismiss(id), ms);
    },
    [dismiss]
  );

  const confirm = useCallback(
    (opts) => new Promise((resolve) => setDialog({ ...opts, resolve })),
    []
  );

  const closeDialog = (result) => {
    dialog?.resolve(result);
    setDialog(null);
  };

  const icons = { success: CheckCircle2, error: AlertCircle, info: Info };

  return (
    <UIContext.Provider
      value={{
        confirm,
        success: (m) => toast('success', m),
        error: (m) => toast('error', m, 8000),
        info: (m) => toast('info', m),
      }}
    >
      {children}

      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => {
          const Icon = icons[t.type];
          const color = t.type === 'success' ? '#059669' : t.type === 'error' ? '#dc2626' : 'var(--accent)';
          return (
            <div key={t.id} className={`toast ${t.type}`}>
              <Icon size={17} color={color} style={{ flexShrink: 0, marginTop: 1 }} />
              <span style={{ flex: 1 }}>{t.message}</span>
              <button className="btn btn-ghost btn-icon" style={{ padding: 0 }} onClick={() => dismiss(t.id)} aria-label="Dismiss">
                <X size={14} />
              </button>
            </div>
          );
        })}
      </div>

      {dialog && (
        <Modal
          small
          title={dialog.title}
          onClose={() => closeDialog(false)}
          footer={
            <>
              <button className="btn btn-secondary" onClick={() => closeDialog(false)}>
                Cancel
              </button>
              <button
                id="confirm-dialog-ok"
                className={`btn ${dialog.danger ? 'btn-danger-solid' : 'btn-primary'}`}
                onClick={() => closeDialog(true)}
              >
                {dialog.confirmLabel || 'Confirm'}
              </button>
            </>
          }
        >
          <div className="muted">{dialog.message}</div>
        </Modal>
      )}
    </UIContext.Provider>
  );
}

/* ── Modal ──────────────────────────────────────────────────────────────── */
export function Modal({ title, subtitle, children, footer, onClose, small }) {
  return (
    <div className="overlay" onMouseDown={(e) => e.target === e.currentTarget && onClose?.()}>
      <div className={`modal ${small ? 'sm' : ''}`} role="dialog" aria-modal="true" aria-label={title}>
        <div className="modal-head">
          <div>
            <h3>{title}</h3>
            {subtitle && <p>{subtitle}</p>}
          </div>
          {onClose && (
            <button className="btn btn-ghost btn-icon" onClick={onClose} aria-label="Close" id="close-modal-btn">
              <X size={18} />
            </button>
          )}
        </div>
        <div className="modal-body">{children}</div>
        {footer && <div className="modal-foot">{footer}</div>}
      </div>
    </div>
  );
}

/* ── Small building blocks ─────────────────────────────────────────────── */
export function PageHeader({ title, description, children }) {
  return (
    <div className="page-head">
      <div>
        <h1>{title}</h1>
        {description && <p>{description}</p>}
      </div>
      {children}
    </div>
  );
}

export function Badge({ tone = 'neutral', children }) {
  return <span className={`badge badge-${tone}`}>{children}</span>;
}

export const severityTone = { critical: 'danger', high: 'warn', medium: 'info', low: 'neutral' };
export const statusTone = { open: 'danger', acknowledged: 'warn', remediated: 'ok', resolved: 'ok', dismissed: 'neutral', active: 'ok', deleted: 'neutral' };

export function Field({ label, htmlFor, required, hint, children, className = '' }) {
  return (
    <div className={`field ${className}`}>
      {label && (
        <label className="label" htmlFor={htmlFor}>
          {label}
          {required && <span className="req">*</span>}
        </label>
      )}
      {children}
      {hint && <span className="hint">{hint}</span>}
    </div>
  );
}

export function Toggle({ id, checked, onChange, title, description, mustBeOn }) {
  const cls = checked ? 'on' : mustBeOn ? 'off-bad' : '';
  return (
    <label className={`toggle ${cls}`} htmlFor={id}>
      <input id={id} type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} />
      <div>
        <strong>{title}</strong>
        <span className="sub">{description}</span>
      </div>
    </label>
  );
}

export function Callouts({ issues }) {
  if (!issues?.length) return null;
  return (
    <div className="callouts">
      {issues.map((i, idx) => (
        <div key={idx} className={`callout ${i.level === 'error' ? 'callout-error' : 'callout-warn'}`}>
          {i.level === 'error' ? <AlertCircle size={16} /> : <AlertTriangle size={16} />}
          <span>{i.text}</span>
        </div>
      ))}
    </div>
  );
}

export function Empty({ icon: Icon, title, children, action }) {
  return (
    <div className="empty">
      <div className="empty-icon">
        <Icon size={22} />
      </div>
      <h3>{title}</h3>
      <p>{children}</p>
      {action}
    </div>
  );
}

export function Spinner() {
  return <span className="spinner" aria-hidden="true" />;
}

export const REGIONS = [
  ['us-east-1', 'US East (N. Virginia)'],
  ['us-east-2', 'US East (Ohio)'],
  ['us-west-1', 'US West (N. California)'],
  ['us-west-2', 'US West (Oregon)'],
  ['eu-west-1', 'Europe (Ireland)'],
  ['eu-central-1', 'Europe (Frankfurt)'],
  ['ap-southeast-1', 'Asia Pacific (Singapore)'],
  ['ap-south-1', 'Asia Pacific (Mumbai)'],
];

export function RegionSelect({ id, value, onChange }) {
  return (
    <select id={id} className="select" value={value} onChange={(e) => onChange(e.target.value)}>
      {REGIONS.map(([code, name]) => (
        <option key={code} value={code}>
          {name} — {code}
        </option>
      ))}
    </select>
  );
}
