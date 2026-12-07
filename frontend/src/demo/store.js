// Persistent state for the in-browser demo. Lives in localStorage (so a refresh keeps your work);
// falls back to memory where localStorage is unavailable (private mode, Node self-tests).

const KEY = 'aegis-demo-v1';

let memory = null;

function storage() {
  try {
    if (typeof localStorage !== 'undefined') return localStorage;
  } catch {
    /* blocked */
  }
  return null;
}

export const now = () => new Date().toISOString();
export const uid = () => (globalThis.crypto?.randomUUID ? crypto.randomUUID() : `${Date.now().toString(16)}-${Math.random().toString(16).slice(2)}`);
export const hex = (n) => Array.from({ length: n }, () => Math.floor(Math.random() * 16).toString(16)).join('');

function fresh() {
  const t = now();
  return {
    v: 1,
    users: [
      { id: uid(), username: 'demo-admin', role: 'admin', is_active: true, must_change_password: false, last_login_at: t, created_at: t },
      { id: uid(), username: 'olga', role: 'operator', is_active: true, must_change_password: false, last_login_at: null, created_at: t },
      { id: uid(), username: 'vera', role: 'viewer', is_active: true, must_change_password: false, last_login_at: null, created_at: t },
    ],
    resources: [],
    alerts: [],
    audit: [],
    channels: [],
    aws: { s3: {}, ec2: {}, iam: {} },
    monitor: { last_run_at: null, last_duration_ms: null, last_trigger: null, checked: 0, problems: 0, new_alerts: 0, resolved: 0, errors: [], running: false, next_run_at: null },
    signedIn: true,
  };
}

let state = null;

export function load() {
  if (state) return state;
  const s = storage();
  try {
    const raw = s ? s.getItem(KEY) : memory;
    state = raw ? JSON.parse(raw) : fresh();
  } catch {
    state = fresh();
  }
  return state;
}

export function save() {
  const raw = JSON.stringify(state);
  const s = storage();
  try {
    s ? s.setItem(KEY, raw) : (memory = raw);
  } catch {
    memory = raw;
  }
}

export function reset() {
  state = fresh();
  save();
  return state;
}

export function audit(actor, action, resource_type, resource_id, detail) {
  const st = load();
  st.audit.unshift({ id: uid(), actor, action, resource_type, resource_id: resource_id || null, detail, timestamp: now() });
  if (st.audit.length > 300) st.audit.length = 300;
}
