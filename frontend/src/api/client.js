/**
 * API client for the FastAPI backend.
 *
 * Authentication uses an HttpOnly session cookie that JavaScript cannot read. For every
 * state-changing request we echo the (readable) CSRF cookie in an X-CSRF-Token header,
 * which the backend compares against the session.
 */

import { DEMO } from '../demoMode';

const BASE_URL = '/api';
const SAFE = new Set(['GET', 'HEAD', 'OPTIONS']);

function failure(status, detail, endpoint) {
  const message = detail?.message || (Array.isArray(detail) ? detail.map((d) => d.msg).join('; ') : detail) || 'Request failed';
  const err = new Error(typeof message === 'string' ? message : JSON.stringify(message));
  err.status = status;
  err.data = { detail };
  if (status === 401 && !endpoint.startsWith('/auth/login')) {
    window.dispatchEvent(new CustomEvent('aegis:unauthorized', { detail: err.message }));
  }
  return err;
}

// Demo build: the same endpoints, answered by a simulated backend running in the browser.
async function demoRequest(endpoint, options) {
  const { handle } = await import('../demo/engine.js');
  try {
    return await handle((options.method || 'GET').toUpperCase(), endpoint, options.body ? JSON.parse(options.body) : undefined);
  } catch (e) {
    if (typeof e.status === 'number') throw failure(e.status, e.detail, endpoint);
    throw e;
  }
}

function csrfToken() {
  const m = document.cookie.match(/(?:^|;\s*)aegis_csrf=([^;]+)/);
  return m ? decodeURIComponent(m[1]) : '';
}

async function request(endpoint, options = {}) {
  if (DEMO) return demoRequest(endpoint, options);
  const method = (options.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...options.headers };
  if (!SAFE.has(method)) {
    const token = csrfToken();
    if (token) headers['X-CSRF-Token'] = token;
  }

  const response = await fetch(`${BASE_URL}${endpoint}`, { ...options, method, headers, credentials: 'same-origin' });

  if (!response.ok) {
    let errBody;
    try {
      errBody = await response.json();
    } catch {
      errBody = { detail: response.statusText };
    }
    const detail = errBody.detail;
    const message = detail?.message || (Array.isArray(detail) ? detail.map((d) => d.msg).join('; ') : detail) || 'Request failed';
    const err = new Error(typeof message === 'string' ? message : JSON.stringify(message));
    err.status = response.status;
    err.data = errBody;

    // A 401 on anything except the sign-in call itself means the session is gone.
    if (response.status === 401 && !endpoint.startsWith('/auth/login')) {
      window.dispatchEvent(new CustomEvent('aegis:unauthorized', { detail: err.message }));
    }
    throw err;
  }

  return response.json();
}

const post = (url, body) => request(url, { method: 'POST', body: body === undefined ? undefined : JSON.stringify(body) });

export const api = {
  getHealth: () => request('/health'),

  auth: {
    status: () => request('/auth/status'),
    setup: (data) => post('/auth/setup', data),
    login: (data) => post('/auth/login', data),
    logout: () => post('/auth/logout'),
    me: () => request('/auth/me'),
    changePassword: (data) => post('/auth/change-password', data),
  },

  users: {
    list: () => request('/users'),
    create: (data) => post('/users', data),
    update: (id, data) => request(`/users/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
    resetPassword: (id, newPassword) => post(`/users/${id}/reset-password`, { new_password: newPassword }),
    delete: (id) => request(`/users/${id}`, { method: 'DELETE' }),
  },

  credentials: {
    list: () => request('/credentials'),
    add: (data) => post('/credentials', data),
    activate: (id) => post(`/credentials/${id}/activate`),
    test: (id) => post(`/credentials/${id}/test`),
    delete: (id) => request(`/credentials/${id}`, { method: 'DELETE' }),
  },

  templates: {
    get: (service) => request(`/templates/${service}`),
  },

  s3: {
    preview: (data) => post('/s3/preview', data),
    create: (data) => post('/s3/create', data),
    list: () => request('/s3/'),
    delete: (id) => request(`/s3/${id}`, { method: 'DELETE' }),
  },

  ec2: {
    enableInstanceConnect: (id) => request(`/ec2/${id}/instance-connect`, { method: 'POST' }),
    preview: (data) => post('/ec2/preview', data),
    create: (data) => post('/ec2/create', data),
    list: () => request('/ec2/'),
    delete: (id) => request(`/ec2/${id}`, { method: 'DELETE' }),
  },

  iam: {
    preview: (data) => post('/iam/preview', data),
    create: (data) => post('/iam/create', data),
    list: () => request('/iam/'),
    delete: (id) => request(`/iam/${id}`, { method: 'DELETE' }),
  },

  imports: {
    discover: (service, region) => request(`/import/${service}/discover${region ? `?region=${encodeURIComponent(region)}` : ''}`),
    add: (service, data) => post(`/import/${service}`, data),
  },

  alerts: {
    list: (params = {}) => {
      const qs = new URLSearchParams(params).toString();
      return request(`/alerts/${qs ? `?${qs}` : ''}`);
    },
    remediate: (id) => post(`/alerts/${id}/remediate`),
    update: (id, status) => request(`/alerts/${id}`, { method: 'PATCH', body: JSON.stringify({ status }) }),
    verify: (id) => post(`/alerts/${id}/verify`),
    dismiss: (id) => post(`/alerts/${id}/dismiss`),
  },

  audit: {
    list: (limit = 50) => request(`/audit/?limit=${limit}`),
  },

  monitor: {
    status: () => request('/monitor/status'),
    scan: () => post('/monitor/scan'),
  },

  notifications: {
    list: () => request('/notifications'),
    add: (data) => post('/notifications', data),
    update: (id, data) => request(`/notifications/${id}`, { method: 'PATCH', body: JSON.stringify(data) }),
    test: (id) => post(`/notifications/${id}/test`),
    delete: (id) => request(`/notifications/${id}`, { method: 'DELETE' }),
  },

  lab: {
    scenarios: () => request('/lab/scenarios'),
    status: () => request('/lab'),
    launch: (id) => post(`/lab/launch/${id}`),
    cleanup: () => request('/lab', { method: 'DELETE' }),
  },

  simulate: {
    scenarios: () => request('/simulate/scenarios'),
    trigger: (ruleType, targetName = '') => {
      const url = `/simulate/trigger/${ruleType}${targetName ? `?target_name=${encodeURIComponent(targetName)}` : ''}`;
      return post(url);
    },
  },

  settings: {
    connection: () => request('/settings/connection'),
    get: () => request('/settings/aws'),
    update: (data) => post('/settings/aws', data),
    policy: () => request('/settings/policy'),
  },
};
