import React, { useCallback, useEffect, useState } from 'react';
import { Activity, ChevronDown, Database, Download, History, KeyRound, LayoutDashboard, Layers, LogOut, Settings, Server, Shield, ShieldAlert, Users } from 'lucide-react';

import { api } from './api/client';
import { DEMO } from './demoMode';
import { AuthProvider, useAuth } from './auth';
import { Badge, PageHeader, UIProvider } from './components/ui';
import { ChangePasswordModal, LoginScreen, SetupScreen } from './components/AuthScreens';
import UsersPage from './components/UsersPage';
import Overview from './components/Overview';
import S3Form from './components/S3Form';
import EC2Form from './components/EC2Form';
import IAMForm from './components/IAMForm';
import ResourceList from './components/ResourceList';
import ImportExisting from './components/ImportExisting';
import AlertFeed from './components/AlertFeed';
import ThreatSimulator from './components/ThreatSimulator';
import AuditLogViewer from './components/AuditLogViewer';
import AWSSettings from './components/AWSSettings';
import AlertChannels from './components/AlertChannels';
import MonitorStatus from './components/MonitorStatus';

const SERVICES = [
  { id: 's3', icon: Database, title: 'S3 bucket', text: 'Private, encrypted object storage' },
  { id: 'ec2', icon: Server, title: 'EC2 instance', text: 'Hardened virtual server' },
  { id: 'iam', icon: KeyRound, title: 'IAM role', text: 'Least-privilege permissions' },
];

const TITLES = {
  overview: 'Overview',
  provision: 'Provision',
  inventory: 'Inventory',
  monitoring: 'Monitoring',
  audit: 'Audit log',
  users: 'Users',
  settings: 'Settings',
};

function initialTab() {
  const t = new URLSearchParams(window.location.search).get('tab');
  return t && TITLES[t] ? t : 'overview';
}

function AppShell() {
  const [tab, setTab] = useState(initialTab);
  const [installEvent, setInstallEvent] = useState(null);
  const [service, setService] = useState('s3');
  const [monitorView, setMonitorView] = useState('alerts');

  const { user, can, signOut } = useAuth();
  const [menuOpen, setMenuOpen] = useState(false);
  const [changingPw, setChangingPw] = useState(false);

  const [health, setHealth] = useState({ status: 'connecting', region: 'us-east-1' });
  const [conn, setConn] = useState(null);
  const [s3List, setS3List] = useState([]);
  const [ec2List, setEc2List] = useState([]);
  const [iamList, setIamList] = useState([]);
  const [alerts, setAlerts] = useState([]);
  const [auditLogs, setAuditLogs] = useState([]);

  const fetchData = useCallback(async () => {
    const [h, s3, ec2, iam, al, aud] = await Promise.all([
      api.settings
        .connection()
        .then((c) => ({ status: 'ok', region: c.region, conn: c }))
        // No HTTP status means the server could not be reached at all.
        .catch((e) => (e.status ? { status: 'ok', region: 'us-east-1', conn: null } : { status: 'offline', region: 'us-east-1', conn: null })),
      api.s3.list().catch(() => []),
      api.ec2.list().catch(() => []),
      api.iam.list().catch(() => []),
      api.alerts.list().catch(() => []),
      api.audit.list().catch(() => []),
    ]);
    setHealth(h);
    setConn(h.conn);
    setS3List(s3);
    setEc2List(ec2);
    setIamList(iam);
    setAlerts(al);
    setAuditLogs(aud);
  }, []);

  useEffect(() => {
    fetchData();
    const t = setInterval(fetchData, 8000);
    return () => clearInterval(t);
  }, [fetchData]);

  // Capture the browser's "install app" prompt so we can offer our own button.
  useEffect(() => {
    const onPrompt = (e) => {
      e.preventDefault();
      setInstallEvent(e);
    };
    const onInstalled = () => setInstallEvent(null);
    window.addEventListener('beforeinstallprompt', onPrompt);
    window.addEventListener('appinstalled', onInstalled);
    return () => {
      window.removeEventListener('beforeinstallprompt', onPrompt);
      window.removeEventListener('appinstalled', onInstalled);
    };
  }, []);

  const install = async () => {
    if (!installEvent) return;
    installEvent.prompt();
    await installEvent.userChoice;
    setInstallEvent(null);
  };

  const go = (next, arg) => {
    if (next === 'provision' && arg) setService(arg);
    if (next === 'monitoring' && arg) setMonitorView(arg);
    setTab(next);
    window.scrollTo({ top: 0 });
  };

  const openAlerts = alerts.filter((a) => a.status === 'open');
  const total = s3List.length + ec2List.length + iamList.length;
  const resources = { s3List, ec2List, iamList, onRefresh: fetchData };

  const nav = [
    { section: 'Workspace' },
    { id: 'overview', label: 'Overview', icon: LayoutDashboard },
    ...(can.write ? [{ id: 'provision', label: 'Provision', icon: Layers }] : []),
    { id: 'inventory', label: 'Inventory', icon: Database, count: total },
    { section: 'Security' },
    { id: 'monitoring', label: 'Monitoring', icon: ShieldAlert, count: openAlerts.length, alert: openAlerts.length > 0 },
    { id: 'audit', label: 'Audit log', short: 'Audit', icon: History },
    ...(can.admin
      ? [
          { section: 'System' },
          { id: 'users', label: 'Users', icon: Users },
          { id: 'settings', label: 'Settings', icon: Settings },
        ]
      : []),
  ];

  const statusLabel =
    health.status === 'connecting' ? 'Connecting…' : health.status === 'offline' ? 'Backend offline' : DEMO ? 'Browser demo' : conn?.status === 'connected' ? 'Live AWS' : 'AWS disconnected';
  const statusDot = health.status === 'offline' ? 'bad' : health.status === 'connecting' ? '' : DEMO || conn?.status !== 'connected' ? 'warn' : 'ok';

  return (
    <div className="app">
      <aside className="sidebar">
        <div className="sb-brand">
          <div className="sb-logo"><Shield size={19} /></div>
          <div>
            <div className="sb-title">CloudTrap</div>
            <div className="sb-sub">Secure AWS provisioning</div>
          </div>
        </div>
        <nav className="sb-nav">
          {nav.map((n, i) =>
            n.section ? (
              <div className="sb-section" key={i}>{n.section}</div>
            ) : (
              <button key={n.id} id={`nav-${n.id}`} className={`sb-link ${tab === n.id ? 'active' : ''}`} onClick={() => go(n.id)}>
                <n.icon size={17} />
                {n.label}
                {n.count > 0 && <span className={`count ${n.alert ? 'alert' : ''}`}>{n.count}</span>}
              </button>
            )
          )}
        </nav>
        <div className="sb-foot">v1.0 · {health.region}</div>
      </aside>

      <div className="main">
        <header className="topbar">
          <div className="topbar-title">{TITLES[tab]}</div>
          <div className="brand-mini">
            <div className="sb-logo"><Shield size={15} /></div>
            CloudTrap
          </div>
          <div className="topbar-right">
            {installEvent && (
              <button className="btn btn-secondary btn-sm" id="install-app-btn" onClick={install}>
                <Download size={14} /> Install app
              </button>
            )}
            <button className="pill" id="header-status-badge" onClick={() => can.admin && go('settings')} title={can.admin ? 'Open settings' : 'Connection status'} style={can.admin ? undefined : { cursor: 'default' }}>
              <span className={`dot ${statusDot}`} />
              {statusLabel}
              {conn?.account_id && <span className="dim mono">· {conn.account_id}</span>}
            </button>
            <button className="pill" id="header-region-badge" onClick={() => can.admin && go('settings')} style={can.admin ? undefined : { cursor: 'default' }}>{health.region}</button>

            <div className="user-menu">
              <button className="user-btn" id="user-menu-btn" onClick={() => setMenuOpen(!menuOpen)} aria-haspopup="menu" aria-expanded={menuOpen}>
                <span className="avatar">{(user?.username || '?').slice(0, 2).toUpperCase()}</span>
                <span className="user-name">{user?.username}</span>
                <ChevronDown size={14} />
              </button>
              {menuOpen && (
                <>
                  <div className="menu-scrim" onClick={() => setMenuOpen(false)} />
                  <div className="menu" role="menu">
                    <div className="menu-head">
                      <strong>{user?.username}</strong>
                      <Badge tone={user?.role === 'admin' ? 'accent' : user?.role === 'operator' ? 'info' : 'neutral'}>{user?.role}</Badge>
                    </div>
                    <button role="menuitem" id="change-password-btn" onClick={() => { setMenuOpen(false); setChangingPw(true); }}><KeyRound size={15} /> Change password</button>
                    <button role="menuitem" id="sign-out-btn" onClick={() => { setMenuOpen(false); signOut(); }}><LogOut size={15} /> Sign out</button>
                  </div>
                </>
              )}
            </div>
          </div>
        </header>

        <main className="content">
          {DEMO && (
            <div className="callout callout-info demo-banner" id="demo-banner">
              <Shield size={16} />
              <span>
                <strong>Interactive demo.</strong> Everything runs in your browser against a simulated AWS account — nothing is sent anywhere and nothing real is touched.
                Provision resources, run the Threat Lab, then secure what you broke.
              </span>
              <span className="row" style={{ gap: '0.4rem' }}>
                <button className="btn btn-secondary btn-sm" id="demo-reset-btn" onClick={() => import('./demo/engine.js').then((m) => { m.resetDemo(); window.location.reload(); })}>Reset demo</button>
                <a className="btn btn-secondary btn-sm" href="https://github.com/AasthaThakker/Cloud-Project" target="_blank" rel="noreferrer">Get the code</a>
              </span>
            </div>
          )}

          {health.status === 'offline' && (
            <div className="callout callout-error" style={{ marginBottom: '1.25rem' }}>
              <Activity size={16} />
              <span>Can’t reach the backend API. Start it with <code>python -m uvicorn app.main:app --port 8000</code> from the <code>backend</code> folder.</span>
            </div>
          )}

          {tab === 'overview' && (
            <Overview go={go} health={health} conn={conn} counts={{ s3: s3List.length, ec2: ec2List.length, iam: iamList.length }} alerts={alerts} resources={resources} />
          )}

          {!can.write && (
            <div className="callout callout-info" style={{ marginBottom: '1.25rem' }}>
              <Shield size={16} />
              <span>You have <strong>read-only</strong> access. Ask an administrator for the operator role to provision resources or remediate alerts.</span>
            </div>
          )}

          {tab === 'provision' && can.write && (
            <>
              <PageHeader
                title="Provision a resource"
                description="Choose a service, fill in the essentials, then review the exact configuration before anything is created."
              />
              <div className="grid grid-3 svc-picker" style={{ marginBottom: '1.25rem' }}>
                {SERVICES.map((s) => (
                  <button key={s.id} id={`select-service-${s.id}`} className={`svc-card ${service === s.id ? 'active' : ''}`} onClick={() => setService(s.id)}>
                    <span className={`svc-icon ${s.id}`}><s.icon size={19} /></span>
                    <div>
                      <h3>{s.title}</h3>
                      <p>{s.text}</p>
                    </div>
                  </button>
                ))}
              </div>
              {service === 's3' && <S3Form onResourceCreated={fetchData} defaultRegion={health.region} />}
              {service === 'ec2' && <EC2Form onResourceCreated={fetchData} defaultRegion={health.region} />}
              {service === 'iam' && <IAMForm onResourceCreated={fetchData} defaultRegion={health.region} />}
            </>
          )}

          {tab === 'inventory' && (
            <>
              <PageHeader title="Inventory" description="Everything CloudTrap provisions or monitors. Deleting something CloudTrap created removes it from AWS; an existing resource you added is only un-monitored, never deleted." />
              {can.write && !DEMO && <ImportExisting defaultRegion={health.region} onImported={fetchData} onGoAlerts={() => go('monitoring', 'alerts')} />}
              <ResourceList {...resources} onGoProvision={() => go('provision')} />
            </>
          )}

          {tab === 'monitoring' && (
            <>
              <PageHeader title="Monitoring" description="Detection rules flag risky changes — public buckets, open SSH, wildcard IAM policies, disabled encryption and long-lived keys.">
                <div className="seg">
                  <button id="monitor-alerts" className={monitorView === 'alerts' ? 'active' : ''} onClick={() => setMonitorView('alerts')}>
                    Alerts{openAlerts.length > 0 ? ` (${openAlerts.length})` : ''}
                  </button>
                  <button id="monitor-lab" className={monitorView === 'lab' ? 'active' : ''} onClick={() => setMonitorView('lab')}>Threat Lab</button>
                </div>
              </PageHeader>
              <MonitorStatus onScanned={fetchData} onGoSettings={() => can.admin && go('settings')} />
              {monitorView === 'alerts' ? (
                <AlertFeed alerts={alerts} onAlertUpdated={fetchData} onGoLab={() => setMonitorView('lab')} />
              ) : (
                <ThreatSimulator onThreatTriggered={fetchData} onGoAlerts={() => setMonitorView('alerts')} />
              )}
            </>
          )}

          {tab === 'audit' && (
            <>
              <PageHeader title="Audit log" description="A permanent record of who did what." />
              <AuditLogViewer logs={auditLogs} onRefresh={fetchData} />
            </>
          )}

          {tab === 'users' && can.admin && (
            <>
              <PageHeader title="Users" description="Manage who can sign in and what they can do." />
              <UsersPage />
            </>
          )}

          {tab === 'settings' && can.admin && (
            <>
              <PageHeader title="Settings" description="Manage the AWS connection, region and credentials." />
              <div className="stack">
                <AWSSettings onSettingsUpdated={fetchData} />
                <AlertChannels />
              </div>
            </>
          )}
        </main>
      </div>

      {changingPw && <ChangePasswordModal onClose={() => setChangingPw(false)} />}

      {/* Phone navigation */}
      <nav className="bottom-nav" aria-label="Primary">
        {nav.filter((n) => n.id).map((n) => (
          <button key={n.id} id={`bn-${n.id}`} className={`bn-link ${tab === n.id ? 'active' : ''}`} onClick={() => go(n.id)}>
            <n.icon size={20} />
            {n.short || n.label}
            {n.alert && <span className="bn-badge">{n.count}</span>}
          </button>
        ))}
      </nav>
    </div>
  );
}

function AuthGate() {
  const { phase, user } = useAuth();

  if (phase === 'loading') {
    return (
      <div className="auth-wrap">
        <div className="muted"><span className="spinner" /> Loading…</div>
      </div>
    );
  }
  if (phase === 'setup') return <SetupScreen />;
  if (phase === 'signed-out') return <LoginScreen />;
  return (
    <>
      <AppShell />
      {user?.must_change_password && <ChangePasswordModal forced />}
    </>
  );
}

export default function App() {
  return (
    <UIProvider>
      <AuthProvider>
        <AuthGate />
      </AuthProvider>
    </UIProvider>
  );
}
