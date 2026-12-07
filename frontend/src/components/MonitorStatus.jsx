import React, { useCallback, useEffect, useState } from 'react';
import { Activity, AlertCircle, BellRing, CheckCircle2, RefreshCw } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../auth';
import { Badge, Spinner, useUI } from './ui';

function ago(date) {
  if (!date) return 'never';
  const s = Math.max(0, Math.round((Date.now() - new Date(date).getTime()) / 1000));
  if (s < 60) return `${s}s ago`;
  if (s < 3600) return `${Math.round(s / 60)} min ago`;
  return `${Math.round(s / 3600)} h ago`;
}

function inFuture(date) {
  if (!date) return null;
  const s = Math.round((new Date(date).getTime() - Date.now()) / 1000);
  if (s <= 0) return 'any moment';
  return s < 60 ? `in ${s}s` : `in ${Math.round(s / 60)} min`;
}

/** Shows that live monitoring is on, what the last check found, and lets people scan on demand. */
export default function MonitorStatus({ onScanned, onGoSettings }) {
  const ui = useUI();
  const { can } = useAuth();
  const [st, setSt] = useState(null);
  const [channels, setChannels] = useState(null);
  const [scanning, setScanning] = useState(false);

  const load = useCallback(async () => {
    try {
      setSt(await api.monitor.status());
    } catch {
      /* the app shell shows connectivity problems */
    }
    if (can.admin) {
      try {
        setChannels(await api.notifications.list());
      } catch {
        setChannels(null);
      }
    }
  }, [can.admin]);

  useEffect(() => {
    load();
    const t = setInterval(load, 10000);
    return () => clearInterval(t);
  }, [load]);

  const scan = async () => {
    setScanning(true);
    try {
      const r = await api.monitor.scan();
      ui.success(
        r.new_alerts
          ? `Scan complete: ${r.new_alerts} new alert${r.new_alerts === 1 ? '' : 's'} found.`
          : `Scan complete: ${r.checked} resource${r.checked === 1 ? '' : 's'} checked, nothing new.`
      );
      if (r.errors?.length) ui.error(`Couldn't check everything: ${r.errors[0]}`);
      await load();
      onScanned?.();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setScanning(false);
    }
  };

  if (!st) return null;
  const live = st.enabled;
  const activeChannels = channels?.filter((c) => c.enabled) || [];
  const failing = channels?.filter((c) => c.enabled && c.last_status === 'error') || [];

  return (
    <div className="card" style={{ marginBottom: '1.25rem' }}>
      <div className="card-body">
        <div className="row spread wrap" style={{ alignItems: 'flex-start', gap: '1rem' }}>
          <div className="row" style={{ alignItems: 'flex-start' }}>
            <span className="svc-icon" style={{ background: live ? 'var(--ok-soft)' : 'var(--surface-2)', color: live ? 'var(--ok)' : 'var(--muted)' }}>
              <Activity size={18} />
            </span>
            <div>
              <div className="row" style={{ gap: '0.5rem' }}>
                <h2 style={{ fontSize: '1rem' }}>Live monitoring</h2>
                <Badge tone={live ? 'ok' : 'neutral'}>{live ? 'on' : 'off'}</Badge>
              </div>
              <p className="small muted" style={{ marginTop: 2, maxWidth: 560 }}>
                {live
                  ? `Every ${Math.round(st.interval_seconds / 60) || '<1'} min the server re-checks every resource it provisioned against its secure baseline, and alerts if anything was weakened, stopped, terminated or deleted.`
                  : 'Live monitoring is switched off (MONITOR_INTERVAL_SECONDS=0).'}
              </p>
              <p className="small dim" style={{ marginTop: 4 }}>
                {st.running ? 'Scanning now…' : <>Last scan {ago(st.last_run_at)}{st.last_run_at && <> · {st.checked} checked · {st.problems} problem{st.problems === 1 ? '' : 's'}</>}{live && st.next_run_at && <> · next {inFuture(st.next_run_at)}</>}</>}
              </p>
            </div>
          </div>
          {can.write && (
            <button id="scan-now-btn" className="btn btn-secondary" onClick={scan} disabled={scanning || st.running}>
              {scanning ? <Spinner /> : <RefreshCw size={15} />} Scan now
            </button>
          )}
        </div>

        {st.errors?.length > 0 && (
          <div className="callout callout-warn" style={{ marginTop: '0.9rem' }}>
            <AlertCircle size={16} />
            <span>The last scan couldn’t check everything: {st.errors[0]}</span>
          </div>
        )}

        {channels && (
          <div className="callout" style={{ marginTop: '0.9rem', background: activeChannels.length ? 'var(--surface-2)' : 'var(--warn-soft)', borderColor: activeChannels.length ? 'var(--border)' : 'var(--warn-border)', color: 'var(--text)', alignItems: 'center' }}>
            {activeChannels.length ? <CheckCircle2 size={16} color="var(--ok)" /> : <BellRing size={16} color="var(--warn)" />}
            <span style={{ flex: 1 }}>
              {activeChannels.length
                ? <>Alerts are sent to <strong>{activeChannels.map((c) => c.name).join(', ')}</strong>.{failing.length > 0 && <> <span style={{ color: 'var(--danger)' }}>{failing.map((c) => c.name).join(', ')} failed last time — check Settings.</span></>}</>
                : <><strong>No notification channel is set up</strong>, so alerts only appear on this page. Add Slack/Teams, email or SNS to be told the moment something is weakened.</>}
            </span>
            <button className="btn btn-secondary btn-sm" onClick={onGoSettings}>{activeChannels.length ? 'Manage' : 'Set up'}</button>
          </div>
        )}
      </div>
    </div>
  );
}
