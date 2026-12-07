import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, ChevronDown, ChevronRight, Flame, Info, Trash2, Zap } from 'lucide-react';
import { api } from '../api/client';
import { useAuth } from '../auth';
import { SHOW_SIMULATION } from '../features';
import { Badge, Spinner, severityTone, useUI } from './ui';

const LIVE_STEPS = [
  ['Pick an attack', 'Each card is a real mistake an admin (or attacker) could make — open SSH to the internet, attach AdministratorAccess, turn off Block Public Access…'],
  ['A disposable victim is created', 'CloudTrap provisions its own lab bucket, role or instance (named cp-threatlab-…) from the hardened templates. Your own resources are never touched.'],
  ['The vulnerability is REALLY applied in AWS', 'The change is made for real, so the resource genuinely becomes insecure. Every scenario is reversible and none exposes data.'],
  ['The live monitor detects it', 'The same scan that watches your real resources notices the drift and raises a real alert, sent to your notification channels.'],
  ['You secure it — and only then does it close', 'Auto-remediate fixes it, then re-checks AWS. The alert closes only when the resource is verified secure. If you fix it by hand, use Re-check (or wait for the next scan).'],
];

const DRILL_STEPS = [
  ['A fake CloudTrail event is built', 'The record AWS would write if someone really did it. Nothing is sent to AWS and nothing is created.'],
  ['The real detection rules judge it', 'If a rule fires, an alert is stored (marked “simulation”) and sent to your channels — proving detection and notifications work.'],
  ['Nothing real to secure', 'Because nothing was changed in AWS there is nothing to fix, so these alerts can only be dismissed. Use Live fire to practise securing a real vulnerability.'],
];

function Steps({ steps }) {
  return (
    <div className="stack" style={{ gap: '0.9rem', margin: '0.8rem 0 0.4rem' }}>
      {steps.map(([t, d], i) => (
        <div className="step" key={t}>
          <div className="step-num">{i + 1}</div>
          <div><h4>{t}</h4><p>{d}</p></div>
        </div>
      ))}
    </div>
  );
}

const VICTIM = { s3: 'S3 bucket', ec2: 'EC2 instance', iam: 'IAM role' };

function LiveFire({ onThreatTriggered, onGoAlerts }) {
  const ui = useUI();
  const { can } = useAuth();
  const [scenarios, setScenarios] = useState(null);
  const [lab, setLab] = useState({ resources: [] });
  const [busy, setBusy] = useState(null);
  const [cleaning, setCleaning] = useState(false);
  const [last, setLast] = useState(null);

  const loadLab = useCallback(async () => {
    try {
      setLab(await api.lab.status());
    } catch {
      /* shell shows connectivity problems */
    }
  }, []);

  useEffect(() => {
    api.lab.scenarios().then(setScenarios).catch((e) => ui.error(e.message));
    loadLab();
  }, [ui, loadLab]);

  const launch = async (s) => {
    const needsInstance = s.victim === 'ec2' && !lab.resources.some((r) => r.type === 'ec2');
    const ok = await ui.confirm({
      title: `Create a real vulnerability?`,
      confirmLabel: 'Launch live fire',
      danger: !!s.danger,
      message: (
        <div className="stack" style={{ gap: '0.6rem' }}>
          <div><strong>{s.title}</strong></div>
          <div>This <strong>really changes AWS</strong>: {s.does}</div>
          {s.danger && <div className="callout callout-warn"><AlertTriangle size={16} /><span>{s.danger}</span></div>}
          {needsInstance && <div className="small">A disposable lab EC2 instance (t3.micro) will be launched first — about a minute, and a few cents per day until you clean up the lab.</div>}
          <div className="small">The alert will stay open until the resource is verified secure again.</div>
        </div>
      ),
    });
    if (!ok) return;
    setBusy(s.id);
    try {
      const r = await api.lab.launch(s.id);
      setLast(r);
      ui.success(`${r.applied}. The monitor detected it as “${r.rule_name}” — secure it from the Monitoring page.`);
      await loadLab();
      onThreatTriggered?.();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setBusy(null);
    }
  };

  const cleanup = async () => {
    const ok = await ui.confirm({
      title: 'Clean up the Threat Lab?',
      message: 'This deletes every disposable lab resource. Their alerts close because the vulnerable resources no longer exist.',
      confirmLabel: 'Delete lab resources',
      danger: true,
    });
    if (!ok) return;
    setCleaning(true);
    try {
      const r = await api.lab.cleanup();
      ui.success(`Deleted ${r.deleted.length} lab resource${r.deleted.length === 1 ? '' : 's'}.${r.errors.length ? ` Some failed: ${r.errors[0]}` : ''}`);
      setLast(null);
      await loadLab();
      onThreatTriggered?.();
    } catch (err) {
      ui.error(err.message);
    } finally {
      setCleaning(false);
    }
  };

  return (
    <div className="stack">
      <div className="card">
        <div className="card-head">
          <div>
            <h2>Lab resources</h2>
            <p>Disposable victims the Threat Lab created. They are the only things live fire ever changes.</p>
          </div>
          <button id="lab-cleanup-btn" className="btn btn-danger btn-sm" onClick={cleanup} disabled={cleaning || !can.write || lab.resources.length === 0}>
            {cleaning ? <Spinner /> : <Trash2 size={14} />} Clean up lab
          </button>
        </div>
        <div className="card-body">
          {lab.resources.length === 0 ? (
            <span className="small muted">None yet. Launching an attack creates the lab bucket, role or instance it needs.</span>
          ) : (
            <div className="tags">
              {lab.resources.map((r) => (
                <Badge key={r.id} tone={r.open_alerts ? 'danger' : 'ok'}>
                  {VICTIM[r.type]} · {r.name} · {r.open_alerts ? `${r.open_alerts} open alert${r.open_alerts === 1 ? '' : 's'}` : 'secure'}
                </Badge>
              ))}
            </div>
          )}
          {SHOW_SIMULATION && <div className="callout callout-info" style={{ marginTop: '0.8rem' }}><Info size={16} /><span>The lab uses the simulated AWS account in this browser demo.</span></div>}
          {last && (
            <div className="callout callout-ok" style={{ marginTop: '0.8rem', alignItems: 'center' }}>
              <Flame size={16} />
              <span style={{ flex: 1 }}><strong>{last.title}</strong> — {last.applied}. Detected as <code>{last.rule_name}</code> ({last.severity}).</span>
              {onGoAlerts && <button className="btn btn-secondary btn-sm" onClick={onGoAlerts}>Secure it</button>}
            </div>
          )}
        </div>
      </div>

      <div className="grid grid-3">
        {!scenarios && <div className="empty"><Spinner /></div>}
        {scenarios?.map((s) => (
          <div key={s.id} className="scenario">
            <div className="row spread" style={{ alignItems: 'flex-start' }}>
              <strong style={{ fontSize: '0.9rem' }}>{s.title}</strong>
              <Badge tone={severityTone[s.severity]}>{s.severity}</Badge>
            </div>
            <div className="tags"><Badge tone="accent">{VICTIM[s.victim]}</Badge><Badge tone="warn">real change</Badge></div>
            <p>{s.description}</p>
            <div className="small muted"><strong>What it does:</strong> {s.does}</div>
            {s.danger && <div className="small" style={{ color: 'var(--warn)' }}>⚠ {s.danger}</div>}
            <button id={`launch-btn-${s.id}`} className="btn btn-secondary btn-sm" disabled={!!busy || !can.write} onClick={() => launch(s)}>
              {busy === s.id ? <><Spinner /> Launching…</> : <><Flame size={14} /> Launch live fire</>}
            </button>
          </div>
        ))}
      </div>
    </div>
  );
}

function Drill({ onThreatTriggered, onGoAlerts }) {
  const ui = useUI();
  const { can } = useAuth();
  const [scenarios, setScenarios] = useState(null);
  const [loading, setLoading] = useState(null);

  useEffect(() => {
    api.simulate.scenarios().then(setScenarios).catch((e) => ui.error(e.message));
  }, [ui]);

  const run = async (s) => {
    setLoading(s.id);
    try {
      const r = await api.simulate.trigger(s.id);
      const sent = r.notified_channels?.length ? ` Notification sent to ${r.notified_channels.join(', ')}.` : ' No alert channel matched, so it only appears in the feed.';
      ui.success(`Simulated “${s.title}” — the rule fired.${sent} Nothing was changed in AWS, so this alert can only be dismissed.`);
      onThreatTriggered?.();
    } catch (err) {
      ui.error(`Simulation failed: ${err.message}`);
    } finally {
      setLoading(null);
    }
  };

  return (
    <div className="stack">
      <div className="callout callout-info">
        <Info size={16} />
        <span>Detection drills inject a <strong>fake event</strong>. They prove the rules and your alert channels work, but nothing in AWS is changed, so there is nothing to secure. To practise fixing a real problem use <strong>Live fire</strong>.</span>
      </div>
      <div className="grid grid-3">
        {!scenarios && <div className="empty"><Spinner /></div>}
        {scenarios?.map((s) => (
          <div key={s.id} className="scenario">
            <div className="row spread" style={{ alignItems: 'flex-start' }}>
              <strong style={{ fontSize: '0.9rem' }}>{s.title}</strong>
              <Badge tone={severityTone[s.severity]}>{s.severity}</Badge>
            </div>
            <code style={{ alignSelf: 'flex-start' }}>{s.event}</code>
            <p>{s.description}</p>
            <button id={`simulate-btn-${s.id}`} className="btn btn-secondary btn-sm" disabled={loading === s.id || !can.write} onClick={() => run(s)}>
              {loading === s.id ? <Spinner /> : <Zap size={14} />} Run drill
            </button>
          </div>
        ))}
      </div>
      {onGoAlerts && <div><button className="btn btn-secondary btn-sm" onClick={onGoAlerts}>View alerts</button></div>}
    </div>
  );
}

export default function ThreatSimulator({ onThreatTriggered, onGoAlerts }) {
  const [pickedMode, setMode] = useState('live');
  const mode = SHOW_SIMULATION ? pickedMode : 'live'; // fake drills are hidden unless simulation is shown
  const [help, setHelp] = useState(false);

  return (
    <div className="stack">
      <div className="card">
        <div className="card-head">
          <div>
            <h2>Threat Lab</h2>
            <p>Practise the full response to an attack: detect it, get alerted, secure it, and see it close only when it is really fixed.</p>
          </div>
          {SHOW_SIMULATION && (
            <div className="seg">
              <button id="lab-mode-live" className={mode === 'live' ? 'active' : ''} onClick={() => setMode('live')}>Live fire (real)</button>
              <button id="lab-mode-drill" className={mode === 'drill' ? 'active' : ''} onClick={() => setMode('drill')}>Detection drill (fake)</button>
            </div>
          )}
        </div>
        <div className="card-body">
          <button className="btn btn-ghost btn-sm" onClick={() => setHelp(!help)} id="threat-lab-help-btn" style={{ marginLeft: '-0.5rem' }}>
            {help ? <ChevronDown size={14} /> : <ChevronRight size={14} />} <Info size={14} /> How does {mode === 'live' ? 'live fire' : 'a drill'} work?
          </button>
          {help && <Steps steps={mode === 'live' ? LIVE_STEPS : DRILL_STEPS} />}
        </div>
      </div>

      {mode === 'live' ? <LiveFire onThreatTriggered={onThreatTriggered} onGoAlerts={onGoAlerts} /> : <Drill onThreatTriggered={onThreatTriggered} onGoAlerts={onGoAlerts} />}
    </div>
  );
}
