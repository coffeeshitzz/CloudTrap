import React, { useEffect, useState } from 'react';
import { Check, Lock, ShieldCheck } from 'lucide-react';
import { api } from '../api/client';
import { Badge } from './ui';

/** Load the template catalog (profiles + controls) from the backend. */
export function useCatalog(service) {
  const [catalog, setCatalog] = useState(null);
  const [error, setError] = useState(null);

  useEffect(() => {
    let alive = true;
    api.templates
      .get(service)
      .then((c) => alive && setCatalog(c))
      .catch((e) => alive && setError(e.message));
    return () => {
      alive = false;
    };
  }, [service]);

  return { catalog, error };
}

const fieldOf = (c) => c.field || c.id;

export function controlOn(c, form) {
  if (c.static) return true;
  const v = !!form[fieldOf(c)];
  return c.invert ? !v : v;
}

export function scoreControls(catalog, form) {
  if (!catalog) return { enabled: 0, total: 0 };
  const enabled = catalog.controls.filter((c) => controlOn(c, form)).length;
  return { enabled, total: catalog.controls.length };
}

/** Which profile (if any) the current form matches exactly. */
export function matchingProfile(catalog, form) {
  if (!catalog) return null;
  return (
    catalog.profiles.find((p) =>
      Object.entries(p.values).every(([k, v]) =>
        Array.isArray(v) ? JSON.stringify(v) === JSON.stringify(form[k]) : form[k] === v
      )
    )?.id || null
  );
}

/** Step 1 — pick a template. */
export function TemplatePicker({ catalog, form, onPick }) {
  if (!catalog) return <div className="muted small">Loading templates…</div>;
  const matched = matchingProfile(catalog, form);
  const base = catalog.profiles.find((p) => p.id === form.template);

  return (
    <div>
      <div className="grid grid-3" role="radiogroup" aria-label="Security template">
        {catalog.profiles.map((p) => {
          const preview = { ...form, ...p.values };
          const s = scoreControls(catalog, preview);
          const active = form.template === p.id;
          return (
            <button
              type="button"
              key={p.id}
              id={`template-${p.id}`}
              role="radio"
              aria-checked={active}
              className={`svc-card tpl-card ${active ? 'active' : ''}`}
              onClick={() => onPick(p)}
            >
              <div style={{ width: '100%' }}>
                <div className="row spread">
                  <h3>{p.name}</h3>
                  {p.id === catalog.default_profile && <Badge tone="accent">Recommended</Badge>}
                </div>
                <div className="tpl-tag">{p.tagline}</div>
                <p>{p.description}</p>
                <div className="tpl-score">
                  <ShieldCheck size={14} /> {s.enabled} of {s.total} controls
                </div>
              </div>
            </button>
          );
        })}
      </div>
      {!matched && base && (
        <div className="small muted" style={{ marginTop: '0.6rem' }}>
          Customized from <strong>{base.name}</strong> — you changed one or more template values below.
        </div>
      )}
    </div>
  );
}

/** Step 3 — every control, grouped, with its current state. */
export function ControlsChecklist({ catalog, form, onToggle }) {
  if (!catalog) return null;
  const score = scoreControls(catalog, form);
  const pct = Math.round((score.enabled / score.total) * 100);
  const categories = [...new Set(catalog.controls.map((c) => c.category))];

  return (
    <div>
      <div className="score-bar" aria-label={`${score.enabled} of ${score.total} security controls enabled`}>
        <div className="row spread">
          <strong>Security score</strong>
          <span>
            <strong>{score.enabled}</strong> / {score.total} controls
          </span>
        </div>
        <div className="meter"><div className="meter-fill" style={{ width: `${pct}%` }} /></div>
      </div>

      {categories.map((cat) => (
        <div key={cat} className="ctl-group">
          <div className="ctl-cat">{cat}</div>
          {catalog.controls
            .filter((c) => c.category === cat)
            .map((c) => {
              const on = controlOn(c, form);
              const fixed = c.static || c.locked;
              const key = fieldOf(c);
              const setValue = (checked) => onToggle(key, c.invert ? !checked : checked);
              return (
                <label key={c.id} className={`ctl-row ${on ? 'on' : ''} ${fixed ? 'fixed' : ''}`} htmlFor={`ctl-${c.id}`}>
                  <div className="ctl-text">
                    <strong>{c.label}</strong>
                    <span>{c.description}</span>
                  </div>
                  {fixed ? (
                    <Badge tone="ok">
                      <Lock size={11} /> {c.static ? 'Always applied' : 'Required'}
                    </Badge>
                  ) : (
                    <span className="switch">
                      <input id={`ctl-${c.id}`} type="checkbox" checked={on} onChange={(e) => setValue(e.target.checked)} />
                      <span className="track"><Check size={11} /></span>
                    </span>
                  )}
                  {fixed && !c.static && (
                    <input id={`ctl-${c.id}`} type="checkbox" checked readOnly hidden />
                  )}
                </label>
              );
            })}
        </div>
      ))}
    </div>
  );
}
