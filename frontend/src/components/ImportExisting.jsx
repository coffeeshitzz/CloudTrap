import React, { useEffect, useState } from 'react';
import { AlertCircle, CheckCircle2, Database, KeyRound, Search, Server, ShieldPlus } from 'lucide-react';
import { api } from '../api/client';
import { Field, RegionSelect, Spinner, useUI } from './ui';

const SERVICES = {
  s3: { label: 'S3 bucket', icon: Database, field: 'Bucket name', placeholder: 'my-existing-bucket' },
  ec2: { label: 'EC2 instance', icon: Server, field: 'Instance ID', placeholder: 'i-0123456789abcdef0' },
  iam: { label: 'IAM role', icon: KeyRound, field: 'Role name', placeholder: 'my-existing-role' },
};

export default function ImportExisting({ defaultRegion = 'us-east-1', onImported, onGoAlerts }) {
  const ui = useUI();
  const [service, setService] = useState('s3');
  const [region, setRegion] = useState(defaultRegion || 'us-east-1');
  const [name, setName] = useState('');
  const [found, setFound] = useState(null); // null = not searched yet
  const [finding, setFinding] = useState(false);
  const [adding, setAdding] = useState(false);
  const [error, setError] = useState('');
  const [result, setResult] = useState(null);

  useEffect(() => {
    if (defaultRegion) setRegion(defaultRegion);
  }, [defaultRegion]);

  const pick = (id) => {
    setService(id);
    setName('');
    setFound(null);
    setError('');
    setResult(null);
  };

  const discover = async () => {
    setFinding(true);
    setError('');
    try {
      setFound(await api.imports.discover(service, service === 'ec2' ? region : undefined));
    } catch (err) {
      setFound(null);
      setError(err.message);
    } finally {
      setFinding(false);
    }
  };

  const add = async (e) => {
    e.preventDefault();
    setAdding(true);
    setError('');
    setResult(null);
    try {
      const res = await api.imports.add(service, { name: name.trim(), region: service === 'ec2' ? region : undefined });
      setResult(res);
      ui.success(res.message);
      setName('');
      setFound((f) => (f ? f.filter((r) => r.name !== res.name) : f));
      onImported?.();
    } catch (err) {
      setError(err.message);
    } finally {
      setAdding(false);
    }
  };

  const meta = SERVICES[service];

  return (
    <div className="card" style={{ marginBottom: '1.25rem' }}>
      <div className="card-head">
        <div>
          <h2>Add an existing resource</h2>
          <p>Bring a bucket, instance or role you already have under monitoring. It is checked straight away; nothing in AWS is changed.</p>
        </div>
        <div className="seg">
          {Object.keys(SERVICES).map((id) => (
            <button key={id} id={`import-svc-${id}`} className={service === id ? 'active' : ''} onClick={() => pick(id)} type="button">
              {id.toUpperCase()}
            </button>
          ))}
        </div>
      </div>
      <div className="card-body">
        {error && (
          <div className="callout callout-error" style={{ marginBottom: '1rem' }}>
            <AlertCircle size={16} />
            <span>{error}</span>
          </div>
        )}
        {result && (
          <div className={`callout ${result.alerts_raised ? 'callout-error' : 'callout-info'}`} style={{ marginBottom: '1rem' }}>
            <CheckCircle2 size={16} />
            <span>
              {result.message}{' '}
              {result.alerts_raised > 0 && onGoAlerts && (
                <button type="button" className="btn btn-ghost btn-sm" onClick={onGoAlerts}>View alerts</button>
              )}
            </span>
          </div>
        )}

        <form onSubmit={add}>
          <div className="grid grid-2">
            <Field label={meta.field} htmlFor="import-name" required hint={service === 'ec2' ? 'Instances are regional: choose the region it runs in.' : 'Exactly as it appears in AWS.'}>
              <input
                id="import-name"
                className="input mono"
                value={name}
                onChange={(e) => setName(service === 's3' ? e.target.value.toLowerCase() : e.target.value)}
                placeholder={meta.placeholder}
                autoComplete="off"
                spellCheck={false}
              />
            </Field>
            {service === 'ec2' && (
              <Field label="Region" htmlFor="import-region" required>
                <RegionSelect id="import-region" value={region} onChange={setRegion} />
              </Field>
            )}
          </div>

          <div className="row" style={{ marginTop: '0.9rem' }}>
            <button id="import-submit" className="btn btn-primary" type="submit" disabled={adding || !name.trim()}>
              {adding ? <Spinner /> : <ShieldPlus size={15} />} Start monitoring
            </button>
            <button id="import-discover" className="btn btn-secondary" type="button" disabled={finding} onClick={discover}>
              {finding ? <Spinner /> : <Search size={15} />} Find in my AWS account
            </button>
          </div>
        </form>

        {found && (
          <div style={{ marginTop: '1rem' }}>
            {found.length === 0 ? (
              <p className="small muted">No unmonitored {meta.label}s found.</p>
            ) : (
              <>
                <p className="small muted" style={{ marginBottom: '0.4rem' }}>{found.length} unmonitored {meta.label}{found.length === 1 ? '' : 's'} — click one to fill it in:</p>
                <div className="tags" style={{ maxHeight: 150, overflow: 'auto' }}>
                  {found.map((r) => (
                    <button key={r.name} type="button" className={`btn btn-secondary btn-sm ${name === r.name ? 'active' : ''}`} title={r.detail} onClick={() => setName(r.name)}>
                      {r.name}
                    </button>
                  ))}
                </div>
              </>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
