import React from 'react';
import { AlertCircle, AlertTriangle, ArrowRight, CheckCircle2 } from 'lucide-react';
import { Modal, Spinner } from './ui';

/**
 * Step 2 of provisioning: review. Shows the guardrail verdict plus the exact
 * configuration (and IAM policy) that will be sent to AWS. Nothing has been
 * created at this point.
 */
export default function DryRunModal({ isOpen, onClose, onConfirm, title, data, isDeploying }) {
  if (!isOpen || !data) return null;

  const { merged_config, guardrail_messages = [], can_proceed, policy_document } = data;
  const errors = guardrail_messages.filter((m) => m.level === 'error');
  const warnings = guardrail_messages.filter((m) => m.level === 'warning');

  return (
    <Modal
      title={title || 'Review before deploying'}
      subtitle="Dry run — nothing has been created in AWS yet."
      onClose={isDeploying ? undefined : onClose}
      footer={
        <>
          <button id="modal-cancel-btn" className="btn btn-secondary" onClick={onClose} disabled={isDeploying}>
            Back to edit
          </button>
          <button id="modal-confirm-btn" className="btn btn-primary" onClick={onConfirm} disabled={!can_proceed || isDeploying}>
            {isDeploying ? (
              <>
                <Spinner /> Deploying to AWS…
              </>
            ) : (
              <>
                Deploy now <ArrowRight size={15} />
              </>
            )}
          </button>
        </>
      }
    >
      <div className="callouts" style={{ marginBottom: '1.25rem' }}>
        {errors.length > 0 ? (
          <div className="callout callout-error">
            <AlertCircle size={17} />
            <div>
              <strong>Blocked by security guardrails</strong>
              <ul>{errors.map((e, i) => <li key={i}>{e.message}</li>)}</ul>
            </div>
          </div>
        ) : (
          <div className="callout callout-ok">
            <CheckCircle2 size={17} />
            <span>All mandatory guardrails pass. This configuration is safe to deploy.</span>
          </div>
        )}
        {warnings.length > 0 && (
          <div className="callout callout-warn">
            <AlertTriangle size={17} />
            <div>
              <strong>Advisories (won’t block deployment)</strong>
              <ul>{warnings.map((w, i) => <li key={i}>{w.message}</li>)}</ul>
            </div>
          </div>
        )}
      </div>

      <div className="label" style={{ marginBottom: '0.4rem' }}>Final configuration (secure defaults + your input)</div>
      <pre className="code">
        {JSON.stringify(
          Object.fromEntries(Object.entries(merged_config).filter(([k]) => !['trust_policy', 'policy_document', 'boundary_policy'].includes(k))),
          null,
          2
        )}
      </pre>

      {merged_config?.trust_policy && (
        <>
          <div className="label" style={{ margin: '1rem 0 0.4rem' }}>Trust policy (who may assume the role)</div>
          <pre className="code">{JSON.stringify(merged_config.trust_policy, null, 2)}</pre>
        </>
      )}

      {policy_document && (
        <>
          <div className="label" style={{ margin: '1rem 0 0.4rem' }}>Permissions policy (what the role may do)</div>
          <pre className="code">{JSON.stringify(policy_document, null, 2)}</pre>
        </>
      )}

      {merged_config?.boundary_policy && (
        <>
          <div className="label" style={{ margin: '1rem 0 0.4rem' }}>Permissions boundary (the ceiling it can never exceed)</div>
          <pre className="code">{JSON.stringify(merged_config.boundary_policy, null, 2)}</pre>
        </>
      )}
    </Modal>
  );
}
