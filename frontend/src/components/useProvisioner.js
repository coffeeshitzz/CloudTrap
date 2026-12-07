import { useState } from 'react';
import { useUI } from './ui';

/**
 * Shared review → deploy flow for the S3 / EC2 / IAM forms.
 *   review():  calls the dry-run endpoint and opens the review modal
 *   deploy():  creates the resource, toasts the result, resets the form
 */
export function useProvisioner({ service, buildPayload, onCreated, onReset, label }) {
  const ui = useUI();
  const [previewData, setPreviewData] = useState(null);
  const [open, setOpen] = useState(false);
  const [loading, setLoading] = useState(false);
  const [deploying, setDeploying] = useState(false);
  const [error, setError] = useState(null);

  const review = async () => {
    setLoading(true);
    setError(null);
    try {
      setPreviewData(await service.preview(buildPayload()));
      setOpen(true);
    } catch (err) {
      setError(err.message);
    } finally {
      setLoading(false);
    }
  };

  const deploy = async () => {
    setDeploying(true);
    setError(null);
    try {
      await service.create(buildPayload());
      setOpen(false);
      ui.success(`${label} deployed with the hardened baseline.`);
      onReset?.();
      onCreated?.();
    } catch (err) {
      setOpen(false);
      setError(err.message);
    } finally {
      setDeploying(false);
    }
  };

  return { previewData, open, setOpen, loading, deploying, error, setError, review, deploy };
}
