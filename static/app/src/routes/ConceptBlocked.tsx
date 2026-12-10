import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { ShieldAlert } from 'lucide-react';
import { apiClient, notify } from '../api/bridge';
import { DefangedUrl } from '../components/DefangedUrl';
import { SeverityPill } from '../components/SeverityPill';
import { ErrorState, Skeleton } from '../components/States';
import type { ThreatDetail } from '../types';

export function ConceptBlockedPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const [threat, setThreat] = useState<ThreatDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [submitting, setSubmitting] = useState(false);

  useEffect(() => {
    if (!id) return;
    apiClient
      .getThreat(id)
      .then(setThreat)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load threat'));
  }, [id]);

  async function handleMistake() {
    if (!threat) return;
    setSubmitting(true);
    try {
      await apiClient.reportFalsePositive(threat.id, 'Reported from pre-click blocked screen');
      notify('Reported to security', 'Security has been notified to review this link.', 'info');
    } catch (err) {
      notify('Could not submit report', err instanceof Error ? err.message : 'Try again.', 'error');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="narrow-center stack-md">
      <div className="concept-tag">Browser extension concept · Pre-click link shield</div>

      {error && <ErrorState message={error} onRetry={() => window.location.reload()} />}

      {!threat && !error ? (
        <Skeleton size="2xl" />
      ) : (
        threat && (
          <div className="card card-lg stack-md">
            <div className="row-inline">
              <div className="icon-box icon-box-danger">
                <ShieldAlert size={22} />
              </div>
              <div>
                <h1 className="h1-md">Skeltoon stopped this link</h1>
                <SeverityPill level={threat.severity} />
              </div>
            </div>

            <DefangedUrl value={threat.displayValue} />

            <p className="body-text">
              {threat.impact?.staff_message ??
                'This link matched credential phishing or known-malicious signals and was blocked before loading.'}
            </p>

            <div className="stack-sm">
              <h2 className="h2-xs">How you can spot this next time</h2>
              <div className="tip-grid">
                {threat.findings.map((f, idx) => (
                  <div key={`${f.signal}-${idx}`} className="tip-card">
                    {f.plain_english}
                  </div>
                ))}
              </div>
            </div>

            <div className="row-inline">
              <button type="button" className="btn btn-primary" onClick={() => navigate('/')}>
                Back to safety
              </button>
              <button
                type="button"
                className="btn"
                disabled={submitting}
                onClick={() => void handleMistake()}
              >
                {submitting ? 'Sending…' : 'This is a mistake'}
              </button>
            </div>
          </div>
        )
      )}
    </div>
  );
}
