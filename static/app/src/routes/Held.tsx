import { useEffect, useState } from 'react';
import { useNavigate, useParams } from 'react-router-dom';
import { FileWarning } from 'lucide-react';
import { apiClient, notify } from '../api/bridge';
import { SeverityPill } from '../components/SeverityPill';
import { ErrorState, Skeleton } from '../components/States';
import type { ThreatDetail } from '../types';
import { formatCheckDuration } from '../utils/time';

function splitHiddenExtension(filename: string): { prefix: string; realExt: string } {
  const dot = filename.lastIndexOf('.');
  if (dot <= 0) {
    return { prefix: filename, realExt: '' };
  }
  return { prefix: filename.slice(0, dot), realExt: filename.slice(dot) };
}

function describeActualType(threat: ThreatDetail, realExt: string): string {
  for (const f of threat.findings) {
    const detected = f.evidence?.detected_type;
    if (typeof detected === 'string' && detected) {
      return detected;
    }
  }
  const ext = realExt.toLowerCase();
  if (ext === '.command' || ext === '.dmg' || ext === '.pkg' || ext === '.app') {
    return `macOS executable / launcher (${ext})`;
  }
  if (ext === '.sh' || ext === '.run' || ext === '.desktop') {
    return `Linux / macOS shell script (${ext})`;
  }
  if (ext === '.html' || ext === '.htm') {
    return `Active webpage / phishing form (${ext})`;
  }
  if (ext === '.exe' || ext === '.scr' || ext === '.bat' || ext === '.ps1' || ext === '.lnk') {
    return `Windows program (${ext})`;
  }
  return `Executable or script (${realExt || 'binary'})`;
}

function describeTrick(threat: ThreatDetail): string {
  const signals = new Set(threat.findings.map((f) => f.signal));
  if (signals.has('rtlo_spoof')) return 'Right-to-left override';
  if (signals.has('double_extension')) return 'Double extension';
  if (signals.has('exec_disguised')) return 'Disguised executable or script';
  if (signals.has('padded_extension')) return 'Hidden padded extension';
  return 'Executable attachment';
}

function describeHeadline(threat: ThreatDetail): string {
  const lower = threat.displayValue.toLowerCase();
  if (lower.includes('.pdf') || lower.includes('.doc') || lower.includes('.csv') || lower.includes('.xls')) {
    return 'We held back a file pretending to be a document';
  }
  return 'We held back a file pretending to be an image';
}

export function HeldPage() {
  const { id = '' } = useParams();
  const navigate = useNavigate();
  const [threat, setThreat] = useState<ThreatDetail | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [requesting, setRequesting] = useState(false);

  useEffect(() => {
    if (!id) return;
    apiClient
      .getThreat(id)
      .then(setThreat)
      .catch((err) => setError(err instanceof Error ? err.message : 'Failed to load held file'));
  }, [id]);

  async function handleRequestReview() {
    if (!threat) return;
    setRequesting(true);
    try {
      await apiClient.requestReview(threat.id);
      notify('Review requested', 'Security has been alerted to verify this attachment.', 'success');
    } catch (err) {
      notify('Request failed', err instanceof Error ? err.message : 'Please try again.', 'error');
    } finally {
      setRequesting(false);
    }
  }

  const { prefix, realExt } = threat
    ? splitHiddenExtension(threat.displayValue)
    : { prefix: '', realExt: '' };

  return (
    <div className="narrow-center stack-md">
      {error && <ErrorState message={error} onRetry={() => window.location.reload()} />}

      {!threat && !error ? (
        <Skeleton size="2xl" />
      ) : (
        threat && (
          <div className="card card-lg stack-md">
            <div className="row-inline">
              <div className="icon-box icon-box-warn">
                <FileWarning size={22} />
              </div>
              <div>
                <h1 className="h1-md">{describeHeadline(threat)}</h1>
                <div className="row-inline">
                  <SeverityPill level={threat.severity} />
                  <span className="muted-xs">
                    {threat.id} · {threat.containerKey}
                  </span>
                </div>
              </div>
            </div>

            <div className="defang-box">
              <code className="defang-code">
                {prefix}
                {realExt && <span className="ext-danger-badge">{realExt}</span>}
              </code>
            </div>

            <p className="body-text">
              <strong>{prefix || threat.displayValue}</strong> is really a program or script (
              <strong>{describeActualType(threat, realExt)}</strong>), not a safe picture or document.
            </p>

            <div className="card card-subtle stack-sm">
              <h2 className="h2-xs">If you had opened it</h2>
              <p className="body-text">
                {threat.impact?.staff_message ??
                  'The program would run on your computer with your access. It could install software, including tools that let someone control your device remotely, and reach the files you can open.'}
              </p>
            </div>

            <dl className="detail-dl">
              <dt>Looks like</dt>
              <dd>An image or document ({prefix || threat.displayValue})</dd>
              <dt>Actually is</dt>
              <dd>{describeActualType(threat, realExt)}</dd>
              <dt>Trick used</dt>
              <dd>{describeTrick(threat)}</dd>
              <dt>Sent by</dt>
              <dd>{threat.authorExternal ? 'External requester' : threat.authorId ?? 'Unknown'}</dd>
              <dt>Checked</dt>
              <dd>{formatCheckDuration(threat.checkMs)} after upload</dd>
            </dl>

            <div className="stack-sm">
              <h2 className="h2-xs">How to spot this next time</h2>
              <div className="tip-grid">
                <div className="tip-card">
                  Turn on &apos;Show all filename extensions&apos; in macOS Finder or Windows Explorer
                </div>
                <div className="tip-card">
                  Invoices are never programs or scripts: be wary of .command, .sh, .dmg, .exe, .html
                </div>
                <div className="tip-card">
                  Unexpected file from someone outside the company? Verify through another channel first.
                </div>
              </div>
            </div>

            <div className="row-inline">
              <button type="button" className="btn btn-primary" onClick={() => navigate('/')}>
                OK, got it
              </button>
              <button
                type="button"
                className="btn"
                disabled={requesting}
                onClick={() => void handleRequestReview()}
              >
                {requesting ? 'Requesting review…' : 'I was expecting this file'}
              </button>
            </div>
          </div>
        )
      )}
    </div>
  );
}
