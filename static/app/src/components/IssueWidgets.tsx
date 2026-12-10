import { ArrowRight, ShieldAlert, ShieldCheck } from 'lucide-react';
import type { IssueSecurityPayload } from '../types';
import { formatCheckDuration } from '../utils/time';
import { DefangedUrl } from './DefangedUrl';
import { SeverityPill } from './SeverityPill';

export function IssueBanner({
  data,
  onOpenReport,
}: {
  data: IssueSecurityPayload;
  onOpenReport: (threatId: string, kind: 'link' | 'file') => void;
}) {
  const primary = data.threats[0];

  if (data.status === 'clean' || !primary) {
    return (
      <div className="issue-banner-clean">
        <div className="row-inline">
          <ShieldCheck size={18} color="#12B76A" />
          <span className="text-strong">Skeltoon checked this ticket</span>
          <span className="muted-sm">No malicious links or masqueraded files detected.</span>
        </div>
        <SeverityPill level="clean" />
      </div>
    );
  }

  return (
    <div className="issue-banner-dark">
      <div className="row-inline">
        <div className="issue-banner-icon">
          <ShieldAlert size={20} color="#F97066" />
        </div>
        <div>
          <div className="row-inline">
            <strong>
              Skeltoon stopped a {primary.severity} {primary.kind} before staff opened it
            </strong>
            <SeverityPill level={primary.severity} />
          </div>
          <div className="issue-banner-meta">
            {primary.id} · Checked in {formatCheckDuration(primary.checkMs)} ·{' '}
            <code className="issue-banner-code">{primary.displayValue}</code>
          </div>
        </div>
      </div>

      <button
        type="button"
        className="btn btn-primary"
        onClick={() => onOpenReport(primary.id, primary.kind)}
      >
        View report
        <ArrowRight size={15} />
      </button>
    </div>
  );
}

export function IssueSecurityCard({
  data,
  onOpenReport,
}: {
  data: IssueSecurityPayload;
  onOpenReport: (threatId: string, kind: 'link' | 'file') => void;
}) {
  const primary = data.threats[0];

  return (
    <div className="issue-context-card stack-sm">
      <div className="row-between">
        <strong className="text-strong">Skeltoon protection</strong>
        <SeverityPill level={primary ? primary.severity : 'clean'} />
      </div>

      {!primary ? (
        <p className="muted-xs">
          All links and attachments in this ticket passed inspection.
        </p>
      ) : (
        <div className="stack-sm">
          <DefangedUrl value={primary.displayValue} compact />
          <div className="muted-xs text-secondary">
            Status: <strong>{primary.status}</strong> · Score: <strong>{primary.score.toFixed(1)}/10</strong>
          </div>
          {primary.secIssueKey && (
            <div className="muted-xs">
              Security ticket: <strong>{primary.secIssueKey}</strong>
            </div>
          )}
          <button
            type="button"
            className="btn btn-primary full-width"
            onClick={() => onOpenReport(primary.id, primary.kind)}
          >
            Open full report ({primary.id})
          </button>
        </div>
      )}
    </div>
  );
}
