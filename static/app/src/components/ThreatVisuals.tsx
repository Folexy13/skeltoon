import { CheckCircle2, ExternalLink, ShieldAlert, ShieldCheck, ShieldOff } from 'lucide-react';
import type { Finding, ImpactStep, ThreatDetail } from '../types';

export function AttackChain({ steps }: { steps: ImpactStep[] }) {
  return (
    <ol className="chain-list">
      {steps.map((step, index) => {
        const isLast = index === steps.length - 1;
        return (
          <li key={step.title} className="chain-item">
            <div className={isLast ? 'chain-num chain-num-last' : 'chain-num'}>{index + 1}</div>
            <div>
              <div className={isLast ? 'chain-title chain-title-last' : 'chain-title'}>
                {step.title}
              </div>
              <p className="chain-body">{step.body}</p>
            </div>
          </li>
        );
      })}
    </ol>
  );
}

export function AgentFindingList({ findings }: { findings: Finding[] }) {
  return (
    <ul className="finding-list">
      {findings.map((finding, idx) => (
        <li key={`${finding.signal}-${idx}`} className="finding-item">
          <div>
            <div className="finding-meta">
              {finding.agent === 'file_inspector' ? 'File Inspector' : 'Link Inspector'} ·{' '}
              {finding.signal}
              {finding.floor ? ` (floor: ${finding.floor})` : ''}
            </div>
            <div>{finding.plain_english}</div>
          </div>
          <span className="weight-badge">+{finding.weight}</span>
        </li>
      ))}
    </ul>
  );
}

export function StakeChips({ items }: { items: string[] }) {
  return (
    <div className="stake-list">
      {items.map((item) => (
        <span key={item} className="stake-chip">
          {item}
        </span>
      ))}
    </div>
  );
}

export function DecisionPanel({
  threat,
  pendingAction,
  onDecide,
}: {
  threat: ThreatDetail;
  pendingAction: string | null;
  onDecide: (action: 'keep' | 'release' | 'open_sec') => void;
}) {
  if (!threat.canDecide) {
    return (
      <div className="card card-subtle">
        <span className="muted-sm">
          Security decisions are restricted to Jira admins and the configured security group.
        </span>
      </div>
    );
  }

  return (
    <div className="card stack-md">
      <h3 className="h2-sm">Security decision</h3>
      {threat.decidedBy && (
        <div className="row-inline muted-sm">
          <CheckCircle2 size={15} color="#12B76A" />
          Current status: <strong className="text-strong">{threat.status}</strong>
        </div>
      )}
      <div className="row-inline">
        <button
          type="button"
          className="btn btn-danger"
          disabled={pendingAction !== null}
          onClick={() => onDecide('keep')}
        >
          <ShieldOff size={15} />
          {pendingAction === 'keep' ? 'Keeping blocked…' : 'Keep blocked'}
        </button>
        <button
          type="button"
          className="btn"
          disabled={pendingAction !== null || threat.status === 'released'}
          onClick={() => onDecide('release')}
        >
          <ShieldCheck size={15} />
          {pendingAction === 'release' ? 'Releasing…' : 'Mark as safe & release'}
        </button>
        <button
          type="button"
          className="btn btn-subtle"
          disabled={pendingAction !== null || Boolean(threat.secIssueKey)}
          onClick={() => onDecide('open_sec')}
        >
          {threat.secIssueKey ? <ExternalLink size={15} /> : <ShieldAlert size={15} />}
          {threat.secIssueKey
            ? `Linked ${threat.secIssueKey}`
            : pendingAction === 'open_sec'
              ? 'Opening ticket…'
              : 'Open SEC ticket'}
        </button>
      </div>
    </div>
  );
}
