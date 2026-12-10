import { AlertTriangle, RefreshCw, ShieldCheck, Sparkles } from 'lucide-react';

export function Skeleton({ size = 'md' }: { size?: 'xs' | 'sm' | 'md' | 'lg' | 'xl' | '2xl' }) {
  const clsMap = {
    xs: 'skel-h-18',
    sm: 'skel-h-44',
    md: 'skel-h-74',
    lg: 'skel-h-106',
    xl: 'skel-h-160',
    '2xl': 'skel-h-240',
  } as const;
  return <div className={`skeleton-pulse ${clsMap[size]}`} aria-hidden="true" />;
}

export function ImpactSkeleton() {
  return (
    <div className="card stack-md" aria-live="polite" aria-busy="true">
      <div className="row-inline">
        <Sparkles size={16} color="#3B4BDB" />
        <strong className="text-strong">Impact being written…</strong>
        <span className="muted-xs">
          The threat is already blocked while Skeltoon explains what would have happened.
        </span>
      </div>
      <div className="stack-sm">
        <Skeleton size="xs" />
        <Skeleton size="sm" />
        <Skeleton size="sm" />
      </div>
    </div>
  );
}

export function EmptyState({ title, description }: { title: string; description: string }) {
  return (
    <div className="card empty-state">
      <div className="icon-box icon-box-clean">
        <ShieldCheck size={22} />
      </div>
      <h3 className="h2-md">{title}</h3>
      <p className="empty-desc">{description}</p>
    </div>
  );
}

export function ErrorState({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div role="alert" className="card error-card">
      <div className="row-inline">
        <AlertTriangle size={20} color="#D92D20" />
        <div>
          <strong className="error-title">Could not load security data</strong>
          <span className="error-msg">{message}</span>
        </div>
      </div>
      <button type="button" className="btn" onClick={onRetry}>
        <RefreshCw size={14} />
        Retry
      </button>
    </div>
  );
}
