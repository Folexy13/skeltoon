import { useEffect, useRef } from 'react';
import type { Severity } from '../types';

const LABELS: Record<Severity, string> = {
  critical: 'Critical',
  high: 'High',
  medium: 'Medium',
  low: 'Low',
  clean: 'Clean',
};

export function SeverityPill({ level }: { level: Severity }) {
  return (
    <span className={`sev-pill sev-${level}`}>
      <span aria-hidden="true" className="sev-dot" />
      {LABELS[level]}
    </span>
  );
}

function BarSegment({ level, pct }: { level: Severity; pct: number }) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    ref.current?.style.setProperty('--bar-pct', `${pct}%`);
  }, [pct]);
  return <div ref={ref} className={`sev-bar-seg sev-bar-seg-${level}`} />;
}

export function SeverityBar({ items }: { items: { level: Severity; count: number }[] }) {
  const total = items.reduce((sum, i) => sum + i.count, 0);
  return (
    <div>
      <div
        role="img"
        aria-label={`Severity distribution across ${total} threats`}
        className="sev-bar-track"
      >
        {total > 0 &&
          items
            .filter((i) => i.count > 0)
            .map((item) => (
              <BarSegment key={item.level} level={item.level} pct={(item.count / total) * 100} />
            ))}
      </div>
      <div className="stack-sm">
        {items.map((item) => (
          <div key={item.level} className="row-between">
            <SeverityPill level={item.level} />
            <span className="text-strong">{item.count}</span>
          </div>
        ))}
      </div>
    </div>
  );
}
