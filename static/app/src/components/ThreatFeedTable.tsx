import { FileWarning, Link2 } from 'lucide-react';
import type { ThreatRow } from '../types';
import { formatCheckDuration, formatRelativeTime } from '../utils/time';
import { DefangedUrl } from './DefangedUrl';
import { SeverityPill } from './SeverityPill';

export function ThreatFeedTable({
  rows,
  highlightedIds,
  onSelect,
}: {
  rows: ThreatRow[];
  highlightedIds: Set<string>;
  onSelect: (id: string) => void;
}) {
  return (
    <div className="table-scroll">
      <table className="feed-table">
        <thead>
          <tr>
            <th>ID</th>
            <th>Severity</th>
            <th>Asset</th>
            <th>Source</th>
            <th>Target</th>
            <th>Speed</th>
            <th>When</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => (
            <tr
              key={row.id}
              className={highlightedIds.has(row.id) ? 'row-new' : undefined}
              onClick={() => onSelect(row.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  onSelect(row.id);
                }
              }}
              tabIndex={0}
            >
              <td className="link-id">{row.id}</td>
              <td>
                <SeverityPill level={row.severity} />
              </td>
              <td>
                <div className="row-inline">
                  {row.kind === 'file' ? (
                    <FileWarning size={15} color="#475467" />
                  ) : (
                    <Link2 size={15} color="#475467" />
                  )}
                  <DefangedUrl value={row.displayValue} compact />
                </div>
              </td>
              <td className="nowrap text-secondary">
                {row.product.toUpperCase()} · {row.containerKey}
              </td>
              <td className="text-secondary">{row.targetName ?? row.targetId ?? '—'}</td>
              <td className="nowrap muted-sm">{formatCheckDuration(row.checkMs)}</td>
              <td className="nowrap muted-sm">{formatRelativeTime(row.createdAt)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}
