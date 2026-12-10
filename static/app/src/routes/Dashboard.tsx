import { useCallback, useEffect, useRef, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { apiClient } from '../api/bridge';
import { SourceCard } from '../components/AdminControls';
import { KpiCard } from '../components/KpiCard';
import { SeverityBar } from '../components/SeverityPill';
import { EmptyState, ErrorState, Skeleton } from '../components/States';
import { ThreatFeedTable } from '../components/ThreatFeedTable';
import type { DashboardPayload, TimeRange } from '../types';
import { formatCheckDuration } from '../utils/time';

export function Dashboard() {
  const navigate = useNavigate();
  const [range, setRange] = useState<TimeRange>('7d');
  const [data, setData] = useState<DashboardPayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [highlightedIds, setHighlightedIds] = useState<Set<string>>(new Set());
  const seenIdsRef = useRef<Set<string>>(new Set());

  const load = useCallback(
    async (isPoll = false) => {
      if (!isPoll) {
        setLoading(true);
      }
      try {
        const next = await apiClient.getDashboard(range);
        setError(null);

        if (seenIdsRef.current.size > 0) {
          const fresh = next.feed
            .map((r) => r.id)
            .filter((id) => !seenIdsRef.current.has(id));
          if (fresh.length > 0) {
            setHighlightedIds(new Set(fresh));
            setTimeout(() => setHighlightedIds(new Set()), 2000);
          }
        }
        seenIdsRef.current = new Set(next.feed.map((r) => r.id));
        setData(next);
      } catch (err) {
        setError(err instanceof Error ? err.message : 'Failed to load dashboard');
      } finally {
        setLoading(false);
      }
    },
    [range],
  );

  useEffect(() => {
    seenIdsRef.current = new Set();
    void load(false);
  }, [load]);

  useEffect(() => {
    const id = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void load(true);
      }
    }, 5000);
    return () => window.clearInterval(id);
  }, [load]);

  const liveSources = data?.sources.filter((s) => s.status === 'live').length ?? 3;

  return (
    <div className="stack-lg">
      <header className="row-between">
        <div>
          <h1 className="h1-lg">Security command dashboard</h1>
          <p className="subtitle">
            Links and attachments checked before staff click them across Jira, JSM, and Confluence.
          </p>
        </div>

        <div role="group" aria-label="Time range" className="row-inline">
          {(['24h', '7d', '30d'] as TimeRange[]).map((opt) => (
            <button
              key={opt}
              type="button"
              className={`btn ${range === opt ? 'btn-primary' : ''}`}
              onClick={() => setRange(opt)}
            >
              {opt}
            </button>
          ))}
        </div>
      </header>

      {error && <ErrorState message={error} onRetry={() => void load(false)} />}

      {loading && !data ? (
        <div className="kpi-grid">
          <Skeleton size="lg" />
          <Skeleton size="lg" />
          <Skeleton size="lg" />
          <Skeleton size="lg" />
        </div>
      ) : (
        data && (
          <>
            <section className="kpi-grid" aria-label="Key metrics">
              <KpiCard
                label="Threats stopped"
                value={data.kpis.stopped}
                subtext={`${data.kpis.links} links · ${data.kpis.files} files`}
              />
              <KpiCard
                label="Critical & review"
                value={data.kpis.critical}
                subtext={`${data.kpis.needsReview} awaiting decision`}
                tone={data.kpis.critical > 0 ? 'critical' : 'default'}
              />
              <KpiCard
                label="Staff protected"
                value={data.kpis.staffTargeted}
                subtext={data.kpis.topTeam ? `Most targeted: ${data.kpis.topTeam}` : 'Across monitored sites'}
              />
              <KpiCard
                label="Average check speed"
                value={formatCheckDuration(data.kpis.avgCheckMs)}
                subtext="Deterministic Phase 1 verdict"
                tone="live"
              />
            </section>

            <section className="two-col">
              <div className="stack-md">
                <div className="row-between">
                  <h2 className="h2-md">Live interception feed</h2>
                  <span className="muted-xs">Auto-refreshes every 5 s</span>
                </div>

                {data.feed.length === 0 ? (
                  <EmptyState
                    title={`No threats yet — Skeltoon is watching ${liveSources} sources`}
                    description="Post a link or upload an attachment in Jira, JSM, or Confluence and it will appear here in seconds."
                  />
                ) : (
                  <ThreatFeedTable
                    rows={data.feed}
                    highlightedIds={highlightedIds}
                    onSelect={(id) => navigate(`/threats/${id}`)}
                  />
                )}
              </div>

              <div className="stack-md">
                <div className="card stack-md">
                  <h2 className="h2-sm">Severity breakdown</h2>
                  <SeverityBar items={data.severity} />
                </div>

                <div className="card stack-md">
                  <h2 className="h2-sm">Most targeted staff</h2>
                  {data.topTargets.length === 0 ? (
                    <p className="muted-sm">No targeted accounts yet.</p>
                  ) : (
                    <ul className="target-list">
                      {data.topTargets.map((t) => (
                        <li key={t.accountId} className="row-between">
                          <span className="text-strong">{t.name}</span>
                          <span className="muted-xs">
                            {t.attempts} {t.attempts === 1 ? 'attempt' : 'attempts'}
                          </span>
                        </li>
                      ))}
                    </ul>
                  )}
                </div>

                <div className="card stack-md">
                  <h2 className="h2-sm">Protected entry points</h2>
                  <div className="stack-sm">
                    {data.sources.map((src) => (
                      <SourceCard key={src.key} name={src.name} status={src.status} />
                    ))}
                  </div>
                </div>
              </div>
            </section>
          </>
        )
      )}
    </div>
  );
}
