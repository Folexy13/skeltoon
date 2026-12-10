import { useCallback, useEffect, useState } from 'react';
import { Link, useParams } from 'react-router-dom';
import { ArrowLeft, Clock, Eye, ShieldAlert, ShieldCheck } from 'lucide-react';
import { apiClient, notify } from '../api/bridge';
import { DefangedUrl } from '../components/DefangedUrl';
import { SeverityPill } from '../components/SeverityPill';
import { ErrorState, ImpactSkeleton, Skeleton } from '../components/States';
import {
  AgentFindingList,
  AttackChain,
  DecisionPanel,
  StakeChips,
} from '../components/ThreatVisuals';
import type { ThreatDetail } from '../types';
import { formatAbsoluteTime, formatCheckDuration } from '../utils/time';

export function ThreatDetailPage({ timeZone }: { timeZone?: string }) {
  const { id = '' } = useParams();
  const [threat, setThreat] = useState<ThreatDetail | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [pendingAction, setPendingAction] = useState<string | null>(null);

  const load = useCallback(async () => {
    if (!id) return;
    try {
      const next = await apiClient.getThreat(id);
      setThreat(next);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load threat details');
    } finally {
      setLoading(false);
    }
  }, [id]);

  useEffect(() => {
    setLoading(true);
    void load();
  }, [load]);

  useEffect(() => {
    if (!threat || threat.impact || threat.severity === 'low' || threat.severity === 'clean') {
      return;
    }
    const timer = window.setInterval(() => {
      if (document.visibilityState === 'visible') {
        void load();
      }
    }, 3000);
    return () => window.clearInterval(timer);
  }, [threat, load]);

  async function handleDecision(action: 'keep' | 'release' | 'open_sec') {
    if (!threat) return;
    setPendingAction(action);
    try {
      const updated = await apiClient.decideThreat(threat.id, action);
      setThreat(updated);
      notify(
        'Decision saved',
        action === 'release'
          ? `${threat.id} marked safe and added to allowlist.`
          : action === 'open_sec'
            ? `Security ticket ${updated.secIssueKey ?? ''} linked.`
            : `${threat.id} remains quarantined.`,
        'success',
      );
    } catch (err) {
      notify(
        'Action failed',
        err instanceof Error ? err.message : 'Could not update threat decision.',
        'error',
      );
    } finally {
      setPendingAction(null);
    }
  }

  return (
    <div className="stack-lg">
      <div className="row-between">
        <Link to="/" className="btn">
          <ArrowLeft size={15} />
          Back to dashboard
        </Link>
        {threat && (
          <Link
            to={threat.kind === 'file' ? `/held/${threat.id}` : `/concept/blocked/${threat.id}`}
            className="btn btn-subtle"
          >
            <Eye size={15} />
            Preview staff view
          </Link>
        )}
      </div>

      {error && <ErrorState message={error} onRetry={() => void load()} />}

      {loading && !threat ? (
        <div className="stack-md">
          <Skeleton size="lg" />
          <Skeleton size="2xl" />
        </div>
      ) : (
        threat && (
          <>
            <section className="card stack-md">
              <div className="row-inline">
                <h1 className="h1-md">
                  {threat.impact?.headline ?? `${threat.id} — Intercepted ${threat.kind}`}
                </h1>
                <SeverityPill level={threat.severity} />
                <span className="muted-sm text-strong">Score {threat.score.toFixed(1)}/10</span>
              </div>

              <DefangedUrl value={threat.displayValue} />

              <div className="row-inline muted-sm">
                <span>
                  Source: {threat.product.toUpperCase()} · {threat.containerKey} ({threat.location})
                </span>
                <span className="row-inline">
                  <Clock size={14} />
                  Checked in {formatCheckDuration(threat.checkMs)}
                </span>
                <span>Detected {formatAbsoluteTime(threat.createdAt, timeZone)}</span>
                {threat.secIssueKey && (
                  <span>
                    SEC ticket: <strong>{threat.secIssueKey}</strong>
                  </span>
                )}
              </div>
            </section>

            <div className="two-col">
              <div className="stack-md">
                {threat.impact ? (
                  <section className="card stack-md">
                    <div>
                      <h2 className="h2-md">What would have happened</h2>
                      <p className="subtitle">{threat.impact.staff_message}</p>
                    </div>
                    <AttackChain steps={threat.impact.if_clicked_steps} />
                  </section>
                ) : threat.severity === 'low' || threat.severity === 'clean' ? null : (
                  <ImpactSkeleton />
                )}

                <section className="card stack-md">
                  <h2 className="h2-md">What each agent found</h2>
                  <AgentFindingList findings={threat.findings} />
                </section>
              </div>

              <div className="stack-md">
                {threat.impact && threat.impact.at_stake.length > 0 && (
                  <section className="card stack-md">
                    <h2 className="h2-sm">What was at stake</h2>
                    <StakeChips items={threat.impact.at_stake} />
                  </section>
                )}

                {threat.exposure && (
                  <section
                    className={
                      threat.exposure.exposedStaff.length > 0
                        ? 'card exposure-card-warn stack-sm'
                        : 'card exposure-card-safe stack-sm'
                    }
                  >
                    <div className="row-inline">
                      {threat.exposure.exposedStaff.length > 0 ? (
                        <ShieldAlert size={16} color="#B54708" />
                      ) : (
                        <ShieldCheck size={16} color="#05603A" />
                      )}
                      <h2 className="h2-sm">Race-window exposure audit</h2>
                    </div>
                    {threat.exposure.exposedStaff.length === 0 ? (
                      <p className="exposure-text-safe">
                        0 staff exposed — neutralized in{' '}
                        {formatCheckDuration(threat.exposure.windowMs)} before anyone viewed{' '}
                        {threat.containerKey}.
                      </p>
                    ) : (
                      <div className="stack-sm">
                        <p className="exposure-text-warn">
                          {threat.exposure.exposedStaff.length} staff member(s) viewed{' '}
                          {threat.containerKey} during the{' '}
                          {formatCheckDuration(threat.exposure.windowMs)} interception window. Check
                          with them to confirm no link or file was opened:
                        </p>
                        <ul className="target-list">
                          {threat.exposure.exposedStaff.map((person) => (
                            <li key={person.accountId} className="row-between">
                              <strong className="text-strong">{person.name}</strong>
                              <span className="muted-xs">
                                {formatAbsoluteTime(person.viewedAt, timeZone)}
                              </span>
                            </li>
                          ))}
                        </ul>
                      </div>
                    )}
                  </section>
                )}

                <DecisionPanel
                  threat={threat}
                  pendingAction={pendingAction}
                  onDecide={(action) => void handleDecision(action)}
                />
              </div>
            </div>
          </>
        )
      )}
    </div>
  );
}
