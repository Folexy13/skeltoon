import api, { route } from '@forge/api';
import type { DashboardPayload, IssueSecurityPayload, TimeRange } from '../shared/types';
import { getSettings } from '../store/kvs';
import { getDashboardData, getThreatsByContainer } from '../store/threats';

async function resolveDisplayNames(accountIds: string[]): Promise<Map<string, string>> {
  const unique = [...new Set(accountIds.filter(Boolean))].slice(0, 12);
  const map = new Map<string, string>();
  await Promise.all(
    unique.map(async (accountId) => {
      try {
        const resp = await api
          .asApp()
          .requestJira(route`/rest/api/3/user?accountId=${accountId}`);
        if (resp.ok) {
          const user = (await resp.json()) as { displayName?: string };
          if (user.displayName) {
            map.set(accountId, user.displayName);
          }
        }
      } catch {
        // Keep raw accountId if user lookup is restricted.
      }
    }),
  );
  return map;
}

export async function resolveGetDashboard(payload: { range?: TimeRange }): Promise<DashboardPayload> {
  const range: TimeRange =
    payload?.range === '24h' || payload?.range === '7d' || payload?.range === '30d'
      ? payload.range
      : '7d';
  const settings = await getSettings();
  const data = await getDashboardData(range, settings);

  const ids = [
    ...data.topTargets.map((t) => t.accountId),
    ...data.feed.map((f) => f.targetId ?? ''),
  ];
  const names = await resolveDisplayNames(ids);

  data.topTargets = data.topTargets.map((t) => ({
    ...t,
    name: names.get(t.accountId) ?? t.name,
  }));
  data.feed = data.feed.map((f) => ({
    ...f,
    targetName: f.targetId ? (names.get(f.targetId) ?? f.targetId) : undefined,
  }));

  return data;
}

export async function resolveGetIssueSecurity(payload: {
  issueKey?: string;
}): Promise<IssueSecurityPayload> {
  const issueKey = (payload?.issueKey ?? '').trim();
  if (!issueKey) {
    return { status: 'clean', threats: [] };
  }
  const threats = await getThreatsByContainer(issueKey);
  const active = threats.some((t) => t.status !== 'released' && t.severity !== 'clean');
  return {
    status: active ? 'quarantined' : 'clean',
    threats,
  };
}
