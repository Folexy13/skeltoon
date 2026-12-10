import { kvs } from '@forge/kvs';
import {
  DEFAULT_SETTINGS,
  type AssetVerdict,
  type Impact,
  type Settings,
  type ThreatExposure,
} from '../shared/types';

const SCAN_CACHE_TTL_MS = 24 * 60 * 60 * 1000;
const IMPACT_CACHE_TTL_MS = 7 * 24 * 60 * 60 * 1000;

interface CachedEntry<T> {
  expiresAt: number;
  value: T;
}

export interface ActionAuditRecord {
  threatSeq: number;
  action: string;
  actor: string;
  at: string;
  detail?: string;
}

export async function getSettings(): Promise<Settings> {
  const stored = await kvs.get<Partial<Settings>>('settings');
  if (!stored) {
    return { ...DEFAULT_SETTINGS };
  }
  return {
    ...DEFAULT_SETTINGS,
    ...stored,
    sources: { ...DEFAULT_SETTINGS.sources, ...(stored.sources ?? {}) },
    checks: { ...DEFAULT_SETTINGS.checks, ...(stored.checks ?? {}) },
    rules: { ...DEFAULT_SETTINGS.rules, ...(stored.rules ?? {}) },
    attachmentRules: { ...DEFAULT_SETTINGS.attachmentRules, ...(stored.attachmentRules ?? {}) },
    protectedBrands:
      stored.protectedBrands && stored.protectedBrands.length > 0
        ? stored.protectedBrands
        : DEFAULT_SETTINGS.protectedBrands,
  };
}

export async function saveSettings(next: Settings): Promise<Settings> {
  const merged: Settings = {
    ...DEFAULT_SETTINGS,
    ...next,
    allowlistedDomains: [
      ...new Set(next.allowlistedDomains.map((d) => d.trim().toLowerCase()).filter(Boolean)),
    ],
    allowlistedHashes: [
      ...new Set(next.allowlistedHashes.map((h) => h.trim().toLowerCase()).filter(Boolean)),
    ],
    suspiciousTlds: [
      ...new Set(
        next.suspiciousTlds.map((t) => t.trim().toLowerCase().replace(/^\./, '')).filter(Boolean),
      ),
    ],
  };
  await kvs.set('settings', merged);
  return merged;
}

export async function getAppAccountIdCache(): Promise<string | undefined> {
  return kvs.get<string>('appAccountId');
}

export async function setAppAccountIdCache(accountId: string): Promise<void> {
  await kvs.set('appAccountId', accountId);
}

export async function getCachedVerdict(assetId: string): Promise<AssetVerdict | null> {
  const entry = await kvs.get<CachedEntry<AssetVerdict>>(`cache:v2:${assetId}`);
  if (!entry || entry.expiresAt <= Date.now()) {
    return null;
  }
  return entry.value;
}

export async function setCachedVerdict(assetId: string, verdict: AssetVerdict): Promise<void> {
  const ttl = verdict.intel_pending ? 5 * 60 * 1000 : SCAN_CACHE_TTL_MS;
  await kvs.set<CachedEntry<AssetVerdict>>(`cache:v2:${assetId}`, {
    expiresAt: Date.now() + ttl,
    value: verdict,
  });
}

export async function hasActionRun(threatSeq: number, action: string): Promise<boolean> {
  const existing = await kvs.get<ActionAuditRecord>(`actions:${threatSeq}:${action}`);
  return Boolean(existing);
}

export async function recordActionRun(record: ActionAuditRecord): Promise<void> {
  await kvs.set(`actions:${record.threatSeq}:${record.action}`, record);
}

export async function getCachedImpact(assetHash: string, targetRole: string): Promise<Impact | null> {
  const key = `impact:${assetHash}:${targetRole.toLowerCase()}`;
  const entry = await kvs.get<CachedEntry<Impact>>(key);
  if (!entry || entry.expiresAt <= Date.now()) {
    return null;
  }
  return entry.value;
}

export async function setCachedImpact(
  assetHash: string,
  targetRole: string,
  impact: Impact,
): Promise<void> {
  const key = `impact:${assetHash}:${targetRole.toLowerCase()}`;
  await kvs.set<CachedEntry<Impact>>(key, {
    expiresAt: Date.now() + IMPACT_CACHE_TTL_MS,
    value: impact,
  });
}

export async function storeOriginalUrlSecret(threatSeq: number, rawUrl: string): Promise<void> {
  await kvs.setSecret(`orig:${threatSeq}`, rawUrl);
}

export async function readOriginalUrlSecret(threatSeq: number): Promise<string | undefined> {
  return kvs.getSecret<string>(`orig:${threatSeq}`);
}

export interface IssueViewEntry {
  accountId: string;
  name: string;
  viewedAtMs: number;
}

const VIEW_RETENTION_MS = 10 * 60 * 1000;

export async function recordIssueView(issueKey: string, entry: IssueViewEntry): Promise<void> {
  const key = `views:${issueKey}`;
  const existing = (await kvs.get<IssueViewEntry[]>(key)) ?? [];
  const cutoff = Date.now() - VIEW_RETENTION_MS;
  const recent = existing.filter((v) => v.viewedAtMs >= cutoff);
  recent.push(entry);
  await kvs.set(key, recent.slice(-25));
}

export async function getRecentIssueViews(issueKey: string): Promise<IssueViewEntry[]> {
  const existing = (await kvs.get<IssueViewEntry[]>(`views:${issueKey}`)) ?? [];
  const cutoff = Date.now() - VIEW_RETENTION_MS;
  return existing.filter((v) => v.viewedAtMs >= cutoff);
}

export async function saveThreatExposure(
  threatSeq: number,
  exposure: ThreatExposure,
): Promise<void> {
  await kvs.set(`exposure:${threatSeq}`, exposure);
}

export async function getThreatExposure(threatSeq: number): Promise<ThreatExposure | null> {
  return (await kvs.get<ThreatExposure>(`exposure:${threatSeq}`)) ?? null;
}

export function findExposedStaffInWindow(params: {
  views: IssueViewEntry[];
  windowStartMs: number;
  windowEndMs: number;
  authorId: string | null;
}): ThreatExposure {
  // Include a 5 s lookback buffer to catch staff who opened the ticket right as the payload landed.
  const start = params.windowStartMs - 5000;
  const end = params.windowEndMs;
  const seen = new Map<string, IssueViewEntry>();
  for (const v of params.views) {
    if (params.authorId && v.accountId === params.authorId) {
      continue;
    }
    if (v.viewedAtMs >= start && v.viewedAtMs <= end) {
      const prev = seen.get(v.accountId);
      if (!prev || v.viewedAtMs > prev.viewedAtMs) {
        seen.set(v.accountId, v);
      }
    }
  }
  return {
    windowMs: Math.max(1, params.windowEndMs - params.windowStartMs),
    exposedStaff: [...seen.values()].map((v) => ({
      accountId: v.accountId,
      name: v.name,
      viewedAt: new Date(v.viewedAtMs).toISOString(),
    })),
  };
}
