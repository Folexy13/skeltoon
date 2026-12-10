import { invoke, router, rovo, showFlag, view } from '@forge/bridge';
import type {
  DashboardPayload,
  IssueSecurityPayload,
  ResolverResult,
  Settings,
  ThreatDetail,
  TimeRange,
} from '../types';

export interface AppRuntimeContext {
  moduleKey: string;
  issueKey?: string;
  timeZone?: string;
  localId?: string;
}

export async function getRuntimeContext(): Promise<AppRuntimeContext> {
  const ctx = await view.getContext();
  const ext = ctx.extension as { issue?: { key?: string } } | undefined;
  return {
    moduleKey: ctx.moduleKey ?? 'skeltoon-home',
    issueKey: ext?.issue?.key,
    timeZone: ctx.timezone,
    localId: ctx.localId,
  };
}

export async function enableAtlassianTheme(): Promise<void> {
  try {
    await view.theme.enable();
  } catch {
    // Non-fatal outside Atlassian host.
  }
}

export async function openSkeltoonRovo(prompt?: string): Promise<void> {
  await rovo.open({
    type: 'forge',
    agentKey: 'skeltoon-agent',
    agentName: 'Skeltoon',
    ...(prompt ? { prompt } : {}),
  });
}

export async function navigateToGlobalRoute(routePath: string): Promise<void> {
  const ctx = await view.getContext();
  const match = /extension\/([^/]+)\/([^/]+)/.exec(ctx.localId ?? '');
  if (match?.[1] && match[2]) {
    await router.navigate(`/jira/apps/${match[1]}/${match[2]}${routePath}`);
    return;
  }
  await router.navigate(`/jira/apps/skeltoon-home${routePath}`);
}

export function notify(
  title: string,
  description: string,
  appearance: 'success' | 'error' | 'info' | 'warning' = 'info',
): void {
  try {
    showFlag({
      id: `skeltoon-${Date.now()}`,
      title,
      description,
      type: appearance,
      appearance,
      isAutoDismiss: true,
    });
  } catch {
    // Outside Forge frame.
  }
}

async function callResolver<T>(
  functionKey: string,
  payload?: Record<string, unknown>,
): Promise<T> {
  const raw = await invoke<ResolverResult<T>>(functionKey, payload);
  const unwrapped =
    raw !== null && typeof raw === 'object' && 'data' in raw && 'metadata' in raw
      ? (raw as { data: ResolverResult<T> }).data
      : (raw as ResolverResult<T>);

  if (!unwrapped || typeof unwrapped !== 'object' || !('ok' in unwrapped)) {
    throw new Error(`Invalid response from ${functionKey}`);
  }
  if (!unwrapped.ok) {
    throw new Error(unwrapped.error.message);
  }
  return unwrapped.data;
}

export const apiClient = {
  getDashboard: (range: TimeRange) =>
    callResolver<DashboardPayload>('getDashboard', { range }),
  getThreat: (id: string) =>
    callResolver<ThreatDetail>('getThreat', { id }),
  decideThreat: (id: string, action: 'keep' | 'release' | 'open_sec') =>
    callResolver<ThreatDetail>('decideThreat', { id, action }),
  getIssueSecurity: (issueKey?: string) =>
    callResolver<IssueSecurityPayload>('getIssueSecurity', { issueKey }),
  getSettings: () =>
    callResolver<{ settings: Settings; canEdit: boolean; intelConfigured: boolean }>('getSettings'),
  saveSettings: (settings: Settings) =>
    callResolver<Settings>('saveSettings', settings as unknown as Record<string, unknown>),
  reportFalsePositive: (id: string, note?: string) =>
    callResolver<void>('reportFalsePositive', { id, note }),
  requestReview: (id: string) =>
    callResolver<void>('requestReview', { id }),
};
