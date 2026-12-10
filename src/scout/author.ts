import api, { route } from '@forge/api';
import { getAppAccountIdCache, setAppAccountIdCache } from '../store/kvs';

interface JiraUserResp {
  accountId?: string;
  accountType?: string;
}

interface JiraProjectResp {
  lead?: { accountId?: string };
}

let memoizedAppAccountId: string | undefined;

export async function getAppAccountId(): Promise<string | undefined> {
  if (memoizedAppAccountId) {
    return memoizedAppAccountId;
  }
  const cached = await getAppAccountIdCache();
  if (cached) {
    memoizedAppAccountId = cached;
    return cached;
  }
  try {
    const resp = await api.asApp().requestJira(route`/rest/api/3/myself`);
    if (resp.ok) {
      const me = (await resp.json()) as JiraUserResp;
      if (me.accountId) {
        memoizedAppAccountId = me.accountId;
        await setAppAccountIdCache(me.accountId);
        return me.accountId;
      }
    }
  } catch {
    // Non-fatal; fallback to accountType === 'app' check.
  }
  return undefined;
}

/**
 * Resolve whether the author is external (implementation.md §5.8).
 * accountType === 'customer' OR unknown/failed lookup => external = true.
 */
export async function resolveAuthorExternal(
  accountId: string | undefined,
  eventAccountType?: string | null,
): Promise<{ isApp: boolean; isExternal: boolean }> {
  if (eventAccountType === 'app') {
    return { isApp: true, isExternal: false };
  }
  const appId = await getAppAccountId();
  if (appId && accountId && accountId === appId) {
    return { isApp: true, isExternal: false };
  }
  if (eventAccountType === 'customer') {
    return { isApp: false, isExternal: true };
  }
  if (eventAccountType === 'atlassian') {
    return { isApp: false, isExternal: false };
  }
  if (!accountId || accountId === 'unknown') {
    return { isApp: false, isExternal: true };
  }

  try {
    const resp = await api
      .asApp()
      .requestJira(route`/rest/api/3/user?accountId=${accountId}`);
    if (!resp.ok) {
      return { isApp: false, isExternal: true };
    }
    const user = (await resp.json()) as JiraUserResp;
    if (user.accountType === 'app') {
      return { isApp: true, isExternal: false };
    }
    return { isApp: false, isExternal: user.accountType === 'customer' };
  } catch {
    return { isApp: false, isExternal: true };
  }
}

/**
 * Resolve target staff member for JSM/Jira (implementation.md §5.8):
 * assignee -> first participant agent -> project lead.
 */
export async function resolveTargetAccountId(params: {
  assigneeId?: string | null;
  participantIds?: string[];
  projectKey?: string | null;
  authorId?: string | null;
}): Promise<string | null> {
  if (params.assigneeId) {
    return params.assigneeId;
  }
  for (const pid of params.participantIds ?? []) {
    if (pid && pid !== params.authorId) {
      return pid;
    }
  }
  if (params.projectKey) {
    try {
      const resp = await api
        .asApp()
        .requestJira(route`/rest/api/3/project/${params.projectKey}`);
      if (resp.ok) {
        const proj = (await resp.json()) as JiraProjectResp;
        if (proj.lead?.accountId) {
          return proj.lead.accountId;
        }
      }
    } catch {
      return null;
    }
  }
  return null;
}
