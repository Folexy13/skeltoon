import api, { route } from '@forge/api';
import type { Settings } from './types';

interface GroupEntry {
  name?: string;
}

interface PermissionsResponse {
  permissions?: {
    ADMINISTER?: { havePermission?: boolean };
  };
}

const AUTHZ_CACHE_TTL_MS = 60_000;
const authzCache = new Map<string, { allowed: boolean; expiresAt: number }>();

/**
 * Verify whether an accountId is a Jira admin or member of settings.securityGroup.
 * Cached in memory for 60 s per accountId (implementation.md §5.4).
 */
export async function isSecurityOperator(
  accountId: string | undefined,
  settings: Settings,
): Promise<boolean> {
  if (!accountId) {
    return false;
  }
  if (settings.headOfSecurityAccountId && settings.headOfSecurityAccountId === accountId) {
    return true;
  }

  const cacheKey = `${accountId}:${settings.securityGroup}`;
  const cached = authzCache.get(cacheKey);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.allowed;
  }

  let allowed = false;
  try {
    const permResp = await api
      .asUser()
      .requestJira(route`/rest/api/3/mypermissions?permissions=ADMINISTER`);
    if (permResp.ok) {
      const data = (await permResp.json()) as PermissionsResponse;
      if (data.permissions?.ADMINISTER?.havePermission === true) {
        allowed = true;
      }
    }
  } catch {
    // Fall through to group check.
  }

  if (!allowed && settings.securityGroup) {
    try {
      const grpResp = await api
        .asApp()
        .requestJira(route`/rest/api/3/user/groups?accountId=${accountId}`);
      if (grpResp.ok) {
        const groups = (await grpResp.json()) as GroupEntry[];
        const target = settings.securityGroup.trim().toLowerCase();
        if (groups.some((g) => (g.name ?? '').trim().toLowerCase() === target)) {
          allowed = true;
        }
      }
    } catch {
      allowed = false;
    }
  }

  authzCache.set(cacheKey, { allowed, expiresAt: Date.now() + AUTHZ_CACHE_TTL_MS });
  return allowed;
}
