import api, { assumeTrustedRoute, route } from '@forge/api';
import type { AsyncEvent } from '@forge/events';
import { callEngineImpact } from '../shared/engine-client';
import { logStep } from '../shared/log';
import type {
  ImpactQueueMessage,
  ImpactRequest,
  ImpactTargetContext,
} from '../shared/types';
import { getCachedImpact, setCachedImpact } from '../store/kvs';
import { getThreatById, updateThreatImpact } from '../store/threats';

interface JiraUser {
  displayName?: string;
}

interface JiraGroup {
  name?: string;
}

interface JiraProjectSearch {
  values?: Array<{ key?: string; name?: string }>;
}

interface ConfluenceSpaces {
  results?: Array<{ key?: string; name?: string }>;
}

async function gatherTargetContext(
  targetAccountId: string | null,
  product: string,
  containerKey: string,
): Promise<ImpactTargetContext> {
  let targetName = 'Staff member';
  let groups: string[] = [];
  let projects: string[] = [];
  let spaces: string[] = [];

  if (targetAccountId) {
    try {
      const userResp = await api
        .asApp()
        .requestJira(route`/rest/api/3/user?accountId=${targetAccountId}`);
      if (userResp.ok) {
        const user = (await userResp.json()) as JiraUser;
        if (user.displayName) {
          targetName = user.displayName;
        }
      }
    } catch {
      // Fallback to default targetName.
    }

    try {
      const grpResp = await api
        .asApp()
        .requestJira(route`/rest/api/3/user/groups?accountId=${targetAccountId}`);
      if (grpResp.ok) {
        const grpList = (await grpResp.json()) as JiraGroup[];
        groups = grpList
          .map((g) => g.name ?? '')
          .filter((name) => name && !name.startsWith('jira-') && !name.startsWith('atlassian-'))
          .slice(0, 6);
      }
    } catch {
      // Optional context.
    }
  }

  try {
    const projResp = await api
      .asApp()
      .requestJira(route`/rest/api/3/project/search?maxResults=6`);
    if (projResp.ok) {
      const data = (await projResp.json()) as JiraProjectSearch;
      projects = (data.values ?? [])
        .map((p) => (p.key && p.name ? `${p.key} (${p.name})` : p.name ?? p.key ?? ''))
        .filter(Boolean);
    }
  } catch {
    // Optional context.
  }

  try {
    const spaceResp = await api
      .asApp()
      .requestConfluence(assumeTrustedRoute('/wiki/rest/api/space?limit=6'));
    if (spaceResp.ok) {
      const data = (await spaceResp.json()) as ConfluenceSpaces;
      spaces = (data.results ?? []).map((s) => s.name ?? s.key ?? '').filter(Boolean);
    }
  } catch {
    // Optional context.
  }

  return {
    target_name: targetName,
    target_role: groups[0] ?? 'staff',
    groups,
    projects,
    spaces,
    source_label: `${product.toUpperCase()} ${containerKey}`,
  };
}

export async function handler(event: AsyncEvent<ImpactQueueMessage>): Promise<void> {
  const started = Date.now();
  const { threatSeq, assetId } = event.body;
  const threat = await getThreatById(threatSeq, false);
  if (!threat || threat.impact) {
    return;
  }

  const targetContext = await gatherTargetContext(
    threat.targetId,
    threat.product,
    threat.containerKey,
  );

  const cacheHash = assetId || threat.assetId;
  const cached = await getCachedImpact(cacheHash, targetContext.target_role);
  if (cached) {
    await updateThreatImpact(threatSeq, cached);
    logStep({
      scanId: threat.id,
      threatSeq,
      step: 'impact_cache_hit',
      ms: Date.now() - started,
      severity: threat.severity,
      product: threat.product,
      assetKind: threat.kind,
    });
    return;
  }

  const req: ImpactRequest = {
    threat: {
      id: threat.id,
      kind: threat.kind,
      display_value: threat.displayValue,
      severity: threat.severity,
      score: threat.score,
      attack_type: threat.attackType,
      product: threat.product,
      container_key: threat.containerKey,
    },
    findings: threat.findings,
    context: targetContext,
  };

  const impact = await callEngineImpact(req);
  await setCachedImpact(cacheHash, targetContext.target_role, impact);
  await updateThreatImpact(threatSeq, impact);

  logStep({
    scanId: threat.id,
    threatSeq,
    step: 'impact_saved',
    ms: Date.now() - started,
    severity: threat.severity,
    product: threat.product,
    assetKind: threat.kind,
  });
}
