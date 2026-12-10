import { randomUUID } from 'node:crypto';
import { createConfluenceReportPage } from '../responder/confluence';
import { normalizeUrl, sha256Hex } from '../scout/normalize';
import { defangUrl } from '../shared/defang';
import { callEngineScan } from '../shared/engine-client';
import { enrichVerdictsWithIntel } from '../shared/intel';
import type { Severity, TimeRange } from '../shared/types';
import { getSettings } from '../store/kvs';
import { getDashboardData, getThreatById } from '../store/threats';

interface RovoPayload {
  range?: string;
  url?: string;
  id?: string;
  spaceKey?: string;
  actionKey?: string;
  context?: {
    moduleKey?: string;
    accountId?: string;
  };
}

interface RovoContext {
  moduleKey?: string;
  accountId?: string;
}

function parseRange(input?: string): TimeRange {
  if (input === '24h' || input === '7d' || input === '30d') {
    return input;
  }
  return '7d';
}

function verdictBanner(severity: Severity): string {
  switch (severity) {
    case 'critical':
      return 'NOT SAFE · CRITICAL';
    case 'high':
      return 'NOT SAFE · HIGH';
    case 'medium':
      return 'CAUTION · MEDIUM';
    case 'low':
      return 'LOW RISK · LOW';
    default:
      return 'SAFE · CLEAN';
  }
}

export async function handler(payload: RovoPayload = {}, context: RovoContext = {}): Promise<unknown> {
  const actionKey = context.moduleKey ?? payload.context?.moduleKey ?? payload.actionKey ?? '';
  const settings = await getSettings();

  switch (actionKey) {
    case 'get-threat-summary': {
      const range = parseRange(payload.range);
      const dashboard = await getDashboardData(range, settings);
      return {
        range,
        kpis: dashboard.kpis,
        severity: dashboard.severity,
        recent: dashboard.feed.slice(0, 8).map((t) => ({
          id: t.id,
          severity: t.severity,
          attackType: t.attackType,
          kind: t.kind,
          displayValue: t.displayValue,
          containerKey: t.containerKey,
          status: t.status,
        })),
      };
    }

    case 'check-link': {
      // Runs scan in heuristics + intel mode and NEVER triggers the Responder (§5.5).
      const rawUrl = (payload.url ?? '').trim();
      if (!rawUrl) {
        return { error: 'Please provide a URL to check.' };
      }
      const normalized = normalizeUrl(rawUrl);
      const assetId = sha256Hex(normalized);
      const asset = { id: assetId, kind: 'link' as const, value: normalized };
      const scanId = randomUUID();
      const scanRes = await callEngineScan({
        scan_id: scanId,
        mode: settings.mode,
        assets: [asset],
        context: {
          product: 'jira',
          container_key: 'ROVO-CHECK',
          location: 'rovo',
          author_account_id: context.accountId ?? 'rovo-user',
          author_is_external: false,
          target_account_ids: [],
          protected_brands: settings.protectedBrands,
          allowlisted_domains: settings.allowlistedDomains,
          suspicious_tlds: settings.suspiciousTlds,
        },
      });
      const enriched = await enrichVerdictsWithIntel({
        scanId,
        product: 'jira',
        mode: settings.mode,
        authorIsExternal: false,
        assets: [asset],
        verdicts: scanRes.verdicts,
      });
      const verdict = enriched[0];
      const severity: Severity = verdict?.severity ?? 'clean';
      return {
        verdictBanner: verdictBanner(severity),
        severity,
        attackType: verdict?.attack_type ?? 'other',
        score: verdict?.score ?? 0,
        defangedUrl: defangUrl(normalized),
        checkMs: scanRes.duration_ms,
        reasons: (verdict?.findings ?? []).slice(0, 5).map((f) => f.plain_english),
      };
    }

    case 'get-threat': {
      const id = (payload.id ?? '').trim().toUpperCase();
      if (!id) {
        return { error: 'Please specify a threat ID such as TH-1042.' };
      }
      const threat = await getThreatById(id, false);
      if (!threat) {
        return { error: `Threat ${id} was not found.` };
      }
      return {
        id: threat.id,
        severity: threat.severity,
        attackType: threat.attackType,
        score: threat.score,
        status: threat.status,
        kind: threat.kind,
        displayValue: threat.displayValue,
        containerKey: threat.containerKey,
        checkMs: threat.checkMs,
        secIssueKey: threat.secIssueKey,
        findings: threat.findings.slice(0, 6).map((f) => ({
          agent: f.agent,
          signal: f.signal,
          reason: f.plain_english,
        })),
        impact: threat.impact
          ? {
              headline: threat.impact.headline,
              staffMessage: threat.impact.staff_message,
              atStake: threat.impact.at_stake.slice(0, 4),
            }
          : null,
      };
    }

    case 'list-targeted-staff': {
      const range = parseRange(payload.range);
      const dashboard = await getDashboardData(range, settings);
      return {
        range,
        totalStaffTargeted: dashboard.kpis.staffTargeted,
        topTargets: dashboard.topTargets.slice(0, 6),
      };
    }

    case 'create-report-page': {
      const range = parseRange(payload.range);
      const spaceKey = (payload.spaceKey ?? settings.confluenceReportSpaceKey ?? 'SEC').trim();
      const dashboard = await getDashboardData(range, settings);
      const dateStamp = new Date().toISOString().slice(0, 10);
      const title = `Skeltoon Security Summary (${range}) — ${dateStamp}`;

      const rowsHtml = dashboard.feed
        .slice(0, 15)
        .map(
          (t) =>
            `<tr><td>${t.id}</td><td>${t.severity.toUpperCase()}</td><td>${t.attackType}</td><td><code>${t.displayValue}</code></td><td>${t.containerKey}</td><td>${t.status}</td></tr>`,
        )
        .join('');

      const storageHtml = [
        `<h2>Overview (${range})</h2>`,
        `<ul>`,
        `<li><strong>Threats stopped:</strong> ${dashboard.kpis.stopped} (${dashboard.kpis.links} links, ${dashboard.kpis.files} masqueraded/risky files)</li>`,
        `<li><strong>Critical threats:</strong> ${dashboard.kpis.critical}</li>`,
        `<li><strong>Needs security review:</strong> ${dashboard.kpis.needsReview}</li>`,
        `<li><strong>Average check speed:</strong> ${dashboard.kpis.avgCheckMs} ms</li>`,
        `</ul>`,
        `<h2>Recent Intercepted Threats</h2>`,
        rowsHtml
          ? `<table><thead><tr><th>ID</th><th>Severity</th><th>Attack</th><th>Asset (defanged)</th><th>Location</th><th>Status</th></tr></thead><tbody>${rowsHtml}</tbody></table>`
          : `<p>No threats intercepted during this window.</p>`,
      ].join('');

      const created = await createConfluenceReportPage({ spaceKey, title, storageHtml });
      if (!created) {
        return {
          created: false,
          error: `Could not create report page in Confluence space '${spaceKey}'.`,
        };
      }
      return {
        created: true,
        pageId: created.id,
        title,
        url: created.url,
        threatsIncluded: dashboard.kpis.stopped,
      };
    }

    default:
      return { error: `Unknown Rovo action: ${actionKey}` };
  }
}
