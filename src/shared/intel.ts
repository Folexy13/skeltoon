import { fetch } from '@forge/api';
import { logStep } from './log';
import type {
  Asset,
  AssetVerdict,
  AttackType,
  Finding,
  FloorLevel,
  ScanMode,
  Severity,
} from './types';

const INTEL_TIMEOUT_MS = 2500;

const FLOOR_SCORE: Record<FloorLevel, number> = {
  critical: 9.0,
  high: 7.0,
  medium: 4.5,
};

const BRAND_SIGNALS = new Set(['typosquatting', 'homograph_idn', 'combosquatting']);
const MASQUERADE_SIGNALS = new Set([
  'double_extension',
  'rtlo_spoof',
  'padded_extension',
  'exec_disguised',
  'svg_script',
]);

function vtUrlId(url: string): string {
  return Buffer.from(url, 'utf8')
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function severityForScore(score: number): Severity {
  if (score >= 8.5) return 'critical';
  if (score >= 6.5) return 'high';
  if (score >= 4.0) return 'medium';
  if (score > 0.0) return 'low';
  return 'clean';
}

function inferAttackType(findings: Finding[], fallback: AttackType): AttackType {
  const signals = new Set(findings.map((f) => f.signal));
  if ([...signals].some((s) => MASQUERADE_SIGNALS.has(s))) return 'masquerading';
  if (signals.has('dangerous_type_plain') || signals.has('hash_intel_hit')) {
    return 'executable_attachment';
  }
  if ([...signals].some((s) => BRAND_SIGNALS.has(s)) || signals.has('credential_bait_path')) {
    return 'credential_phishing';
  }
  if (signals.has('intel_hit') || signals.has('dangerous_scheme')) {
    return 'known_malicious_link';
  }
  return fallback;
}

export function mergeIntelIntoVerdict(
  verdict: AssetVerdict,
  extraFindings: Finding[],
  authorIsExternal: boolean,
): AssetVerdict {
  if (extraFindings.length === 0) {
    return verdict;
  }

  const bestBySignal = new Map<string, Finding>();
  for (const f of [...verdict.findings, ...extraFindings]) {
    const existing = bestBySignal.get(f.signal);
    if (!existing || f.weight > existing.weight) {
      bestBySignal.set(f.signal, f);
    }
  }

  const deduped = [...bestBySignal.values()];
  const signals = new Set(bestBySignal.keys());

  const raw = deduped.reduce((sum, f) => sum + f.weight, 0) * (authorIsExternal ? 1.2 : 1.0);
  const sumScore = Math.min(10.0, raw / 10.0);

  let floor = 0.0;
  if (
    [...signals].some((s) => BRAND_SIGNALS.has(s)) &&
    (signals.has('credential_bait_path') || signals.has('new_domain'))
  ) {
    floor = Math.max(floor, FLOOR_SCORE.critical);
  }
  if (signals.has('new_domain') && signals.has('credential_bait_path')) {
    floor = Math.max(floor, FLOOR_SCORE.high);
  }
  for (const f of deduped) {
    if (f.floor && FLOOR_SCORE[f.floor]) {
      floor = Math.max(floor, FLOOR_SCORE[f.floor]);
    }
  }

  const score = Math.round(Math.max(sumScore, floor, verdict.score) * 10) / 10;
  return {
    ...verdict,
    score,
    severity: severityForScore(score),
    attack_type: inferAttackType(deduped, verdict.attack_type),
    findings: deduped,
  };
}

async function fetchWithTimeout(
  url: string,
  init: { method?: string; headers?: Record<string, string>; body?: string },
): Promise<{ ok: boolean; status: number; json: () => Promise<unknown> } | null> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), INTEL_TIMEOUT_MS);
  try {
    const resp = await fetch(url, { ...init, signal: controller.signal });
    return resp;
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

async function lookupVirusTotalUrl(assetId: string, url: string, apiKey: string): Promise<Finding[]> {
  if (!apiKey) return [];
  const resp = await fetchWithTimeout(`https://www.virustotal.com/api/v3/urls/${vtUrlId(url)}`, {
    method: 'GET',
    headers: { 'x-apikey': apiKey },
  });
  if (!resp || !resp.ok) return [];
  const data = (await resp.json()) as {
    data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
  };
  const stats = data.data?.attributes?.last_analysis_stats;
  if (!stats) return [];
  const malicious = Number(stats.malicious ?? 0);
  const suspicious = Number(stats.suspicious ?? 0);
  const total = Object.values(stats).reduce((a, b) => a + (typeof b === 'number' ? b : 0), 0);

  if (malicious >= 3 || (malicious >= 1 && suspicious >= 2)) {
    return [
      {
        asset_id: assetId,
        agent: 'link_inspector',
        signal: 'intel_hit',
        weight: 40,
        floor: 'critical',
        evidence: { virustotal: { malicious, suspicious, total } },
        plain_english: `Known-malicious URL: flagged by VirusTotal (${malicious} security vendors).`,
      },
    ];
  }
  if (malicious >= 1) {
    return [
      {
        asset_id: assetId,
        agent: 'link_inspector',
        signal: 'intel_weak',
        weight: 20,
        evidence: { virustotal: { malicious, suspicious, total } },
        plain_english: `Suspicious URL: flagged by ${malicious} security vendor(s) on VirusTotal.`,
      },
    ];
  }
  return [];
}

async function lookupVirusTotalFileHash(
  assetId: string,
  sha256: string,
  apiKey: string,
): Promise<Finding[]> {
  if (!apiKey || sha256.length !== 64) return [];
  const resp = await fetchWithTimeout(
    `https://www.virustotal.com/api/v3/files/${sha256.toLowerCase()}`,
    {
      method: 'GET',
      headers: { 'x-apikey': apiKey },
    },
  );
  if (!resp || !resp.ok) return [];
  const data = (await resp.json()) as {
    data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
  };
  const stats = data.data?.attributes?.last_analysis_stats;
  if (!stats) return [];
  const malicious = Number(stats.malicious ?? 0);
  const total = Object.values(stats).reduce((a, b) => a + (typeof b === 'number' ? b : 0), 0);

  if (malicious >= 3) {
    return [
      {
        asset_id: assetId,
        agent: 'file_inspector',
        signal: 'hash_intel_hit',
        weight: 40,
        floor: 'critical',
        evidence: { sha256, virustotal: { malicious, total } },
        plain_english: `Known-malicious file: SHA-256 fingerprint flagged by ${malicious} security vendors on VirusTotal.`,
      },
    ];
  }
  if (malicious >= 1) {
    return [
      {
        asset_id: assetId,
        agent: 'file_inspector',
        signal: 'hash_intel_weak',
        weight: 20,
        evidence: { sha256, virustotal: { malicious, total } },
        plain_english: `Suspicious file: SHA-256 fingerprint flagged by ${malicious} security vendor(s) on VirusTotal.`,
      },
    ];
  }
  return [];
}

async function lookupSafeBrowsing(assetId: string, url: string, apiKey: string): Promise<Finding[]> {
  if (!apiKey) return [];
  const resp = await fetchWithTimeout(
    `https://safebrowsing.googleapis.com/v4/threatMatches:find?key=${encodeURIComponent(apiKey)}`,
    {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        client: { clientId: 'skeltoon', clientVersion: '0.3.0' },
        threatInfo: {
          threatTypes: [
            'MALWARE',
            'SOCIAL_ENGINEERING',
            'UNWANTED_SOFTWARE',
            'POTENTIALLY_HARMFUL_APPLICATION',
          ],
          platformTypes: ['ANY_PLATFORM'],
          threatEntryTypes: ['URL'],
          threatEntries: [{ url }],
        },
      }),
    },
  );
  if (!resp || !resp.ok) return [];
  const data = (await resp.json()) as { matches?: Array<{ threatType?: string }> };
  if (!Array.isArray(data.matches) || data.matches.length === 0) return [];
  const types = [...new Set(data.matches.map((m) => m.threatType ?? 'UNKNOWN'))];
  return [
    {
      asset_id: assetId,
      agent: 'link_inspector',
      signal: 'intel_hit',
      weight: 40,
      floor: 'critical',
      evidence: { safebrowsing: { threatTypes: types } },
      plain_english: `Known-malicious URL: flagged by Google Safe Browsing (${types.join(', ')}).`,
    },
  ];
}

async function lookupRdapAge(assetId: string, url: string): Promise<Finding[]> {
  let host = '';
  try {
    host = new URL(url.includes('://') ? url : `https://${url}`).hostname.toLowerCase();
  } catch {
    return [];
  }
  if (!host || host.endsWith('.test') || host.endsWith('.local') || /^\d+\.\d+\.\d+\.\d+$/.test(host)) {
    return [];
  }
  const parts = host.split('.');
  const domain = parts.length >= 2 ? `${parts[parts.length - 2]}.${parts[parts.length - 1]}` : host;

  const resp = await fetchWithTimeout(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
    method: 'GET',
    headers: { Accept: 'application/rdap+json' },
  });
  if (!resp || !resp.ok) return [];
  const data = (await resp.json()) as { events?: Array<{ eventAction?: string; eventDate?: string }> };
  const reg = (data.events ?? []).find((e) => (e.eventAction ?? '').toLowerCase() === 'registration');
  if (!reg?.eventDate) return [];
  const regMs = Date.parse(reg.eventDate);
  if (Number.isNaN(regMs)) return [];
  const ageDays = Math.max(0, Math.floor((Date.now() - regMs) / (86400 * 1000)));
  if (ageDays >= 30) return [];
  const weight = ageDays <= 7 ? 25 : 20;
  const label = ageDays === 0 ? 'today' : ageDays === 1 ? '1 day ago' : `${ageDays} days ago`;
  return [
    {
      asset_id: assetId,
      agent: 'link_inspector',
      signal: 'new_domain',
      weight,
      evidence: { domain, age_days: ageDays, registered_at: reg.eventDate },
      plain_english: `Newly registered: created ${label}.`,
    },
  ];
}

/**
 * Run Forge-native external threat intelligence (VirusTotal, Safe Browsing, RDAP) in Node
 * where encrypted Forge environment variables and Forge egress permissions are directly available.
 */
export async function enrichVerdictsWithIntel(params: {
  scanId: string;
  product: string;
  mode: ScanMode;
  authorIsExternal: boolean;
  assets: Asset[];
  verdicts: AssetVerdict[];
}): Promise<AssetVerdict[]> {
  if (params.mode === 'heuristics_only') {
    return params.verdicts;
  }

  const vtKey = process.env.VT_API_KEY ?? '';
  const gsbKey = process.env.GSB_API_KEY ?? '';
  const assetsById = new Map(params.assets.map((a) => [a.id, a]));
  const started = Date.now();

  const enriched = await Promise.all(
    params.verdicts.map(async (verdict) => {
      const asset = assetsById.get(verdict.asset_id);
      if (!asset) return verdict;

      // Skip external lookups if already flagged by an explicit intel hit.
      if (verdict.findings.some((f) => f.signal === 'intel_hit' || f.signal === 'hash_intel_hit')) {
        return verdict;
      }

      const lookups: Promise<Finding[]>[] = [];
      if (asset.kind === 'link') {
        const lower = asset.value.toLowerCase();
        if (lower.startsWith('http://') || lower.startsWith('https://')) {
          if (vtKey) lookups.push(lookupVirusTotalUrl(asset.id, asset.value, vtKey));
          if (gsbKey) lookups.push(lookupSafeBrowsing(asset.id, asset.value, gsbKey));
          if (!verdict.findings.some((f) => f.signal === 'new_domain')) {
            lookups.push(lookupRdapAge(asset.id, asset.value));
          }
        }
      } else if (asset.kind === 'file' && asset.sha256 && vtKey) {
        lookups.push(lookupVirusTotalFileHash(asset.id, asset.sha256, vtKey));
      }

      if (lookups.length === 0) return verdict;

      const settled = await Promise.all(lookups);
      const extra = settled.flat();
      return mergeIntelIntoVerdict(verdict, extra, params.authorIsExternal);
    }),
  );

  logStep({
    scanId: params.scanId,
    step: 'node_intel_enrich',
    ms: Date.now() - started,
    product: params.product,
    assetKind: params.assets[0]?.kind ?? 'link',
    extra: {
      vtEnabled: Boolean(vtKey),
      gsbEnabled: Boolean(gsbKey),
      upgraded: enriched.filter((v, i) => v.severity !== params.verdicts[i]?.severity).length,
    },
  });

  return enriched;
}
