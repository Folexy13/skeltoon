import type { WebTriggerRequest, WebTriggerResponse } from '@forge/api';
import { sha256Hex } from '../scout/normalize';
import type { AttackType, Finding, Product, Severity } from '../shared/types';
import { insertThreatAndFindings } from '../store/threats';

interface SeedTemplate {
  kind: 'link' | 'file';
  displayValue: string;
  severity: Severity;
  score: number;
  attackType: AttackType;
  signal: string;
  weight: number;
  floor: 'medium' | 'high' | 'critical' | null;
  plainEnglish: string;
  product: Product;
  projectPrefix: string;
}

const TEMPLATES: SeedTemplate[] = [
  {
    kind: 'link',
    displayValue: 'hxxps://acme-hr-portal[.]test/benefits',
    severity: 'critical',
    score: 9.0,
    attackType: 'credential_phishing',
    signal: 'combosquatting',
    weight: 25,
    floor: 'critical',
    plainEnglish: "Combosquatting: uses the name 'acme' on a site Acme Logistics doesn't own.",
    product: 'jsm',
    projectPrefix: 'PAY',
  },
  {
    kind: 'link',
    displayValue: 'hxxps://micros0ft-login[.]test/verify',
    severity: 'critical',
    score: 9.2,
    attackType: 'credential_phishing',
    signal: 'combosquatting',
    weight: 25,
    floor: 'critical',
    plainEnglish: "Combosquatting: uses 'microsoft' with lookalike '0' on an untrusted site.",
    product: 'jsm',
    projectPrefix: 'PAY',
  },
  {
    kind: 'link',
    displayValue: 'hxxps://acmelogistlcs[.]test/login',
    severity: 'critical',
    score: 9.0,
    attackType: 'credential_phishing',
    signal: 'typosquatting',
    weight: 30,
    floor: 'critical',
    plainEnglish: 'Typosquatting: domain closely misspells acmelogistics.test.',
    product: 'jira',
    projectPrefix: 'FIN',
  },
  {
    kind: 'link',
    displayValue: 'hxxps://acme-portal[.]test/',
    severity: 'high',
    score: 7.0,
    attackType: 'credential_phishing',
    signal: 'combosquatting',
    weight: 25,
    floor: 'high',
    plainEnglish: "Combosquatting: uses the name 'acme' on a site Acme Logistics doesn't own.",
    product: 'confluence',
    projectPrefix: 'PAGE',
  },
  {
    kind: 'file',
    displayValue: 'invoice_scan.jpg.exe',
    severity: 'critical',
    score: 9.6,
    attackType: 'masquerading',
    signal: 'double_extension',
    weight: 40,
    floor: 'critical',
    plainEnglish: "Masquerading (double extension): looks like a '.jpg' file but actually ends in '.exe'.",
    product: 'jsm',
    projectPrefix: 'PAY',
  },
  {
    kind: 'file',
    displayValue: 'invoice.pdf.exe',
    severity: 'critical',
    score: 9.0,
    attackType: 'masquerading',
    signal: 'double_extension',
    weight: 40,
    floor: 'critical',
    plainEnglish: "Masquerading (double extension): looks like a '.pdf' file but actually ends in '.exe'.",
    product: 'jsm',
    projectPrefix: 'FIN',
  },
  {
    kind: 'file',
    displayValue: 'invoice⟦RLO⟧fdp.exe',
    severity: 'critical',
    score: 9.0,
    attackType: 'masquerading',
    signal: 'rtlo_spoof',
    weight: 40,
    floor: 'critical',
    plainEnglish: 'Masquerading (RTLO): uses hidden direction characters to reverse its real extension.',
    product: 'jira',
    projectPrefix: 'HR',
  },
  {
    kind: 'file',
    displayValue: 'setup_payroll.exe',
    severity: 'medium',
    score: 4.5,
    attackType: 'executable_attachment',
    signal: 'dangerous_type_plain',
    weight: 25,
    floor: 'medium',
    plainEnglish: "Executable attachment: '.exe' files can run programs if opened.",
    product: 'jsm',
    projectPrefix: 'IT',
  },
];

const DEMO_TARGETS = [
  'demo-amaka-finance',
  'demo-amaka-finance',
  'demo-amaka-finance',
  'demo-david-finance',
  'demo-david-finance',
  'demo-priya-hr',
  'demo-tunde-ops',
];

/**
 * Token-guarded demo seeder (implementation.md §8).
 * Inserts ~200 is_demo = true rows over the past 7 days using .test domains only.
 */
export async function handler(req: WebTriggerRequest): Promise<WebTriggerResponse> {
  const expectedToken = process.env.SKELTOON_SEED_TOKEN ?? '';
  const providedToken = req.headers['x-skeltoon-seed-token']?.[0] ?? '';
  if (!expectedToken || providedToken !== expectedToken) {
    return {
      statusCode: 403,
      headers: { 'Content-Type': ['application/json'] },
      body: JSON.stringify({ ok: false, error: 'Missing or invalid seed token' }),
    };
  }

  const count = 200;
  const now = Date.now();
  let inserted = 0;

  for (let i = 0; i < count; i++) {
    // 75% links (indices 0..3), 25% files (indices 4..7)
    const tplIdx = i % 4 === 0 ? 4 + (i % 4) : i % 4;
    const tpl = TEMPLATES[tplIdx]!;
    const createdAt = new Date(now - ((i * 50) % (7 * 24 * 60)) * 60 * 1000).toISOString();
    const containerKey = `${tpl.projectPrefix}-${100 + (i % 90)}`;
    const location = tpl.kind === 'file' ? `attachment:demo-${i}` : `comment:demo-${i}`;
    const assetId = sha256Hex(`demo:${i}:${tpl.displayValue}`);
    const targetId = DEMO_TARGETS[i % DEMO_TARGETS.length] ?? 'demo-amaka-finance';

    const finding: Finding = {
      asset_id: assetId,
      agent: tpl.kind === 'file' ? 'file_inspector' : 'link_inspector',
      signal: tpl.signal,
      weight: tpl.weight,
      floor: tpl.floor,
      evidence: { seeded: true },
      plain_english: tpl.plainEnglish,
    };

    const res = await insertThreatAndFindings(
      {
        createdAt,
        product: tpl.product,
        containerKey,
        location,
        targetId,
        authorId: `external-demo-${i % 15}`,
        authorExternal: true,
        kind: tpl.kind,
        displayValue: tpl.displayValue,
        assetId,
        score: tpl.score,
        severity: tpl.severity,
        attackType: tpl.attackType,
        status: tpl.severity === 'critical' || tpl.severity === 'high' ? 'quarantined' : 'warned',
        checkMs: 380 + (i % 7) * 95,
        secIssueKey: tpl.severity === 'critical' ? `SEC-${200 + i}` : null,
        isDemo: true,
      },
      [finding],
    );
    if (res.created) {
      inserted += 1;
    }
  }

  return {
    statusCode: 200,
    headers: { 'Content-Type': ['application/json'] },
    body: JSON.stringify({ ok: true, inserted, totalRequested: count }),
  };
}
