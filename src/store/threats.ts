import sql from '@forge/sql';
import { ensureSchema } from './migrations';
import type {
  AssetKind,
  AttackType,
  DashboardPayload,
  Finding,
  FloorLevel,
  Impact,
  Product,
  Settings,
  Severity,
  ThreatDetail,
  ThreatRow,
  ThreatStatus,
  TimeRange,
} from '../shared/types';

interface SqlThreatRecord {
  seq: number;
  created_at: string;
  product: Product;
  container_key: string;
  location: string;
  target_id: string | null;
  author_id: string | null;
  author_external: number | boolean;
  kind: AssetKind;
  display_value: string;
  asset_id: string;
  score: number | string;
  severity: Severity;
  attack_type: AttackType | null;
  status: ThreatStatus;
  check_ms: number | null;
  sec_issue_key: string | null;
  impact_json: string | null;
  is_demo: number | boolean;
  decided_by: string | null;
  decided_at: string | null;
}

interface SqlFindingRecord {
  threat_seq: number;
  agent: 'link_inspector' | 'file_inspector';
  signal: string;
  weight: number;
  floor: FloorLevel | null;
  plain_english: string;
  evidence_json: string | null;
}

export function formatThreatId(seq: number): string {
  return `TH-${seq}`;
}

export function parseThreatSeq(idOrSeq: string | number): number | null {
  if (typeof idOrSeq === 'number' && Number.isInteger(idOrSeq) && idOrSeq > 0) {
    return idOrSeq;
  }
  const m = /^(?:TH-)?(\d+)$/i.exec(String(idOrSeq).trim());
  if (!m?.[1]) {
    return null;
  }
  const n = Number(m[1]);
  return Number.isInteger(n) && n > 0 ? n : null;
}

function toThreatRow(row: SqlThreatRecord): ThreatRow {
  const seq = Number(row.seq);
  return {
    seq,
    id: formatThreatId(seq),
    createdAt: new Date(row.created_at).toISOString(),
    product: row.product,
    containerKey: row.container_key,
    location: row.location,
    targetId: row.target_id,
    authorId: row.author_id,
    authorExternal: Boolean(row.author_external),
    kind: row.kind,
    displayValue: row.display_value,
    assetId: row.asset_id,
    score: Number(row.score),
    severity: row.severity,
    attackType: row.attack_type ?? 'other',
    status: row.status,
    checkMs: row.check_ms === null ? null : Number(row.check_ms),
    secIssueKey: row.sec_issue_key,
    isDemo: Boolean(row.is_demo),
    decidedBy: row.decided_by,
    decidedAt: row.decided_at ? new Date(row.decided_at).toISOString() : null,
  };
}

function toSqlDatetime(iso: string): string {
  return iso.replace('T', ' ').replace('Z', '').slice(0, 23);
}

function rangeStartSql(range: TimeRange): string {
  const hours = range === '24h' ? 24 : range === '30d' ? 24 * 30 : 24 * 7;
  return toSqlDatetime(new Date(Date.now() - hours * 3600 * 1000).toISOString());
}

export async function findExistingThreatSeq(
  containerKey: string,
  location: string,
  assetId: string,
): Promise<number | null> {
  await ensureSchema();
  const res = await sql
    .prepare<{ seq: number }>(
      'SELECT seq FROM threats WHERE container_key = ? AND location = ? AND asset_id = ? LIMIT 1',
    )
    .bindParams(containerKey, location, assetId)
    .execute();
  return res.rows[0] ? Number(res.rows[0].seq) : null;
}

export interface InsertThreatInput {
  createdAt: string;
  product: Product;
  containerKey: string;
  location: string;
  targetId: string | null;
  authorId: string | null;
  authorExternal: boolean;
  kind: AssetKind;
  displayValue: string;
  assetId: string;
  score: number;
  severity: Severity;
  attackType: AttackType;
  status: ThreatStatus;
  checkMs: number | null;
  secIssueKey: string | null;
  isDemo?: boolean;
  impact?: Impact | null;
}

export async function insertThreatAndFindings(
  input: InsertThreatInput,
  findings: Finding[],
): Promise<{ seq: number; created: boolean }> {
  await ensureSchema();
  const existing = await findExistingThreatSeq(input.containerKey, input.location, input.assetId);
  if (existing !== null) {
    return { seq: existing, created: false };
  }

  await sql
    .prepare(
      `INSERT INTO threats (
        created_at, product, container_key, location, target_id,
        author_id, author_external, kind, display_value, asset_id,
        score, severity, attack_type, status, check_ms, sec_issue_key,
        impact_json, is_demo
      ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bindParams(
      toSqlDatetime(input.createdAt),
      input.product,
      input.containerKey,
      input.location,
      input.targetId,
      input.authorId,
      input.authorExternal ? 1 : 0,
      input.kind,
      input.displayValue,
      input.assetId,
      input.score,
      input.severity,
      input.attackType,
      input.status,
      input.checkMs,
      input.secIssueKey,
      input.impact ? JSON.stringify(input.impact) : null,
      input.isDemo ? 1 : 0,
    )
    .execute();

  const seq = await findExistingThreatSeq(input.containerKey, input.location, input.assetId);
  if (seq === null) {
    throw new Error('Failed to retrieve AUTO_INCREMENT seq after threat insert');
  }

  for (const f of findings) {
    await sql
      .prepare(
        `INSERT INTO findings (threat_seq, agent, signal, weight, floor, plain_english, evidence_json)
         VALUES (?, ?, ?, ?, ?, ?, ?)`,
      )
      .bindParams(
        seq,
        f.agent,
        f.signal,
        f.weight,
        f.floor ?? null,
        f.plain_english.slice(0, 280),
        JSON.stringify(f.evidence ?? {}),
      )
      .execute();
  }

  return { seq, created: true };
}

export async function updateThreatCheckMs(threatSeq: number, checkMs: number): Promise<void> {
  await ensureSchema();
  await sql
    .prepare('UPDATE threats SET check_ms = ? WHERE seq = ?')
    .bindParams(checkMs, threatSeq)
    .execute();
}

export async function updateThreatImpact(threatSeq: number, impact: Impact): Promise<void> {
  await ensureSchema();
  await sql
    .prepare('UPDATE threats SET impact_json = ? WHERE seq = ?')
    .bindParams(JSON.stringify(impact), threatSeq)
    .execute();
}

export async function updateThreatSecIssue(threatSeq: number, secIssueKey: string): Promise<void> {
  await ensureSchema();
  await sql
    .prepare('UPDATE threats SET sec_issue_key = ? WHERE seq = ?')
    .bindParams(secIssueKey, threatSeq)
    .execute();
}

export async function updateThreatDecision(
  threatSeq: number,
  status: ThreatStatus,
  decidedBy: string,
): Promise<void> {
  await ensureSchema();
  await sql
    .prepare('UPDATE threats SET status = ?, decided_by = ?, decided_at = ? WHERE seq = ?')
    .bindParams(status, decidedBy, toSqlDatetime(new Date().toISOString()), threatSeq)
    .execute();
}

export async function getThreatById(
  idOrSeq: string | number,
  canDecide = false,
): Promise<ThreatDetail | null> {
  await ensureSchema();
  const seq = parseThreatSeq(idOrSeq);
  if (seq === null) {
    return null;
  }

  const res = await sql
    .prepare<SqlThreatRecord>('SELECT * FROM threats WHERE seq = ? LIMIT 1')
    .bindParams(seq)
    .execute();
  const row = res.rows[0];
  if (!row) {
    return null;
  }

  const findingsRes = await sql
    .prepare<SqlFindingRecord>('SELECT * FROM findings WHERE threat_seq = ?')
    .bindParams(seq)
    .execute();

  const findings: Finding[] = findingsRes.rows.map((f) => ({
    asset_id: row.asset_id,
    agent: f.agent,
    signal: f.signal,
    weight: Number(f.weight),
    floor: f.floor,
    plain_english: f.plain_english,
    evidence: f.evidence_json ? (JSON.parse(f.evidence_json) as Record<string, unknown>) : {},
  }));

  let impact: Impact | null = null;
  if (row.impact_json) {
    try {
      impact = JSON.parse(row.impact_json) as Impact;
    } catch {
      impact = null;
    }
  }

  return {
    ...toThreatRow(row),
    findings,
    impact,
    canDecide,
  };
}

export async function getThreatsByContainer(containerKey: string): Promise<ThreatRow[]> {
  await ensureSchema();
  const res = await sql
    .prepare<SqlThreatRecord>(
      'SELECT * FROM threats WHERE container_key = ? ORDER BY created_at DESC LIMIT 25',
    )
    .bindParams(containerKey)
    .execute();
  return res.rows.map(toThreatRow);
}

export async function getDashboardData(
  range: TimeRange,
  settings: Settings,
): Promise<DashboardPayload> {
  await ensureSchema();
  const since = rangeStartSql(range);
  const demoFilter = settings.demoMode ? '' : ' AND is_demo = FALSE';

  const feedRes = await sql
    .prepare<SqlThreatRecord>(
      `SELECT * FROM threats WHERE created_at >= ?${demoFilter} ORDER BY created_at DESC LIMIT 50`,
    )
    .bindParams(since)
    .execute();

  const rows = feedRes.rows.map(toThreatRow);
  const stoppedRows = rows.filter((r) => r.status !== 'released');

  const links = stoppedRows.filter((r) => r.kind === 'link').length;
  const files = stoppedRows.filter((r) => r.kind === 'file').length;
  const critical = stoppedRows.filter((r) => r.severity === 'critical').length;
  const needsReview = stoppedRows.filter(
    (r) => !r.decidedBy && (r.severity === 'critical' || r.severity === 'high'),
  ).length;

  const targetCounts = new Map<string, number>();
  let totalMs = 0;
  let msCount = 0;
  const sevCounts: Record<Severity, number> = {
    critical: 0,
    high: 0,
    medium: 0,
    low: 0,
    clean: 0,
  };

  for (const r of stoppedRows) {
    sevCounts[r.severity] = (sevCounts[r.severity] ?? 0) + 1;
    if (r.targetId) {
      targetCounts.set(r.targetId, (targetCounts.get(r.targetId) ?? 0) + 1);
    }
    if (r.checkMs !== null) {
      totalMs += r.checkMs;
      msCount += 1;
    }
  }

  const topTargets = [...targetCounts.entries()]
    .sort((a, b) => b[1] - a[1])
    .slice(0, 6)
    .map(([accountId, attempts]) => ({
      accountId,
      name: accountId,
      attempts,
    }));

  const sources: DashboardPayload['sources'] = [
    { key: 'jira', name: 'Jira issues & comments', status: settings.sources.jira ? 'live' : 'off' },
    { key: 'jsm', name: 'Jira Service Management', status: settings.sources.jsm ? 'live' : 'off' },
    {
      key: 'confluence',
      name: 'Confluence pages & comments',
      status: settings.sources.confluence ? 'live' : 'off',
    },
    { key: 'email', name: 'Email (M365 & Google Workspace)', status: 'soon' },
    { key: 'browser', name: 'Browser extension (pre-click)', status: 'soon' },
    { key: 'device', name: 'Device app (downloads, USB, Wi-Fi)', status: 'soon' },
  ];

  return {
    kpis: {
      stopped: stoppedRows.length,
      links,
      files,
      critical,
      needsReview,
      staffTargeted: targetCounts.size,
      avgCheckMs: msCount > 0 ? Math.round(totalMs / msCount) : 0,
    },
    feed: rows,
    severity: (['critical', 'high', 'medium', 'low'] as Severity[]).map((level) => ({
      level,
      count: sevCounts[level],
    })),
    topTargets,
    sources,
    demoMode: settings.demoMode,
  };
}
