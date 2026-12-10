export type Severity = 'clean' | 'low' | 'medium' | 'high' | 'critical';
export type FloorLevel = 'medium' | 'high' | 'critical';
export type Product = 'jira' | 'jsm' | 'confluence';
export type AssetKind = 'link' | 'file';
export type AttackType =
  | 'credential_phishing'
  | 'known_malicious_link'
  | 'masquerading'
  | 'executable_attachment'
  | 'other';
export type RuleAction = 'block' | 'warn' | 'log';
export type AttachmentRuleAction = 'remove' | 'label_only' | 'log';
export type ThreatStatus = 'quarantined' | 'blocked' | 'warned' | 'logged' | 'released';
export type TimeRange = '24h' | '7d' | '30d';

export interface ProtectedBrand {
  name: string;
  tokens: string[];
  domains: string[];
}

export interface Finding {
  asset_id: string;
  agent: 'link_inspector' | 'file_inspector';
  signal: string;
  weight: number;
  floor?: FloorLevel | null;
  evidence: Record<string, unknown>;
  plain_english: string;
}

export interface ImpactStep {
  title: string;
  body: string;
}

export interface Impact {
  headline: string;
  attack_type: AttackType;
  if_clicked_steps: ImpactStep[];
  at_stake: string[];
  staff_message: string;
  confidence: number;
}

export interface ThreatRow {
  seq: number;
  id: string;
  createdAt: string;
  product: Product;
  containerKey: string;
  location: string;
  targetId: string | null;
  targetName?: string;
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
  isDemo: boolean;
  decidedBy: string | null;
  decidedAt: string | null;
}

export interface ExposureEvent {
  accountId: string;
  name: string;
  viewedAt: string;
}

export interface ThreatExposure {
  windowMs: number;
  exposedStaff: ExposureEvent[];
}

export interface ThreatDetail extends ThreatRow {
  findings: Finding[];
  impact: Impact | null;
  exposure?: ThreatExposure | null;
  canDecide: boolean;
}

export interface DashboardPayload {
  kpis: {
    stopped: number;
    links: number;
    files: number;
    critical: number;
    needsReview: number;
    staffTargeted: number;
    topTeam?: string;
    avgCheckMs: number;
  };
  feed: ThreatRow[];
  severity: { level: Severity; count: number }[];
  topTargets: { accountId: string; name: string; team?: string; attempts: number }[];
  sources: { key: string; name: string; status: 'live' | 'soon' | 'off' }[];
  demoMode: boolean;
}

export interface IssueSecurityPayload {
  status: 'clean' | 'quarantined';
  threats: ThreatRow[];
}

export interface Settings {
  sources: { jira: boolean; jsm: boolean; confluence: boolean };
  checks: { links: boolean; files: boolean };
  rules: Record<Exclude<Severity, 'clean'>, RuleAction>;
  attachmentRules: Record<Exclude<Severity, 'clean'>, AttachmentRuleAction>;
  mode: 'full' | 'heuristics_only';
  demoMode: boolean;
  secProjectKey: string;
  headOfSecurityAccountId: string;
  securityGroup: string;
  protectedBrands: ProtectedBrand[];
  suspiciousTlds: string[];
  allowlistedDomains: string[];
  allowlistedHashes: string[];
  confluenceReportSpaceKey: string;
}

export type ResolverResult<T> =
  | { ok: true; data: T }
  | { ok: false; error: { code: string; message: string } };
