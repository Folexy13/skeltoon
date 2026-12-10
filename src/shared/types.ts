export type Severity = 'clean' | 'low' | 'medium' | 'high' | 'critical';
export type FloorLevel = 'medium' | 'high' | 'critical';
export type Product = 'jira' | 'jsm' | 'confluence';
export type AssetKind = 'link' | 'file';
export type ScanMode = 'full' | 'heuristics_only';
export type AgentName = 'link_inspector' | 'file_inspector';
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

export interface Asset {
  id: string;
  kind: AssetKind;
  value: string;
  mime?: string | null;
  size?: number | null;
  sha256?: string | null;
  head_b64?: string | null;
}

export interface ScanContext {
  product: Product;
  container_key: string;
  location: string;
  author_account_id: string;
  author_is_external: boolean;
  target_account_ids: string[];
  protected_brands: ProtectedBrand[];
  allowlisted_domains?: string[];
  allowlisted_hashes?: string[];
  suspicious_tlds?: string[];
}

export interface Finding {
  asset_id: string;
  agent: AgentName;
  signal: string;
  weight: number;
  floor?: FloorLevel | null;
  evidence: Record<string, unknown>;
  plain_english: string;
}

export interface AssetVerdict {
  asset_id: string;
  score: number;
  severity: Severity;
  attack_type: AttackType;
  findings: Finding[];
  intel_pending?: boolean;
}

export interface ScanRequest {
  scan_id: string;
  assets: Asset[];
  context: ScanContext;
  mode: ScanMode;
}

export interface ScanResponse {
  scan_id: string;
  verdicts: AssetVerdict[];
  duration_ms: number;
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

export interface ImpactTargetContext {
  target_name: string;
  target_role: string;
  groups: string[];
  projects: string[];
  spaces: string[];
  source_label: string;
}

export interface ImpactRequest {
  threat: {
    id: string;
    kind: AssetKind;
    display_value: string;
    severity: Severity;
    score: number;
    attack_type: AttackType;
    product: Product;
    container_key: string;
  };
  findings: Finding[];
  context: ImpactTargetContext;
}

export interface Settings {
  sources: {
    jira: boolean;
    jsm: boolean;
    confluence: boolean;
  };
  checks: {
    links: boolean;
    files: boolean;
  };
  rules: Record<Exclude<Severity, 'clean'>, RuleAction>;
  attachmentRules: Record<Exclude<Severity, 'clean'>, AttachmentRuleAction>;
  mode: ScanMode;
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

export const DEFAULT_PROTECTED_BRANDS: ProtectedBrand[] = [
  {
    name: 'Acme Logistics',
    tokens: ['acme', 'acmelogistics'],
    domains: ['acmelogistics.test'],
  },
  {
    name: 'Microsoft',
    tokens: ['microsoft', 'office365', 'outlook'],
    domains: ['microsoft.com', 'microsoftonline.com', 'office.com', 'live.com', 'sharepoint.com'],
  },
  {
    name: 'Atlassian',
    tokens: ['atlassian', 'jira', 'confluence'],
    domains: ['atlassian.com', 'atlassian.net'],
  },
  {
    name: 'Google',
    tokens: ['google', 'gmail'],
    domains: ['google.com', 'gmail.com'],
  },
  {
    name: 'DocuSign',
    tokens: ['docusign'],
    domains: ['docusign.com', 'docusign.net'],
  },
];

export const DEFAULT_SETTINGS: Settings = {
  sources: {
    jira: true,
    jsm: true,
    confluence: true,
  },
  checks: {
    links: true,
    files: true,
  },
  rules: {
    critical: 'block',
    high: 'block',
    medium: 'warn',
    low: 'log',
  },
  attachmentRules: {
    critical: 'remove',
    high: 'label_only',
    medium: 'log',
    low: 'log',
  },
  mode: 'full',
  demoMode: false,
  secProjectKey: 'SEC',
  headOfSecurityAccountId: '',
  securityGroup: 'skeltoon-security',
  protectedBrands: DEFAULT_PROTECTED_BRANDS,
  suspiciousTlds: ['zip', 'mov', 'xyz', 'top', 'click', 'country', 'gq', 'tk', 'ml', 'cf'],
  allowlistedDomains: ['atlassian.com', 'atlassian.net'],
  allowlistedHashes: [],
  confluenceReportSpaceKey: 'SEC',
};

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

export type ResolverResult<T> =
  | { ok: true; data: T }
  | { ok: false; error: { code: string; message: string } };

export type ImpactQueueMessage = {
  threatSeq: number;
  assetId: string;
};
