from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["clean", "low", "medium", "high", "critical"]
FloorLevel = Literal["medium", "high", "critical"]
Product = Literal["jira", "jsm", "confluence"]
AssetKind = Literal["link", "file"]
ScanMode = Literal["full", "heuristics_only"]
AgentName = Literal["link_inspector", "file_inspector"]
AttackType = Literal[
    "credential_phishing",
    "known_malicious_link",
    "masquerading",
    "executable_attachment",
    "other",
]


class ProtectedBrand(BaseModel):
    name: str
    tokens: list[str] = Field(default_factory=list)
    domains: list[str] = Field(default_factory=list)


class Asset(BaseModel):
    id: str = Field(description="SHA-256 of normalized URL or file")
    kind: AssetKind
    value: str = Field(description="Normalized URL or filename")
    mime: str | None = None
    size: int | None = None
    sha256: str | None = None
    head_b64: str | None = Field(default=None, description="First 64 KB of file bytes, base64")


class Context(BaseModel):
    product: Product
    container_key: str
    location: str
    author_account_id: str
    author_is_external: bool = False
    target_account_ids: list[str] = Field(default_factory=list)
    protected_brands: list[ProtectedBrand] = Field(default_factory=list)
    allowlisted_domains: list[str] = Field(default_factory=list)
    allowlisted_hashes: list[str] = Field(default_factory=list)
    suspicious_tlds: list[str] = Field(default_factory=list)


class Finding(BaseModel):
    asset_id: str
    agent: AgentName
    signal: str
    weight: int = Field(ge=0, le=40)
    floor: FloorLevel | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)
    plain_english: str


class AssetVerdict(BaseModel):
    asset_id: str
    score: float = Field(ge=0.0, le=10.0)
    severity: Severity
    attack_type: AttackType = "other"
    findings: list[Finding] = Field(default_factory=list)
    intel_pending: bool = False


class ScanRequest(BaseModel):
    scan_id: str
    assets: list[Asset]
    context: Context
    mode: ScanMode = "full"


class ScanResponse(BaseModel):
    scan_id: str
    verdicts: list[AssetVerdict]
    duration_ms: int


class ImpactStep(BaseModel):
    title: str = Field(min_length=1, max_length=120)
    body: str = Field(min_length=1, max_length=260)


class Impact(BaseModel):
    headline: str = Field(min_length=1, max_length=160)
    attack_type: AttackType
    if_clicked_steps: list[ImpactStep] = Field(min_length=1, max_length=4)
    at_stake: list[str] = Field(default_factory=list, max_length=8)
    staff_message: str = Field(min_length=1, max_length=600)
    confidence: float = Field(ge=0.0, le=1.0)


class ImpactTargetContext(BaseModel):
    target_name: str = "Staff member"
    target_role: str = "staff"
    groups: list[str] = Field(default_factory=list)
    projects: list[str] = Field(default_factory=list)
    spaces: list[str] = Field(default_factory=list)
    source_label: str = "Jira"


class ImpactThreatInput(BaseModel):
    id: str
    kind: AssetKind
    display_value: str
    severity: Severity
    score: float
    attack_type: AttackType = "other"
    product: Product
    container_key: str


class ImpactRequest(BaseModel):
    threat: ImpactThreatInput
    findings: list[Finding]
    context: ImpactTargetContext
