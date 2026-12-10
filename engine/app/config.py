from __future__ import annotations

import os
from dataclasses import dataclass, field

from app.models import ProtectedBrand

FLOOR_SCORE: dict[str, float] = {
    "critical": 9.0,
    "high": 7.0,
    "medium": 4.5,
}

DEFAULT_PROTECTED_BRANDS: tuple[ProtectedBrand, ...] = (
    ProtectedBrand(
        name="Acme Logistics",
        tokens=["acme", "acmelogistics"],
        domains=["acmelogistics.test"],
    ),
    ProtectedBrand(
        name="Microsoft",
        tokens=["microsoft", "office365", "outlook"],
        domains=[
            "microsoft.com",
            "microsoftonline.com",
            "office.com",
            "live.com",
            "sharepoint.com",
        ],
    ),
    ProtectedBrand(
        name="Atlassian",
        tokens=["atlassian", "jira", "confluence"],
        domains=["atlassian.com", "atlassian.net"],
    ),
    ProtectedBrand(
        name="Google",
        tokens=["google", "gmail"],
        domains=["google.com", "gmail.com"],
    ),
    ProtectedBrand(
        name="DocuSign",
        tokens=["docusign"],
        domains=["docusign.com", "docusign.net"],
    ),
)

DEFAULT_SUSPICIOUS_TLDS: tuple[str, ...] = (
    "zip",
    "mov",
    "xyz",
    "top",
    "click",
    "country",
    "gq",
    "tk",
    "ml",
    "cf",
)

URL_SHORTENERS: frozenset[str] = frozenset(
    {
        "bit.ly",
        "tinyurl.com",
        "t.co",
        "is.gd",
        "rb.gy",
        "cutt.ly",
        "ow.ly",
        "buff.ly",
        "rebrand.ly",
    }
)

CREDENTIAL_BAIT_TOKENS: tuple[str, ...] = (
    "login",
    "signin",
    "verify",
    "password",
    "sso",
    "mfa",
    "update-account",
    "invoice",
    "payment",
    "payroll",
    "benefits",
)


@dataclass(frozen=True)
class EngineConfig:
    server_port: int = field(default_factory=lambda: int(os.environ.get("SERVER_PORT", "8080")))
    egress_proxy_url: str = field(
        default_factory=lambda: os.environ.get("FORGE_EGRESS_PROXY_URL", "").rstrip("/")
    )
    vt_api_key: str = field(default_factory=lambda: os.environ.get("VT_API_KEY", ""))
    gsb_api_key: str = field(default_factory=lambda: os.environ.get("GSB_API_KEY", ""))
    urlscan_api_key: str = field(default_factory=lambda: os.environ.get("URLSCAN_API_KEY", ""))
    intel_deadline_s: float = 2.5
    shortener_timeout_s: float = 1.5
    shortener_max_redirects: int = 5
    vt_requests_per_minute: float = 4.0

    @property
    def has_intel_keys(self) -> bool:
        return bool(self.vt_api_key or self.gsb_api_key or self.urlscan_api_key)


def load_config() -> EngineConfig:
    return EngineConfig()
