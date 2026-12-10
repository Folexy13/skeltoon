from __future__ import annotations

from urllib.parse import urlparse

import tldextract

from app.cache import verdict_cache
from app.config import DEFAULT_PROTECTED_BRANDS
from app.models import Asset, AssetVerdict, Context

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)


def extract_host_and_reg_domain(url: str) -> tuple[str, str]:
    parsed = urlparse(url if "://" in url else f"https://{url}")
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return "", ""
    ext = _EXTRACTOR(host)
    if ext.domain and ext.suffix:
        return host, f"{ext.domain}.{ext.suffix}".lower()
    # Reserved TLDs like .test are absent from PSL; fall back to last two labels.
    parts = host.split(".")
    if len(parts) >= 2:
        return host, f"{parts[-2]}.{parts[-1]}"
    return host, host


def is_domain_or_subdomain(host: str, allowed_domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    d = allowed_domain.strip().lower().rstrip(".")
    if not h or not d:
        return False
    return h == d or h.endswith(f".{d}")


def is_allowlisted(asset: Asset, context: Context) -> bool:
    if asset.kind == "link":
        lower = asset.value.strip().lower()
        if lower.startswith(("javascript:", "data:", "vbscript:")):
            return False
        host, _ = extract_host_and_reg_domain(asset.value)
        if not host:
            return False
        brands = context.protected_brands or list(DEFAULT_PROTECTED_BRANDS)
        brand_domains = [d for b in brands for d in b.domains]
        all_allowed = list(context.allowlisted_domains) + brand_domains
        return any(is_domain_or_subdomain(host, d) for d in all_allowed)

    if asset.sha256:
        allowed_hashes = {h.strip().lower() for h in context.allowlisted_hashes if h.strip()}
        return asset.sha256.strip().lower() in allowed_hashes
    return False


def triage_assets(assets: list[Asset], context: Context) -> dict[str, AssetVerdict]:
    cached: dict[str, AssetVerdict] = {}
    for asset in assets:
        if is_allowlisted(asset, context):
            cached[asset.id] = AssetVerdict(
                asset_id=asset.id,
                score=0.0,
                severity="clean",
                attack_type="other",
                findings=[],
                intel_pending=False,
            )
            continue
        hit = verdict_cache.get(asset.id)
        if hit is not None:
            cached[asset.id] = hit
    return cached
