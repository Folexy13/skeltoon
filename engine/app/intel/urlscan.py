from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.cache import intel_cache
from app.config import EngineConfig
from app.intel.rate_limit import urlscan_bucket


@dataclass(frozen=True)
class UrlScanResult:
    flagged: bool = False
    score: int = 0
    categories: tuple[str, ...] = ()
    status: str = "ok"  # ok | rate_limited | unconfigured | unavailable


async def lookup_domain(
    domain: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> UrlScanResult:
    if not config.urlscan_api_key:
        return UrlScanResult(status="unconfigured")

    clean_domain = domain.strip().lower()
    cache_key = f"urlscan:{clean_domain}"
    cached = intel_cache.get(cache_key)
    if cached is not None:
        return cached

    if not urlscan_bucket.try_acquire():
        return UrlScanResult(status="rate_limited")

    endpoint = "https://urlscan.io/api/v1/search/"
    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=config.intel_deadline_s, proxy=proxy)
    try:
        resp = await http.get(
            endpoint,
            params={"q": f"page.domain:{clean_domain}", "size": 5},
            headers={"API-Key": config.urlscan_api_key},
        )
        if resp.status_code == 429:
            return UrlScanResult(status="rate_limited")
        if resp.status_code != 200:
            return UrlScanResult(status="unavailable")
        results = resp.json().get("results", [])
        malicious = False
        max_score = 0
        categories: set[str] = set()
        if isinstance(results, list):
            for entry in results:
                verdicts = (
                    entry.get("verdicts", {}).get("overall", {}) if isinstance(entry, dict) else {}
                )
                if verdicts.get("malicious") is True:
                    malicious = True
                if isinstance(verdicts.get("score"), int):
                    max_score = max(max_score, verdicts["score"])
                for cat in verdicts.get("categories", []) or []:
                    categories.add(str(cat))
        res = UrlScanResult(
            flagged=malicious or max_score >= 50,
            score=max_score,
            categories=tuple(sorted(categories)),
            status="ok",
        )
        intel_cache.set(cache_key, res, ttl=21600)
        return res
    except (httpx.HTTPError, ValueError):
        return UrlScanResult(status="unavailable")
    finally:
        if owns_client:
            await http.aclose()
