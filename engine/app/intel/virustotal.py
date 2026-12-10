from __future__ import annotations

import base64
from dataclasses import dataclass

import httpx

from app.cache import intel_cache
from app.config import EngineConfig
from app.intel.rate_limit import vt_bucket


@dataclass(frozen=True)
class VirusTotalResult:
    malicious: int = 0
    suspicious: int = 0
    total_engines: int = 0
    status: str = "ok"  # ok | rate_limited | unconfigured | unavailable | not_found

    @property
    def flagged(self) -> bool:
        return self.malicious >= 3 or (self.malicious >= 1 and self.suspicious >= 2)


def _vt_url_id(url: str) -> str:
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


def _parse_stats(payload: dict) -> VirusTotalResult:
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {})
    if not isinstance(stats, dict):
        return VirusTotalResult(status="unavailable")
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    total = sum(int(v) for v in stats.values() if isinstance(v, int))
    return VirusTotalResult(
        malicious=malicious,
        suspicious=suspicious,
        total_engines=total,
        status="ok",
    )


async def lookup_url(
    url: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> VirusTotalResult:
    if not config.vt_api_key:
        return VirusTotalResult(status="unconfigured")

    cache_key = f"vt:url:{_vt_url_id(url)}"
    cached = intel_cache.get(cache_key)
    if cached is not None:
        return cached

    if not vt_bucket.try_acquire():
        return VirusTotalResult(status="rate_limited")

    endpoint = f"https://www.virustotal.com/api/v3/urls/{_vt_url_id(url)}"
    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=config.intel_deadline_s, proxy=proxy)
    try:
        resp = await http.get(endpoint, headers={"x-apikey": config.vt_api_key})
        if resp.status_code == 404:
            res = VirusTotalResult(status="not_found")
            intel_cache.set(cache_key, res, ttl=3600)
            return res
        if resp.status_code == 429:
            return VirusTotalResult(status="rate_limited")
        if resp.status_code != 200:
            return VirusTotalResult(status="unavailable")
        res = _parse_stats(resp.json())
        intel_cache.set(cache_key, res, ttl=43200)
        return res
    except (httpx.HTTPError, ValueError):
        return VirusTotalResult(status="unavailable")
    finally:
        if owns_client:
            await http.aclose()


async def lookup_file_hash(
    sha256: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> VirusTotalResult:
    """Hash-only lookup on VirusTotal. Never uploads customer files."""
    if not config.vt_api_key:
        return VirusTotalResult(status="unconfigured")

    digest = sha256.strip().lower()
    if len(digest) != 64:
        return VirusTotalResult(status="unavailable")

    cache_key = f"vt:file:{digest}"
    cached = intel_cache.get(cache_key)
    if cached is not None:
        return cached

    if not vt_bucket.try_acquire():
        return VirusTotalResult(status="rate_limited")

    endpoint = f"https://www.virustotal.com/api/v3/files/{digest}"
    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=config.intel_deadline_s, proxy=proxy)
    try:
        resp = await http.get(endpoint, headers={"x-apikey": config.vt_api_key})
        if resp.status_code == 404:
            res = VirusTotalResult(status="not_found")
            intel_cache.set(cache_key, res, ttl=3600)
            return res
        if resp.status_code == 429:
            return VirusTotalResult(status="rate_limited")
        if resp.status_code != 200:
            return VirusTotalResult(status="unavailable")
        res = _parse_stats(resp.json())
        intel_cache.set(cache_key, res, ttl=43200)
        return res
    except (httpx.HTTPError, ValueError):
        return VirusTotalResult(status="unavailable")
    finally:
        if owns_client:
            await http.aclose()
