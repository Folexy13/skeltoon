from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.cache import rdap_cache
from app.config import EngineConfig


@dataclass(frozen=True)
class DohResult:
    domain: str
    nxdomain: bool = False
    status: str = "ok"  # ok | unavailable


async def check_nxdomain(
    domain: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> DohResult:
    clean = domain.strip().lower().rstrip(".")
    if not clean:
        return DohResult(domain=clean, nxdomain=False, status="unavailable")

    # RFC 2606 / RFC 6761 reserved test TLDs never resolve on public DNS.
    if clean.endswith((".test", ".invalid", ".example")):
        return DohResult(domain=clean, nxdomain=True, status="ok")

    cache_key = f"doh:{clean}"
    cached = rdap_cache.get(cache_key)
    if cached is not None:
        return cached

    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=config.intel_deadline_s, proxy=proxy)
    try:
        resp = await http.get(
            "https://cloudflare-dns.com/dns-query",
            params={"name": clean, "type": "A"},
            headers={"Accept": "application/dns-json"},
        )
        if resp.status_code != 200:
            return DohResult(domain=clean, nxdomain=False, status="unavailable")
        data = resp.json()
        # DNS RCODE 3 = NXDOMAIN
        res = DohResult(domain=clean, nxdomain=int(data.get("Status", 0)) == 3, status="ok")
        rdap_cache.set(cache_key, res, ttl=3600)
        return res
    except (httpx.HTTPError, ValueError):
        return DohResult(domain=clean, nxdomain=False, status="unavailable")
    finally:
        if owns_client:
            await http.aclose()
