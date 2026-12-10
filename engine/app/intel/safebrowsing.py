from __future__ import annotations

from dataclasses import dataclass

import httpx

from app.cache import intel_cache
from app.config import EngineConfig


@dataclass(frozen=True)
class SafeBrowsingResult:
    flagged: bool = False
    threat_types: tuple[str, ...] = ()
    status: str = "ok"  # ok | unconfigured | unavailable


async def lookup_url(
    url: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> SafeBrowsingResult:
    if not config.gsb_api_key:
        return SafeBrowsingResult(status="unconfigured")

    cache_key = f"gsb:{url}"
    cached = intel_cache.get(cache_key)
    if cached is not None:
        return cached

    endpoint = f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={config.gsb_api_key}"
    payload = {
        "client": {"clientId": "skeltoon", "clientVersion": "0.1.0"},
        "threatInfo": {
            "threatTypes": [
                "MALWARE",
                "SOCIAL_ENGINEERING",
                "UNWANTED_SOFTWARE",
                "POTENTIALLY_HARMFUL_APPLICATION",
            ],
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(timeout=config.intel_deadline_s, proxy=proxy)
    try:
        resp = await http.post(endpoint, json=payload)
        if resp.status_code != 200:
            return SafeBrowsingResult(status="unavailable")
        data = resp.json()
        matches = data.get("matches", [])
        if isinstance(matches, list) and matches:
            types = tuple(
                sorted(
                    {str(m.get("threatType", "UNKNOWN")) for m in matches if isinstance(m, dict)}
                )
            )
            res = SafeBrowsingResult(flagged=True, threat_types=types, status="ok")
        else:
            res = SafeBrowsingResult(flagged=False, threat_types=(), status="ok")
        intel_cache.set(cache_key, res, ttl=21600)
        return res
    except (httpx.HTTPError, ValueError):
        return SafeBrowsingResult(status="unavailable")
    finally:
        if owns_client:
            await http.aclose()
