from __future__ import annotations

from dataclasses import dataclass
from datetime import UTC, datetime

import httpx

from app.cache import rdap_cache
from app.config import EngineConfig


@dataclass(frozen=True)
class RdapResult:
    domain: str
    registered_at: datetime | None
    age_days: int | None
    status: str = "ok"  # ok | unavailable | pending


def parse_registration_date(payload: dict) -> datetime | None:
    events = payload.get("events")
    if not isinstance(events, list):
        return None
    for event in events:
        if not isinstance(event, dict):
            continue
        if str(event.get("eventAction", "")).lower() != "registration":
            continue
        raw_date = event.get("eventDate")
        if not isinstance(raw_date, str) or not raw_date:
            continue
        normalized = raw_date.replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(normalized)
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=UTC)
        except ValueError:
            continue
    return None


async def lookup_domain_age(
    domain: str,
    config: EngineConfig,
    client: httpx.AsyncClient | None = None,
) -> RdapResult:
    domain_clean = domain.strip().lower()
    if not domain_clean or "." not in domain_clean:
        return RdapResult(
            domain=domain_clean, registered_at=None, age_days=None, status="unavailable"
        )

    cached = rdap_cache.get(domain_clean)
    if cached is not None:
        return cached

    url = f"https://rdap.org/domain/{domain_clean}"
    proxy = config.egress_proxy_url or None
    owns_client = client is None
    http = client or httpx.AsyncClient(
        timeout=config.intel_deadline_s, proxy=proxy, follow_redirects=True
    )
    try:
        resp = await http.get(url, headers={"Accept": "application/rdap+json"})
        if resp.status_code != 200:
            res = RdapResult(
                domain=domain_clean, registered_at=None, age_days=None, status="unavailable"
            )
            rdap_cache.set(domain_clean, res, ttl=3600)
            return res
        reg_dt = parse_registration_date(resp.json())
        if reg_dt is None:
            res = RdapResult(
                domain=domain_clean, registered_at=None, age_days=None, status="unavailable"
            )
        else:
            age_days = max(0, (datetime.now(UTC) - reg_dt.astimezone(UTC)).days)
            res = RdapResult(
                domain=domain_clean, registered_at=reg_dt, age_days=age_days, status="ok"
            )
        rdap_cache.set(domain_clean, res, ttl=21600)
        return res
    except (httpx.HTTPError, ValueError):
        return RdapResult(
            domain=domain_clean, registered_at=None, age_days=None, status="unavailable"
        )
    finally:
        if owns_client:
            await http.aclose()
