from __future__ import annotations

import asyncio
import time

import pytest

from app import config as app_config
from app.cache import verdict_cache
from app.graphs.scan_graph import scan_graph
from app.intel import doh, rdap, safebrowsing, urlscan, virustotal
from app.models import Asset, Context, ScanRequest


@pytest.mark.asyncio
async def test_scan_graph_slow_intel_respects_deadline(monkeypatch):
    verdict_cache.clear()

    async def slow_vt(*_a, **_kw):
        await asyncio.sleep(5.0)
        return virustotal.VirusTotalResult()

    async def slow_gsb(*_a, **_kw):
        await asyncio.sleep(5.0)
        return safebrowsing.SafeBrowsingResult()

    async def slow_us(*_a, **_kw):
        await asyncio.sleep(5.0)
        return urlscan.UrlScanResult()

    async def slow_rdap(*_a, **_kw):
        await asyncio.sleep(5.0)
        return rdap.RdapResult(domain="acme-hr-portal.xyz", registered_at=None, age_days=None)

    async def slow_doh(*_a, **_kw):
        await asyncio.sleep(5.0)
        return doh.DohResult(domain="acme-hr-portal.xyz")

    monkeypatch.setattr(virustotal, "lookup_url", slow_vt)
    monkeypatch.setattr(safebrowsing, "lookup_url", slow_gsb)
    monkeypatch.setattr(urlscan, "lookup_domain", slow_us)
    monkeypatch.setattr(rdap, "lookup_domain_age", slow_rdap)
    monkeypatch.setattr(doh, "check_nxdomain", slow_doh)
    monkeypatch.setattr(
        app_config, "load_config", lambda: app_config.EngineConfig(intel_deadline_s=0.2)
    )

    req = ScanRequest(
        scan_id="scan-slow",
        mode="full",
        context=Context(
            product="jsm",
            container_key="PAY-214",
            location="comment:10042",
            author_account_id="ext-1",
            author_is_external=True,
        ),
        assets=[Asset(id="a-slow", kind="link", value="https://acme-hr-portal.xyz/benefits")],
    )
    started = time.perf_counter()
    res = await scan_graph.ainvoke(
        {"request": req, "cached": {}, "findings": [], "pending_asset_ids": [], "verdicts": []}
    )
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert elapsed_ms < 1000
    verdict = res["verdicts"][0]
    assert verdict.intel_pending is True
    assert verdict.severity == "critical"
    assert any(f.evidence.get("intel") == "pending" for f in verdict.findings)
