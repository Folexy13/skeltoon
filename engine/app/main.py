from __future__ import annotations

import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, Header

from app.config import load_config
from app.graphs.impact_graph import impact_graph
from app.graphs.scan_graph import scan_graph
from app.llm import forge_llm
from app.logging import log_step
from app.models import Impact, ImpactRequest, ScanRequest, ScanResponse


@asynccontextmanager
async def lifespan(_app: FastAPI):
    models = await forge_llm.discover_models()
    if models:
        log_step(
            scan_id="startup",
            step="llm_discover",
            ms=0,
            product="system",
            asset_kind="none",
            extra={"modelsCount": len(models)},
        )
    yield


app = FastAPI(title="Skeltoon Engine", version="0.2.0", lifespan=lifespan)


@app.get("/health")
async def health() -> dict[str, object]:
    cfg = load_config()
    return {
        "ok": True,
        "env": {
            "egressProxy": bool(cfg.egress_proxy_url),
            "vtApiKey": bool(cfg.vt_api_key),
            "gsbApiKey": bool(cfg.gsb_api_key),
            "urlscanApiKey": bool(cfg.urlscan_api_key),
        },
    }


@app.post("/scan", response_model=ScanResponse)
async def scan(request: ScanRequest) -> ScanResponse:
    started = time.perf_counter()
    # Auto-downgrade to heuristics_only if no intel keys exist and full mode was requested (keeps RDAP/DoH optional).
    result = await scan_graph.ainvoke(
        {
            "request": request,
            "cached": {},
            "findings": [],
            "pending_asset_ids": [],
            "verdicts": [],
        }
    )
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    verdicts = result["verdicts"]
    top_sev = verdicts[0].severity if verdicts else "clean"
    kind = request.assets[0].kind if request.assets else "none"
    log_step(
        scan_id=request.scan_id,
        step="scan_complete",
        ms=duration_ms,
        severity=top_sev,
        product=request.context.product,
        asset_kind=kind,
        extra={"assetCount": len(request.assets), "mode": request.mode},
    )
    return ScanResponse(
        scan_id=request.scan_id,
        verdicts=verdicts,
        duration_ms=duration_ms,
    )


@app.post("/impact", response_model=Impact)
async def impact(
    request: ImpactRequest,
    forge_proxy_authorization: str | None = Header(default=None),
) -> Impact:
    started = time.perf_counter()
    result = await impact_graph.ainvoke(
        {
            "request": request,
            "proxy_auth": forge_proxy_authorization or "",
        }
    )
    duration_ms = max(1, int((time.perf_counter() - started) * 1000))
    log_step(
        scan_id=request.threat.id,
        step="impact_complete",
        ms=duration_ms,
        severity=request.threat.severity,
        product=request.threat.product,
        asset_kind=request.threat.kind,
    )
    return result["impact"]
