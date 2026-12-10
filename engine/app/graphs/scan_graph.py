from __future__ import annotations

import operator
from typing import Annotated, TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Send

from app.agents.file_inspector import inspect_file
from app.agents.link_inspector import inspect_link
from app.agents.scorer import score_all
from app.agents.triage import triage_assets
from app.cache import verdict_cache
from app.models import Asset, AssetVerdict, Context, Finding, ScanMode, ScanRequest


class ScanState(TypedDict):
    request: ScanRequest
    cached: dict[str, AssetVerdict]
    findings: Annotated[list[Finding], operator.add]
    pending_asset_ids: Annotated[list[str], operator.add]
    verdicts: list[AssetVerdict]


class InspectorPayload(TypedDict):
    asset: Asset
    context: Context
    mode: ScanMode


def triage_node(state: ScanState) -> dict:
    req = state["request"]
    cached = triage_assets(req.assets, req.context)
    return {"cached": cached}


def route_after_triage(state: ScanState):
    req = state["request"]
    cached = state["cached"]
    sends: list[Send] = []
    for asset in req.assets:
        if asset.id in cached:
            continue
        node = "link_inspector" if asset.kind == "link" else "file_inspector"
        sends.append(
            Send(
                node,
                {
                    "asset": asset,
                    "context": req.context,
                    "mode": req.mode,
                },
            )
        )
    return sends or ["scorer"]


async def link_inspector_node(payload: InspectorPayload) -> dict:
    findings, pending = await inspect_link(payload["asset"], payload["context"], payload["mode"])
    return {
        "findings": findings,
        "pending_asset_ids": [payload["asset"].id] if pending else [],
    }


async def file_inspector_node(payload: InspectorPayload) -> dict:
    findings, pending = await inspect_file(payload["asset"], payload["context"], payload["mode"])
    return {
        "findings": findings,
        "pending_asset_ids": [payload["asset"].id] if pending else [],
    }


def scorer_node(state: ScanState) -> dict:
    pending_ids = set(state.get("pending_asset_ids", []))
    verdicts = score_all(
        state["request"],
        state.get("findings", []),
        state.get("cached", {}),
        pending_asset_ids=pending_ids,
    )
    for verdict in verdicts:
        ttl = 300 if verdict.intel_pending else 86400
        verdict_cache.set(verdict.asset_id, verdict, ttl=ttl)
    return {"verdicts": verdicts}


def build_scan_graph():
    graph = StateGraph(ScanState)
    graph.add_node("triage", triage_node)
    graph.add_node("link_inspector", link_inspector_node)
    graph.add_node("file_inspector", file_inspector_node)
    graph.add_node("scorer", scorer_node)

    graph.add_edge(START, "triage")
    graph.add_conditional_edges(
        "triage",
        route_after_triage,
        ["link_inspector", "file_inspector", "scorer"],
    )
    graph.add_edge("link_inspector", "scorer")
    graph.add_edge("file_inspector", "scorer")
    graph.add_edge("scorer", END)
    return graph.compile()


scan_graph = build_scan_graph()
