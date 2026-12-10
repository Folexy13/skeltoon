from __future__ import annotations

from typing import TypedDict

from langgraph.graph import END, START, StateGraph

from app.agents.impact_analyst import (
    build_draft_messages,
    build_fallback_impact,
    build_repair_messages,
    validate_impact_json,
)
from app.llm import forge_llm
from app.models import Impact, ImpactRequest


class ImpactState(TypedDict, total=False):
    request: ImpactRequest
    proxy_auth: str
    raw_output: str
    validation_error: str | None
    repaired: bool
    impact: Impact | None


def gather_context_node(state: ImpactState) -> dict:
    return {"repaired": False, "validation_error": None, "impact": None}


async def draft_story_node(state: ImpactState) -> dict:
    req = state["request"]
    proxy_auth = state.get("proxy_auth", "")
    messages = build_draft_messages(req)
    try:
        model = forge_llm.select_model("fast")
        resp = await forge_llm.chat(
            model=model,
            messages=messages,
            proxy_auth=proxy_auth,
            max_tokens=600,
        )
        text = forge_llm.extract_text_from_response(resp)
        return {"raw_output": text}
    except Exception as exc:
        return {"raw_output": "", "validation_error": f"llm_error: {exc}"}


def validate_node(state: ImpactState) -> dict:
    raw = state.get("raw_output", "")
    if not raw:
        return {"impact": None, "validation_error": state.get("validation_error") or "empty_output"}
    impact, err = validate_impact_json(raw, state["request"].context)
    return {"impact": impact, "validation_error": err}


def route_after_validate(state: ImpactState) -> str:
    if state.get("impact") is not None:
        return END
    err = state.get("validation_error") or ""
    if err.startswith("llm_error:"):
        return "fallback_template"
    if not state.get("repaired", False):
        return "repair"
    return "fallback_template"


async def repair_node(state: ImpactState) -> dict:
    req = state["request"]
    proxy_auth = state.get("proxy_auth", "")
    messages = build_repair_messages(
        req,
        state.get("raw_output", ""),
        state.get("validation_error") or "invalid_json",
    )
    try:
        model = forge_llm.select_model("fast")
        resp = await forge_llm.chat(
            model=model,
            messages=messages,
            proxy_auth=proxy_auth,
            max_tokens=600,
        )
        text = forge_llm.extract_text_from_response(resp)
        return {"raw_output": text, "repaired": True}
    except Exception as exc:
        return {"raw_output": "", "repaired": True, "validation_error": f"llm_error: {exc}"}


def fallback_template_node(state: ImpactState) -> dict:
    return {"impact": build_fallback_impact(state["request"]), "validation_error": None}


def build_impact_graph():
    graph = StateGraph(ImpactState)
    graph.add_node("gather_context", gather_context_node)
    graph.add_node("draft_story", draft_story_node)
    graph.add_node("validate", validate_node)
    graph.add_node("repair", repair_node)
    graph.add_node("fallback_template", fallback_template_node)

    graph.add_edge(START, "gather_context")
    graph.add_edge("gather_context", "draft_story")
    graph.add_edge("draft_story", "validate")
    graph.add_conditional_edges(
        "validate",
        route_after_validate,
        {"repair": "repair", "fallback_template": "fallback_template", END: END},
    )
    graph.add_edge("repair", "validate")
    graph.add_edge("fallback_template", END)
    return graph.compile()


impact_graph = build_impact_graph()
