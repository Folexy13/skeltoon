from __future__ import annotations

import logging
from typing import Any

import httpx

from app.config import EngineConfig, load_config

logger = logging.getLogger("skeltoon.llm")

DEFAULT_FAST_MODEL = "claude-3-5-haiku-latest"
DEFAULT_STRONG_MODEL = "claude-3-5-sonnet-latest"

_discovered_models: list[str] = []


async def discover_models(
    proxy_auth: str = "",
    config: EngineConfig | None = None,
) -> list[str]:
    """Query GET /forge/llm to discover available Claude models at startup or on first call."""
    cfg = config or load_config()
    if not cfg.egress_proxy_url:
        return []
    headers: dict[str, str] = {}
    if proxy_auth:
        headers["forge-proxy-authorization"] = proxy_auth
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.get(f"{cfg.egress_proxy_url}/forge/llm", headers=headers)
            resp.raise_for_status()
            payload = resp.json()
            models: list[str] = []
            raw_list = payload.get("models") if isinstance(payload, dict) else payload
            if isinstance(raw_list, list):
                for item in raw_list:
                    if isinstance(item, str):
                        models.append(item)
                    elif isinstance(item, dict) and isinstance(item.get("id"), str):
                        models.append(item["id"])
            if models:
                _discovered_models.clear()
                _discovered_models.extend(models)
            return models
    except (httpx.HTTPError, ValueError) as exc:
        logger.warning("forge_llm_discover_failed error=%s", exc)
        return []


def select_model(tier: str = "strong") -> str:
    if _discovered_models:
        keyword = "haiku" if tier == "fast" else "sonnet"
        for m in _discovered_models:
            if keyword in m.lower():
                return m
        return _discovered_models[0]
    return DEFAULT_FAST_MODEL if tier == "fast" else DEFAULT_STRONG_MODEL


def extract_text_from_response(payload: dict[str, Any]) -> str:
    # Anthropic / Forge Claude format: {"content": [{"type": "text", "text": "..."}]}
    content = payload.get("content")
    if isinstance(content, list):
        parts = [
            block.get("text", "")
            for block in content
            if isinstance(block, dict) and isinstance(block.get("text"), str)
        ]
        if parts:
            return "\n".join(parts).strip()
    if isinstance(content, str):
        return content.strip()
    # OpenAI-compatible chat completions format
    choices = payload.get("choices")
    if isinstance(choices, list) and choices:
        msg = choices[0].get("message", {}) if isinstance(choices[0], dict) else {}
        if isinstance(msg.get("content"), str):
            return msg["content"].strip()
    return ""


async def chat(
    model: str,
    messages: list[dict[str, str]],
    proxy_auth: str,
    config: EngineConfig | None = None,
    **opts: Any,
) -> dict[str, Any]:
    cfg = config or load_config()
    if not cfg.egress_proxy_url:
        raise RuntimeError("FORGE_EGRESS_PROXY_URL is not configured")
    headers = {"Content-Type": "application/json"}
    if proxy_auth:
        headers["forge-proxy-authorization"] = proxy_auth
    async with httpx.AsyncClient(timeout=20.0) as client:
        resp = await client.post(
            f"{cfg.egress_proxy_url}/forge/llm/{model}",
            headers=headers,
            json={"messages": messages, **opts},
        )
        resp.raise_for_status()
        return resp.json()
