from __future__ import annotations

import json
import re

from pydantic import ValidationError

from app.models import Impact, ImpactRequest, ImpactTargetContext
from app.templates.impact_templates import (
    ALLOWED_CONSEQUENCES,
    build_allowed_stakes,
    build_template_impact,
)

SYSTEM_PROMPT = """You are Skeltoon's Impact Analyst. Explain in plain English what would have happened if a staff member had clicked a blocked link or opened a held file.

Strict rules:
1. Use ONLY the findings, context, and allowed_consequences provided. Never invent vendor counts, dates, folders, or capabilities.
2. For masquerading or executable files, always say "if opened" or "if run". NEVER claim harm happens "by viewing it" or "just by previewing".
3. Every item in `at_stake` MUST reference one of the provided projects, groups, spaces, or the target's own account/email/workstation.
4. Provide at most 4 steps in `if_clicked_steps`, and each step's `body` MUST be 30 words or fewer.
5. Never output a clickable or raw URL; use only the defanged display_value provided.
6. Return ONLY strict JSON matching:
{
  "headline": "string",
  "attack_type": "credential_phishing | known_malicious_link | masquerading | executable_attachment | other",
  "if_clicked_steps": [{"title": "string", "body": "string"}],
  "at_stake": ["string"],
  "staff_message": "string",
  "confidence": 0.0
}"""

_FORBIDDEN_PHRASES = (
    "by viewing it",
    "just by viewing",
    "just by previewing",
    "by previewing",
)


def build_draft_messages(req: ImpactRequest) -> list[dict[str, str]]:
    attack_type = req.threat.attack_type
    payload = {
        "threat": req.threat.model_dump(),
        "allowed_consequences": ALLOWED_CONSEQUENCES.get(
            attack_type, ALLOWED_CONSEQUENCES["other"]
        ),
        "findings": [
            {"signal": f.signal, "plain_english": f.plain_english, "weight": f.weight}
            for f in req.findings
        ],
        "context": req.context.model_dump(),
        "allowed_at_stake_references": build_allowed_stakes(req.context, attack_type),
    }
    return [
        {"role": "system", "content": SYSTEM_PROMPT},
        {"role": "user", "content": json.dumps(payload)},
    ]


def build_repair_messages(
    req: ImpactRequest, bad_output: str, error_reason: str
) -> list[dict[str, str]]:
    base = build_draft_messages(req)
    base.append({"role": "assistant", "content": bad_output})
    base.append(
        {
            "role": "user",
            "content": (
                f"Your JSON failed validation: {error_reason}. "
                "Fix the JSON so it strictly matches the schema, keeps each step body <= 30 words, "
                "uses at least 2 grounded at_stake items from the provided context, and obeys allowed_consequences. "
                "Return ONLY valid JSON."
            ),
        }
    )
    return base


def _strip_code_fences(raw: str) -> str:
    cleaned = raw.strip()
    if cleaned.startswith("```"):
        cleaned = re.sub(r"^```(?:json)?\s*", "", cleaned)
        cleaned = re.sub(r"\s*```$", "", cleaned)
    return cleaned.strip()


def validate_impact_json(
    raw_text: str, ctx: ImpactTargetContext
) -> tuple[Impact | None, str | None]:
    cleaned = _strip_code_fences(raw_text)
    try:
        impact = Impact.model_validate_json(cleaned)
    except ValidationError as exc:
        return None, f"schema_error: {exc.errors()[0].get('msg', str(exc))}"

    full_text = " ".join(
        [impact.headline, impact.staff_message]
        + [f"{s.title} {s.body}" for s in impact.if_clicked_steps]
    ).lower()
    for phrase in _FORBIDDEN_PHRASES:
        if phrase in full_text:
            return None, f"overclaim_phrase: '{phrase}'"

    for idx, step in enumerate(impact.if_clicked_steps):
        words = step.body.split()
        if len(words) > 30:
            return None, f"step_{idx + 1}_too_long ({len(words)} words > 30)"

    allowed_tokens = {
        t.lower()
        for t in (
            [ctx.target_name, "account", "password", "email", "workstation", "workspace", "login"]
            + ctx.projects
            + ctx.spaces
            + ctx.groups
        )
        if t and len(t) >= 3
    }
    grounded = [
        stake for stake in impact.at_stake if any(tok in stake.lower() for tok in allowed_tokens)
    ]
    if len(grounded) < 2:
        return (
            None,
            f"insufficient_grounded_at_stake (kept {len(grounded)} of {len(impact.at_stake)})",
        )

    impact.at_stake = grounded
    return impact, None


def build_fallback_impact(req: ImpactRequest) -> Impact:
    return build_template_impact(req)
