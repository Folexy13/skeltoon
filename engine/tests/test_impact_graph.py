from __future__ import annotations

import json

import pytest

from app.graphs.impact_graph import impact_graph
from app.llm import forge_llm
from app.models import Finding, ImpactRequest, ImpactTargetContext, ImpactThreatInput


def _req(attack_type: str = "masquerading") -> ImpactRequest:
    return ImpactRequest(
        threat=ImpactThreatInput(
            id="TH-1042",
            kind="file" if attack_type == "masquerading" else "link",
            display_value="invoice_scan.jpg.exe"
            if attack_type == "masquerading"
            else "hxxps://acme-hr-portal[.]xyz/benefits",
            severity="critical",
            score=9.0,
            attack_type=attack_type,  # type: ignore[arg-type]
            product="jsm",
            container_key="PAY-214",
        ),
        findings=[
            Finding(
                asset_id="a1",
                agent="file_inspector" if attack_type == "masquerading" else "link_inspector",
                signal="double_extension" if attack_type == "masquerading" else "combosquatting",
                weight=40,
                floor="critical",
                plain_english="Masquerading (double extension): pretends to be .jpg but ends in .exe.",
            )
        ],
        context=ImpactTargetContext(
            target_name="Amaka",
            target_role="finance",
            groups=["Finance"],
            projects=["PAY - Accounts Payable"],
            spaces=["Payroll"],
            source_label="JSM PAY-214",
        ),
    )


@pytest.mark.asyncio
async def test_impact_rejects_overclaim_and_repairs(monkeypatch):
    calls = {"n": 0}
    overclaim = {
        "headline": "Bad file",
        "attack_type": "masquerading",
        "if_clicked_steps": [
            {"title": "Preview", "body": "Harm happens just by previewing the file."}
        ],
        "at_stake": ["Amaka's workstation", "Payroll"],
        "staff_message": "Harm happens by viewing it.",
        "confidence": 0.9,
    }
    repaired = {
        "headline": "Program disguised as an image",
        "attack_type": "masquerading",
        "if_clicked_steps": [
            {
                "title": "Amaka downloads the file",
                "body": "The attachment looks like a JPEG invoice.",
            },
            {
                "title": "Amaka opens and runs it",
                "body": "The Windows program runs with her local permissions.",
            },
        ],
        "at_stake": ["Amaka's workstation", "Payroll", "Secret Unmentioned Vault"],
        "staff_message": "If opened, the program runs with your access and could reach Payroll.",
        "confidence": 0.88,
    }

    async def fake_chat(**_kw):
        calls["n"] += 1
        return {
            "content": [
                {"type": "text", "text": json.dumps(overclaim if calls["n"] == 1 else repaired)}
            ]
        }

    monkeypatch.setattr(forge_llm, "chat", fake_chat)

    res = await impact_graph.ainvoke({"request": _req("masquerading"), "proxy_auth": "tok"})
    assert calls["n"] == 2
    impact = res["impact"]
    # Ungrounded "Secret Unmentioned Vault" was stripped while keeping grounded >= 2 items
    assert impact.at_stake == ["Amaka's workstation", "Payroll"]


@pytest.mark.asyncio
async def test_impact_fallback_template_when_llm_unavailable(monkeypatch):
    async def broken_chat(**_kw):
        raise RuntimeError("offline")

    monkeypatch.setattr(forge_llm, "chat", broken_chat)
    res = await impact_graph.ainvoke({"request": _req("masquerading"), "proxy_auth": ""})
    impact = res["impact"]
    assert impact.attack_type == "masquerading"
    assert "if opened" in impact.staff_message.lower()
    assert "by viewing it" not in impact.staff_message.lower()
