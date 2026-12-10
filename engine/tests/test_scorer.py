from __future__ import annotations

from app.agents.scorer import score_findings, severity_for_score
from app.models import Finding


def test_severity_thresholds():
    assert severity_for_score(0.0) == "clean"
    assert severity_for_score(0.5) == "low"
    assert severity_for_score(4.0) == "medium"
    assert severity_for_score(6.5) == "high"
    assert severity_for_score(8.5) == "critical"


def test_floors_and_combo_rules():
    # Combosquatting (high floor 7.0) + credential_bait_path -> critical combo floor (9.0)
    findings = [
        Finding(
            asset_id="x",
            agent="link_inspector",
            signal="combosquatting",
            weight=25,
            floor="high",
            plain_english="combo",
        ),
        Finding(
            asset_id="x",
            agent="link_inspector",
            signal="credential_bait_path",
            weight=8,
            plain_english="bait",
        ),
    ]
    verdict = score_findings("x", findings, author_is_external=False)
    assert verdict.score == 9.0
    assert verdict.severity == "critical"
    assert verdict.attack_type == "credential_phishing"
