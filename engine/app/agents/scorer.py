from __future__ import annotations

from app.config import FLOOR_SCORE
from app.models import AssetVerdict, AttackType, Finding, ScanRequest, Severity

_BRAND_SIGNALS = frozenset({"typosquatting", "homograph_idn", "combosquatting"})
_MASQUERADE_SIGNALS = frozenset(
    {"double_extension", "rtlo_spoof", "padded_extension", "exec_disguised", "svg_script"}
)


def severity_for_score(score: float) -> Severity:
    if score >= 8.5:
        return "critical"
    if score >= 6.5:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0.0:
        return "low"
    return "clean"


def infer_attack_type(findings: list[Finding]) -> AttackType:
    signals = {f.signal for f in findings}
    if signals & _MASQUERADE_SIGNALS:
        return "masquerading"
    if "dangerous_type_plain" in signals or "hash_intel_hit" in signals:
        return "executable_attachment"
    if signals & _BRAND_SIGNALS or "credential_bait_path" in signals:
        return "credential_phishing"
    if "intel_hit" in signals or "dangerous_scheme" in signals:
        return "known_malicious_link"
    return "other"


def _combo_floor(signals: set[str]) -> float:
    floor = 0.0
    if (signals & _BRAND_SIGNALS) and ({"credential_bait_path", "new_domain"} & signals):
        floor = max(floor, FLOOR_SCORE["critical"])
    if {"new_domain", "credential_bait_path"}.issubset(signals):
        floor = max(floor, FLOOR_SCORE["high"])
    return floor


def score_findings(
    asset_id: str,
    findings: list[Finding],
    author_is_external: bool,
    intel_pending: bool = False,
) -> AssetVerdict:
    """v3 scoring: max(weighted_sum * external_multiplier / 10, max(triggered floors & combo rules))."""
    best_by_signal: dict[str, Finding] = {}
    for f in findings:
        existing = best_by_signal.get(f.signal)
        if existing is None or f.weight > existing.weight:
            best_by_signal[f.signal] = f

    deduped = list(best_by_signal.values())
    signals = set(best_by_signal.keys())

    raw = sum(f.weight for f in deduped) * (1.2 if author_is_external else 1.0)
    sum_score = min(10.0, raw / 10.0)

    floor = _combo_floor(signals)
    for f in deduped:
        if f.floor and f.floor in FLOOR_SCORE:
            floor = max(floor, FLOOR_SCORE[f.floor])

    score = round(max(sum_score, floor), 1)
    return AssetVerdict(
        asset_id=asset_id,
        score=score,
        severity=severity_for_score(score),
        attack_type=infer_attack_type(deduped),
        findings=deduped,
        intel_pending=intel_pending,
    )


def score_all(
    request: ScanRequest,
    findings: list[Finding],
    cached: dict[str, AssetVerdict],
    pending_asset_ids: set[str] | None = None,
) -> list[AssetVerdict]:
    pending_ids = pending_asset_ids or set()
    by_asset: dict[str, list[Finding]] = {a.id: [] for a in request.assets}
    for f in findings:
        by_asset.setdefault(f.asset_id, []).append(f)

    verdicts: list[AssetVerdict] = []
    for asset in request.assets:
        if asset.id in cached:
            verdicts.append(cached[asset.id])
            continue
        verdicts.append(
            score_findings(
                asset_id=asset.id,
                findings=by_asset.get(asset.id, []),
                author_is_external=request.context.author_is_external,
                intel_pending=asset.id in pending_ids,
            )
        )
    return verdicts
