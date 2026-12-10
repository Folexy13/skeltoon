from __future__ import annotations

import pytest

from app.agents import link_inspector
from app.cache import verdict_cache
from app.graphs.scan_graph import scan_graph
from app.intel import virustotal
from app.models import Asset, Context, ProtectedBrand, ScanRequest
from tests.fixtures.make_fixtures import (
    EICAR_TEST_BYTES,
    encode_file_head,
    make_clean_png,
    make_elf_stub,
    make_macho_stub,
    make_minimal_docx,
    make_mz_stub,
    make_shell_script_stub,
)

ACME_BRANDS = [
    ProtectedBrand(
        name="Acme Logistics", tokens=["acme", "acmelogistics"], domains=["acmelogistics.test"]
    ),
    ProtectedBrand(
        name="Microsoft",
        tokens=["microsoft", "office365", "outlook"],
        domains=[
            "microsoft.com",
            "microsoftonline.com",
            "office.com",
            "live.com",
            "sharepoint.com",
        ],
    ),
    ProtectedBrand(
        name="Atlassian",
        tokens=["atlassian", "jira", "confluence"],
        domains=["atlassian.com", "atlassian.net"],
    ),
    ProtectedBrand(name="Google", tokens=["google", "gmail"], domains=["google.com", "gmail.com"]),
    ProtectedBrand(name="DocuSign", tokens=["docusign"], domains=["docusign.com", "docusign.net"]),
]


async def _scan_one(asset: Asset, *, external: bool, mode: str = "heuristics_only"):
    verdict_cache.clear()
    req = ScanRequest(
        scan_id=f"acc-{asset.id}",
        mode=mode,  # type: ignore[arg-type]
        assets=[asset],
        context=Context(
            product="jsm" if external else "jira",
            container_key="PAY-214",
            location="comment:1",
            author_account_id="ext-1" if external else "staff-1",
            author_is_external=external,
            protected_brands=ACME_BRANDS,
        ),
    )
    res = await scan_graph.ainvoke(
        {"request": req, "cached": {}, "findings": [], "pending_asset_ids": [], "verdicts": []}
    )
    return res["verdicts"][0]


@pytest.mark.asyncio
async def test_link_acceptance_rows(monkeypatch):
    # Row 1: micros0ft-login.test/verify (external) -> Critical (combo)
    v1 = await _scan_one(
        Asset(id="r1", kind="link", value="https://micros0ft-login.test/verify"),
        external=True,
    )
    s1 = {f.signal for f in v1.findings}
    assert {"combosquatting", "credential_bait_path", "unresolvable_domain"}.issubset(s1)
    assert v1.severity == "critical"

    # Row 2: acmelogistlcs.test/login (external) -> Critical (combo)
    v2 = await _scan_one(
        Asset(id="r2", kind="link", value="https://acmelogistlcs.test/login"),
        external=True,
    )
    s2 = {f.signal for f in v2.findings}
    assert {"typosquatting", "credential_bait_path"}.issubset(s2)
    assert v2.severity == "critical"

    # Row 3: acme-hr-portal.test/benefits (external) -> Critical (combo)
    v3 = await _scan_one(
        Asset(id="r3", kind="link", value="https://acme-hr-portal.test/benefits"),
        external=True,
    )
    s3 = {f.signal for f in v3.findings}
    assert {"combosquatting", "credential_bait_path", "unresolvable_domain"}.issubset(s3)
    assert v3.severity == "critical"

    # Row 4: bit.ly/x -> acme-hr-portal.test/benefits (mocked expansion) -> Critical
    async def fake_expand(_url: str, _cfg):
        return "https://acme-hr-portal.test/benefits"

    monkeypatch.setattr(link_inspector, "expand_short_url", fake_expand)
    v4 = await _scan_one(Asset(id="r4", kind="link", value="https://bit.ly/x"), external=True)
    s4 = {f.signal for f in v4.findings}
    assert {"url_shortener", "redirect_offsite", "combosquatting", "credential_bait_path"}.issubset(
        s4
    )
    assert v4.severity == "critical"

    # Row 5: IDN homograph (Cyrillic 'а' U+0430) -> High
    v5 = await _scan_one(
        Asset(id="r5", kind="link", value="https://\u0430cmelogistics.test/"),
        external=True,
    )
    assert "homograph_idn" in {f.signal for f in v5.findings}
    assert v5.severity == "high"

    # Row 6: acme-portal.test/ (internal, no bait path) -> High
    v6 = await _scan_one(
        Asset(id="r6", kind="link", value="https://acme-portal.test/"),
        external=False,
    )
    s6 = {f.signal for f in v6.findings}
    assert {"combosquatting", "unresolvable_domain"}.issubset(s6)
    assert v6.severity == "high"

    # Row 7: javascript:alert(1) -> Critical
    v7 = await _scan_one(Asset(id="r7", kind="link", value="javascript:alert(1)"), external=False)
    assert "dangerous_scheme" in {f.signal for f in v7.findings}
    assert v7.severity == "critical"

    # Row 8: own company domain acmelogistics.test/team -> Clean
    v8 = await _scan_one(
        Asset(id="r8", kind="link", value="https://acmelogistics.test/team"),
        external=False,
    )
    assert v8.severity == "clean"

    # Row 9: protected domain atlassian.com -> Clean
    v9 = await _scan_one(
        Asset(id="r9", kind="link", value="https://www.atlassian.com"),
        external=False,
    )
    assert v9.severity == "clean"


@pytest.mark.asyncio
async def test_file_acceptance_rows(monkeypatch):
    mz = encode_file_head(make_mz_stub())

    # Row 10: invoice_scan.jpg.exe (MZ stub) -> double_extension + exec_disguised -> Critical
    v10 = await _scan_one(
        Asset(id="f10", kind="file", value="invoice_scan.jpg.exe", mime="image/jpeg", **mz),
        external=True,
    )
    assert {"double_extension", "exec_disguised"}.issubset({f.signal for f in v10.findings})
    assert v10.severity == "critical"

    # Row 11: invoice.pdf.exe -> double_extension -> Critical
    v11 = await _scan_one(
        Asset(id="f11", kind="file", value="invoice.pdf.exe", mime="application/pdf"),
        external=True,
    )
    assert "double_extension" in {f.signal for f in v11.findings}
    assert v11.severity == "critical"

    # Row 12: invoice\u202efdp.exe -> rtlo_spoof + dangerous_type_plain -> Critical
    v12 = await _scan_one(
        Asset(id="f12", kind="file", value="invoice\u202efdp.exe", mime="application/octet-stream"),
        external=True,
    )
    assert {"rtlo_spoof", "dangerous_type_plain"}.issubset({f.signal for f in v12.findings})
    assert v12.severity == "critical"

    # Row 13: photo.jpg with MZ bytes -> exec_disguised -> Critical
    v13 = await _scan_one(
        Asset(id="f13", kind="file", value="photo.jpg", mime="image/jpeg", **mz),
        external=True,
    )
    assert "exec_disguised" in {f.signal for f in v13.findings}
    assert v13.severity == "critical"

    # Row 14: photo.jpg       .exe -> double_extension + padded_extension -> Critical
    v14 = await _scan_one(
        Asset(id="f14", kind="file", value="photo.jpg       .exe", mime="application/octet-stream"),
        external=False,
    )
    assert {"double_extension", "padded_extension"}.issubset({f.signal for f in v14.findings})
    assert v14.severity == "critical"

    # Row 15: setup.exe (no disguise) -> dangerous_type_plain -> Medium
    v15 = await _scan_one(
        Asset(id="f15", kind="file", value="setup.exe", mime="application/octet-stream", **mz),
        external=False,
    )
    assert "dangerous_type_plain" in {f.signal for f in v15.findings}
    assert v15.severity == "medium"

    # Row 16: eicar.jpg (bare EICAR renamed) -> Low heuristics-only; Critical with VT
    eicar = encode_file_head(EICAR_TEST_BYTES)
    v16_heur = await _scan_one(
        Asset(id="f16h", kind="file", value="eicar.jpg", mime="image/jpeg", **eicar),
        external=True,
        mode="heuristics_only",
    )
    assert "type_mismatch_benign" in {f.signal for f in v16_heur.findings}
    assert v16_heur.severity == "low"

    async def fake_vt_file(*_args, **_kwargs):
        return virustotal.VirusTotalResult(
            malicious=58, suspicious=0, total_engines=70, status="ok"
        )

    from app import config as app_config

    monkeypatch.setattr(virustotal, "lookup_file_hash", fake_vt_file)
    monkeypatch.setattr(
        app_config, "load_config", lambda: app_config.EngineConfig(vt_api_key="test-key")
    )
    v16_vt = await _scan_one(
        Asset(id="f16v", kind="file", value="eicar.jpg", mime="image/jpeg", **eicar),
        external=True,
        mode="full",
    )
    assert "hash_intel_hit" in {f.signal for f in v16_vt.findings}
    assert v16_vt.severity == "critical"

    # Row 17: photo.png saved as photo.jpg -> type_mismatch_benign -> Low
    png = encode_file_head(make_clean_png())
    v17 = await _scan_one(
        Asset(id="f17", kind="file", value="photo.jpg", mime="image/jpeg", **png),
        external=False,
    )
    assert "type_mismatch_benign" in {f.signal for f in v17.findings}
    assert v17.severity == "low"

    # Row 18: real PNG logo & real .docx -> Clean
    v18_png = await _scan_one(
        Asset(id="f18p", kind="file", value="logo.png", mime="image/png", **png),
        external=False,
    )
    assert v18_png.severity == "clean"

    docx = encode_file_head(make_minimal_docx())
    v18_doc = await _scan_one(
        Asset(
            id="f18d",
            kind="file",
            value="report.docx",
            mime="application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            **docx,
        ),
        external=False,
    )
    assert v18_doc.severity == "clean"

    # Cross-platform macOS & Linux masquerading checks
    v_mac_cmd = await _scan_one(
        Asset(
            id="f-mac-cmd",
            kind="file",
            value="salary_review.pdf.command",
            mime="application/pdf",
            **encode_file_head(make_shell_script_stub()),
        ),
        external=True,
    )
    assert {"double_extension", "exec_disguised"}.issubset({f.signal for f in v_mac_cmd.findings})
    assert v_mac_cmd.severity == "critical"

    v_mac_bin = await _scan_one(
        Asset(
            id="f-mac-bin",
            kind="file",
            value="vpn_diagram.png",
            mime="image/png",
            **encode_file_head(make_macho_stub()),
        ),
        external=True,
    )
    assert "exec_disguised" in {f.signal for f in v_mac_bin.findings}
    assert v_mac_bin.severity == "critical"

    v_lin_elf = await _scan_one(
        Asset(
            id="f-lin-elf",
            kind="file",
            value="architecture_chart.jpg",
            mime="image/jpeg",
            **encode_file_head(make_elf_stub()),
        ),
        external=True,
    )
    assert "exec_disguised" in {f.signal for f in v_lin_elf.findings}
    assert v_lin_elf.severity == "critical"

    # Active SVG with embedded script -> Critical; clean SVG -> Clean
    v_svg_bad = await _scan_one(
        Asset(
            id="f-svg-bad",
            kind="file",
            value="hummingbird_scan.svg",
            mime="image/svg+xml",
            **encode_file_head(
                b'<svg xmlns="http://www.w3.org/2000/svg"><script>fetch("http://127.0.0.1:4199/hit")</script></svg>'
            ),
        ),
        external=True,
    )
    assert "svg_script" in {f.signal for f in v_svg_bad.findings}
    assert v_svg_bad.severity == "critical"

    v_svg_ok = await _scan_one(
        Asset(
            id="f-svg-ok",
            kind="file",
            value="icon.svg",
            mime="image/svg+xml",
            **encode_file_head(b'<svg xmlns="http://www.w3.org/2000/svg"><circle r="10"/></svg>'),
        ),
        external=False,
    )
    assert v_svg_ok.severity == "clean"
