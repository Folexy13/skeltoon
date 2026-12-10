from __future__ import annotations

import httpx
import pytest

from app.main import app
from app.models import Impact, ScanRequest, ScanResponse
from tests.fixtures.make_fixtures import encode_file_head, make_mz_stub


@pytest.mark.asyncio
async def test_fastapi_health_scan_and_impact():
    transport = httpx.ASGITransport(app=app)
    async with httpx.AsyncClient(transport=transport, base_url="http://test") as client:
        r_health = await client.get("/health")
        assert r_health.status_code == 200
        h = r_health.json()
        assert h["ok"] is True
        assert "env" in h

        r_scan = await client.post(
            "/scan",
            json={
                "scan_id": "http-1",
                "mode": "heuristics_only",
                "assets": [
                    {"id": "u1", "kind": "link", "value": "https://micros0ft-login.test/verify"},
                    {
                        "id": "f1",
                        "kind": "file",
                        "value": "invoice_scan.jpg.exe",
                        "mime": "image/jpeg",
                        **encode_file_head(make_mz_stub()),
                    },
                ],
                "context": {
                    "product": "jsm",
                    "container_key": "PAY-214",
                    "location": "comment:10042",
                    "author_account_id": "ext-1",
                    "author_is_external": True,
                },
            },
        )
        assert r_scan.status_code == 200
        body = r_scan.json()
        assert body["verdicts"][0]["severity"] == "critical"
        assert body["verdicts"][1]["severity"] == "critical"
        assert body["verdicts"][1]["attack_type"] == "masquerading"

        r_impact = await client.post(
            "/impact",
            json={
                "threat": {
                    "id": "TH-1042",
                    "kind": "file",
                    "display_value": "invoice_scan.jpg.exe",
                    "severity": "critical",
                    "score": 9.0,
                    "attack_type": "masquerading",
                    "product": "jsm",
                    "container_key": "PAY-214",
                },
                "findings": body["verdicts"][1]["findings"],
                "context": {
                    "target_name": "Amaka",
                    "target_role": "finance",
                    "groups": ["Finance"],
                    "projects": ["PAY"],
                    "spaces": ["Payroll"],
                    "source_label": "JSM PAY-214",
                },
            },
        )
        assert r_impact.status_code == 200
        impact = Impact.model_validate(r_impact.json())
        assert impact.attack_type == "masquerading"


def test_pydantic_schemas_export():
    assert "assets" in ScanRequest.model_json_schema()["properties"]
    assert "verdicts" in ScanResponse.model_json_schema()["properties"]
    assert "if_clicked_steps" in Impact.model_json_schema()["properties"]
