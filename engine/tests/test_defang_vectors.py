from __future__ import annotations

import json
from pathlib import Path

from app.agents.normalize import defang_url


def test_shared_defang_vectors():
    vectors_path = Path(__file__).resolve().parents[2] / "tests" / "defang_vectors.json"
    vectors = json.loads(vectors_path.read_text(encoding="utf-8"))
    assert len(vectors) >= 5
    for vec in vectors:
        assert defang_url(vec["raw"]) == vec["defanged"]
