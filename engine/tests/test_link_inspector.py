from __future__ import annotations

import time

from app.agents.link_inspector import inspect_link_heuristics
from app.models import Context


def _ctx() -> Context:
    return Context(
        product="jsm",
        container_key="PAY-214",
        location="comment:10042",
        author_account_id="ext-1",
        author_is_external=True,
    )


def test_heuristics_latency_under_300ms():
    started = time.perf_counter()
    findings = inspect_link_heuristics("l1", "https://micros0ft-login.test/verify", _ctx())
    elapsed_ms = (time.perf_counter() - started) * 1000
    assert elapsed_ms < 300
    assert {f.signal for f in findings} >= {"combosquatting", "credential_bait_path"}


def test_raw_ip_and_suspicious_tld():
    f_ip = inspect_link_heuristics("l2", "http://198.51.100.42:8443/login", _ctx())
    assert {"raw_ip_or_port", "credential_bait_path"}.issubset({f.signal for f in f_ip})

    f_tld = inspect_link_heuristics("l3", "https://acme-hr-portal.xyz/benefits", _ctx())
    assert {"combosquatting", "suspicious_tld", "credential_bait_path"}.issubset(
        {f.signal for f in f_tld}
    )


def test_token_boundary_avoids_jirafarm_false_positive():
    findings = inspect_link_heuristics("l4", "https://jirafarm.com/", _ctx())
    assert not any(f.signal in ("combosquatting", "typosquatting") for f in findings)
