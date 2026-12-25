# SPDX-License-Identifier: Apache-2.0
"""security-scanner has ONE scan depth, and a run must not claim otherwise (#359).

This replaces test_scan_mode.py, which pinned the opposite contract. Until #359 this agent was one
Lambda behind TWO EventBridge schedules distinguished only by the `mode` in the invoke input: a
daily `tier1` pass over 10 checks and a weekly `full` pass over all 17. #310 made the tier
recoverable from the document so a reader could tell them apart. What it did not do was change the
reader: the dashboard collapses an agent to its newest run per region, comparing only
`run_started_at`, so the daily pass sat in front of the weekly one on six days in seven and the
account read as clean.

The tier is gone rather than reconciled. What is pinned here is that it stays gone, from the
emitting side, because the emitter is the only place that can prevent it.
"""

import boto3

from security_scanner import runner
from security_scanner.runner import _compose_headline

_ACCOUNT = "111122223333"


def _run(monkeypatch, **kwargs):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])
    run, _results = runner.run_region(
        _ACCOUNT,
        "us-east-1",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
        **kwargs,
    )
    return run


def test_a_run_records_no_scan_mode(monkeypatch):
    """A null scan_mode is what every single-tier agent writes, and it is what tells a reader
    there is no tier to disambiguate. Writing any value here would put security-scanner back in
    the dashboard's tiered branch."""
    assert _run(monkeypatch).scope.scan_mode is None


def test_run_region_rejects_a_mode_argument(monkeypatch):
    """The parameter is gone, not defaulted. A caller still passing mode= is a caller that thinks
    tiers exist, and it must fail loudly rather than be silently ignored."""
    import pytest

    with pytest.raises(TypeError):
        _run(monkeypatch, mode="tier1")


def test_an_empty_headline_names_no_mode(monkeypatch):
    """The zero-finding run is the exact document that was being misread, so it is the one whose
    prose must not carry a tier."""
    headline = _compose_headline([], "us-east-1", None)

    assert headline == "No security findings in us-east-1"
    assert _run(monkeypatch).summary.headline == headline


def test_a_headline_with_findings_names_no_mode():
    from opsybots_agents.headline_audit import sample_finding

    headline = _compose_headline(
        [sample_finding(finding_id="a", severity="high")], "us-east-1", None
    )

    assert "us-east-1" in headline
    for stale in ("(tier1", "(full", "tier1,", "full,"):
        assert stale not in headline, headline
