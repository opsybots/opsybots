# SPDX-License-Identifier: Apache-2.0
"""Wiring tests for threat_scanner.runner's check-per-scan bookkeeping (Task 5).

Same shape as security-scanner's test_runner.py (Task 4, the reference migration): a
`fake_session` fixture stubs every `scanners.scan_*` function to a no-op and hands the REAL
`_build_plan`/`run_region` a plain, uncredentialed `boto3.Session`, so the full plan actually runs
(and a per-check status gets recorded) without making a live AWS call. A test that wants one check
to behave differently overrides that one function afterwards.
"""

from __future__ import annotations

import boto3
import pytest

from threat_scanner import runner
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import SuppressionFile

# Every scan_* function on the scanners module, derived rather than hand-spelled so a new scanner
# is stubbed automatically the moment it is added, whether or not _build_plan has caught up with
# it yet. See security-scanner's test_runner.py for the full rationale: a hand-spelled list can
# silently drift, and on a machine with real AWS credentials configured (this one has), a gap here
# means a "unit" test makes a live AWS call.
_ALL_SCAN_FUNCS = [name for name in dir(runner.scanners) if name.startswith("scan_")]


@pytest.fixture
def fake_session(monkeypatch):
    """A session safe to hand to the REAL `_build_plan`.

    Every scanner function is stubbed to a no-op so building and running the full plan never
    makes a live AWS call. A test can override one function afterwards, after the fixture has
    run, to make that single check pass/error/whatever it needs.
    """
    for name in _ALL_SCAN_FUNCS:
        monkeypatch.setattr(runner.scanners, name, lambda *a, **k: [], raising=True)
    return boto3.Session(region_name="us-east-1")


def _finding(finding_id: str = "threat-fake-gd-1", severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="Unusual API activity from a known-malicious IP",
        description="x",
        resource=Resource(type="aws:ec2:instance", ids=["i-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="isolate the instance",
            confidence="high",
            action_type="manual_review",
        ),
    )


def test_run_records_a_check_per_planned_scan(fake_session):
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)
    assert run.checks is not None
    plan = runner._build_plan("us-east-1", fake_session)
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_session):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_guardduty_threats", boom)
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "guardduty_threats")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_session):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` instead of the post-review/post-suppression finding lists), which would
    leave a real finding invisible to the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_guardduty_threats", lambda *a, **k: [finding])
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "guardduty_threats")
    assert check.status == "fail"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity


def test_a_suppressed_finding_is_recorded_as_accepted_not_pass(monkeypatch, fake_session):
    """The load-bearing constraint: `reviewed` must be captured BEFORE suppression runs.

    `build_check_results` needs the post-review, pre-suppression finding list to tell a suppressed
    gap ("accepted": someone signed off on it) apart from a genuine pass ("nothing was ever
    wrong"). If the runner captured `reviewed` after the suppression block instead of before (or
    handed `build_check_results` the same post-suppression list for both `reviewed` and `final`),
    a finding suppressed down to nothing would read as an indistinguishable "pass" here.

    The runner only enters the suppression block when `findings_bucket` is set, so this test must
    pass one; `suppressions_module.load` and `.apply` are both stubbed so no real S3 call is made
    and so `.apply` can simulate the finding not surviving suppression.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_guardduty_threats", lambda *a, **k: [finding])
    monkeypatch.setattr(runner.suppressions_module, "load", lambda *a, **k: SuppressionFile())
    monkeypatch.setattr(
        runner.suppressions_module, "apply", lambda findings, doc, **k: ([], [], [], [])
    )
    run, _ = runner.run_region(
        "000000000000",
        "us-east-1",
        use_llm=False,
        session=fake_session,
        findings_bucket="test-bucket",
    )

    check = next(c for c in run.checks if c.name == "guardduty_threats")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
