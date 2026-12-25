# SPDX-License-Identifier: Apache-2.0
"""Wiring tests for cost_watchdog.runner's check-per-scan bookkeeping (Task 6).

This agent had no test_runner.py before this task. Mirrors security-scanner's test_runner.py
(the settled shape for this whole migration): `fake_session` stubs every `scan_*` function on
the scanners module to a no-op and then drives the REAL `_build_plan`/`run_region`, so a test
that wants one check to behave differently overrides that one function afterwards.

`fake_session` is a plain, uncredentialed `boto3.Session`; every `_build_plan` client
construction is local (no network call happens until a stubbed `scan_*` would have called one),
so a full plan run, including the conditional `cross_region_drift` and us-east-1-only entries,
never touches real AWS.
"""

from __future__ import annotations

import boto3
import pytest

from cost_watchdog import runner
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import SuppressionFile

# Every scan_* function on the scanners module, derived rather than hand-spelled. A hand-spelled
# list can silently drift in both directions: add a scanner to _build_plan and forget to add it
# here, and in CI the unstubbed scan raises NoCredentialsError, run_scan swallows it into an
# "error" check, and a test asserting only one check name never notices; on a machine with real
# AWS credentials configured, the same gap means a "unit" test makes a live AWS call.
_ALL_SCAN_FUNCS = [name for name in dir(runner.scanners) if name.startswith("scan_")]


@pytest.fixture
def fake_session(monkeypatch):
    """A session safe to hand to the REAL `_build_plan`.

    Every scanner function is stubbed to a no-op so building and running the full plan (including
    the conditional cross_region_drift / us-east-1-only entries) never makes a live AWS call. A
    test can override one function afterwards, after the fixture has run, to make that single
    check pass/error/whatever it needs.
    """
    for name in _ALL_SCAN_FUNCS:
        monkeypatch.setattr(runner.scanners, name, lambda *a, **k: [], raising=True)
    return boto3.Session(region_name="us-east-1")


def _finding(finding_id: str = "cw-fake-ebs", severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="unattached EBS volume",
        description="x",
        resource=Resource(type="aws:ec2:volume", ids=["vol-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="delete it",
            confidence="high",
            action_type="manual_review",
        ),
    )


def test_run_records_a_check_per_planned_scan(fake_session):
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)
    assert run.checks is not None
    plan = runner._build_plan("us-east-1", fake_session, "000000000000")
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_session):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_unattached_ebs_volumes", boom)
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "ebs_unattached")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_session):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` instead of the post-review/post-suppression finding lists), which would
    leave a real finding invisible to the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_unattached_ebs_volumes", lambda *a, **k: [finding])
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "ebs_unattached")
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
    monkeypatch.setattr(runner.scanners, "scan_unattached_ebs_volumes", lambda *a, **k: [finding])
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

    check = next(c for c in run.checks if c.name == "ebs_unattached")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
