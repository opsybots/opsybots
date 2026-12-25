# SPDX-License-Identifier: Apache-2.0
"""Wiring tests for security_scanner.runner's check-per-scan bookkeeping (Task 4).

This agent had no test_runner.py before this task. Two sibling files in this same directory
already stub AWS for a `run_region` call, but neither fits here: test_single_tier.py and
test_contract_violations_wiring.py monkeypatch `runner._build_plan` itself down to a tiny fake
plan, and test_plan_registry.py exercises the REAL `_build_plan` but never calls `.fn()` on any
of it. These tests need the real `_build_plan` (they assert on real check names) AND need every
scan to actually run (so a per-check status gets recorded), so `fake_session` follows the third
existing style in the codebase: reliability-scanner's test_runner_integration.py, which stubs
every underlying `scanners.scan_*` function to a no-op and then calls the real `_build_plan`/
`run_region` with a plain, uncredentialed `boto3.Session`. A test that wants one check to behave
differently overrides that one function afterwards, same as `scan_guardduty_enabled` below.
"""

from __future__ import annotations

import boto3
import pytest

from security_scanner import runner
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import SuppressionFile

# Every scan_* function on the scanners module, derived rather than hand-spelled. A hand-spelled
# list can silently drift in both directions: add a scanner to _build_plan and forget to add it
# here, and in CI the unstubbed scan raises NoCredentialsError, run_scan swallows it into an
# "error" check, and a test asserting only two check names never notices; on a machine with real
# AWS credentials configured (this one has), the same gap means a "unit" test makes a live AWS
# call. Deriving the list instead means a new scanner is stubbed automatically the moment it is
# added to this module, whether or not _build_plan's registry (test_plan_registry.py's ALL_SCANS)
# has caught up with it yet. This is a deliberate superset of the plan: scan_detection_coverage_map
# exists on the module but is not wired into _build_plan, so it is stubbed here for nothing, which
# is harmless (stubbing a function nobody calls costs nothing) versus the alternative of a scanner
# that runs unstubbed.
_ALL_SCAN_FUNCS = [name for name in dir(runner.scanners) if name.startswith("scan_")]


@pytest.fixture
def fake_session(monkeypatch):
    """A session safe to hand to the REAL `_build_plan`.

    Every scanner function is stubbed to a no-op so building and running the full plan never
    makes a live AWS call (this machine has real credentials configured, so leaving any scanner
    unstubbed here would hit a real account). A test can override one function afterwards, after
    the fixture has run, to make that single check pass/error/whatever it needs.
    """
    for name in _ALL_SCAN_FUNCS:
        monkeypatch.setattr(runner.scanners, name, lambda *a, **k: [], raising=True)
    return boto3.Session(region_name="us-east-1")


def _finding(finding_id: str = "sec-fake-guardduty", severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="GuardDuty is not enabled",
        description="x",
        resource=Resource(type="aws:guardduty:detector", ids=["detector-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="enable guardduty",
            confidence="high",
            action_type="manual_review",
        ),
    )


def test_the_plan_tells_the_s3_check_what_opsybots_created(monkeypatch, fake_session):
    from opsybots_agents.own_resources import OwnResources

    seen = []
    monkeypatch.setattr(runner.scanners, "scan_s3_posture", lambda s3, own: seen.append(own) or [])
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", "arn:aws:iam::000000000000:role/ops-dashboard")
    for p in runner._build_plan("us-east-1", fake_session, "000000000000"):
        if p.name == "s3_posture":
            p.fn()
    assert seen == [
        OwnResources("000000000000", "acme", "arn:aws:iam::000000000000:role/ops-dashboard")
    ]


def test_run_records_a_check_per_planned_scan(monkeypatch, fake_session):
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)
    assert run.checks is not None
    plan = runner._build_plan("us-east-1", fake_session, "000000000000")
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_the_cloudtrail_scan_is_told_which_account_it_scans(monkeypatch, fake_session):
    """It tells the account's own trails from an organization trail by the account in the ARN."""
    seen = []
    monkeypatch.setattr(
        runner.scanners,
        "scan_cloudtrail_posture",
        lambda region, ct, account_id: seen.append((region, account_id)) or [],
    )
    runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)
    assert seen == [("us-east-1", "000000000000")]


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_session):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_guardduty_enabled", boom)
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "guardduty_enabled")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_clean_scanner_is_recorded_as_a_pass(monkeypatch, fake_session):
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    assert next(c for c in run.checks if c.name == "guardduty_enabled").status == "pass"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_session):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` instead of the post-review/post-suppression finding lists), which would
    leave a real finding invisible to the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_guardduty_enabled", lambda *a, **k: [finding])
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "guardduty_enabled")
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
    monkeypatch.setattr(runner.scanners, "scan_guardduty_enabled", lambda *a, **k: [finding])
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

    check = next(c for c in run.checks if c.name == "guardduty_enabled")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
