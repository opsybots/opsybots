# SPDX-License-Identifier: Apache-2.0
"""Wiring tests for iam_auditor.runner's check-per-scan bookkeeping (Task 6).

This agent had no test_runner.py before this task. Mirrors security-scanner's test_runner.py
(the settled shape for this whole migration), adapted for iam-auditor's two differences: it is
account-global (`run_account`, no `session=` argument needed once `build_context` is stubbed) and
it prepends a synthetic `_context_prefetch` timing entry to `results` that is NOT a plan entry and
must never reach `build_check_results` (see `test_the_context_prefetch_timing_entry_is_not_a_check`).

`fake_ctx` is the one fixture in this file for stubbing the IAM context: it replaces
`build_context` (which otherwise makes real, paginated IAM/Organizations/AccessAnalyzer calls)
with a bare `IamContext`, and stubs every `scan_*` function to a no-op so driving the REAL
`_build_plan`/`run_account` never makes a live AWS call. A test can override one scan function
afterwards to make that single check behave differently.
"""

from __future__ import annotations

import pytest

from iam_auditor import runner
from iam_auditor.scanners import IamContext
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import SuppressionFile

# Every scan_* function on the scanners module, derived rather than hand-spelled. A hand-spelled
# list can silently drift in both directions: add a scanner to _build_plan and forget to add it
# here, and in CI the unstubbed scan raises an error, run_scan swallows it into an "error" check,
# and a test asserting only one check name never notices; on a machine with real AWS credentials
# configured, the same gap means a "unit" test makes a live AWS call.
_ALL_SCAN_FUNCS = [name for name in dir(runner.scanners) if name.startswith("scan_")]


@pytest.fixture
def fake_ctx(monkeypatch):
    """Stub `build_context` and every `scan_*` so the REAL `_build_plan`/`run_account` is safe.

    `build_context` (called by `run_account` before `_build_plan`) makes real, paginated
    IAM/Organizations/AccessAnalyzer calls, so it is replaced with a bare `IamContext`. Every
    `scan_*` function is then stubbed to a no-op, same pattern as security-scanner's
    `fake_session`. A test can override one scan function afterwards to make that single check
    pass/error/whatever it needs.
    """
    monkeypatch.setattr(
        runner.scanners,
        "build_context",
        lambda *a, **k: IamContext(account_id="000000000000"),
    )
    for name in _ALL_SCAN_FUNCS:
        monkeypatch.setattr(runner.scanners, name, lambda *a, **k: [], raising=True)


def _finding(finding_id: str = "iam-fake-root", severity: str = "critical") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="root account has no MFA",
        description="x",
        resource=Resource(type="aws:iam:root-account", ids=["root"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="enable MFA on the root account",
            confidence="high",
            action_type="manual_review",
        ),
    )


def test_run_records_a_check_per_planned_scan(fake_ctx):
    run, _ = runner.run_account("000000000000", use_llm=False)
    assert run.checks is not None
    plan = runner._build_plan(IamContext(account_id="000000000000"))
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_the_context_prefetch_timing_entry_is_not_a_check(fake_ctx):
    """_context_prefetch is instrumentation, not a scan. A check no catalog can explain would
    sit in every run forever."""
    run, _ = runner.run_account("000000000000", use_llm=False)
    assert "_context_prefetch" not in {c.name for c in run.checks}


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_ctx):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_root_account", boom)
    run, _ = runner.run_account("000000000000", use_llm=False)

    check = next(c for c in run.checks if c.name == "root_account")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_ctx):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` -- which for this agent also carries `_context_prefetch` -- instead of
    the post-review/post-suppression finding lists), which would leave a real finding invisible to
    the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_root_account", lambda *a, **k: [finding])
    run, _ = runner.run_account("000000000000", use_llm=False)

    check = next(c for c in run.checks if c.name == "root_account")
    assert check.status == "fail"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity


def test_a_suppressed_finding_is_recorded_as_accepted_not_pass(monkeypatch, fake_ctx):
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
    monkeypatch.setattr(runner.scanners, "scan_root_account", lambda *a, **k: [finding])
    monkeypatch.setattr(runner.suppressions_module, "load", lambda *a, **k: SuppressionFile())
    monkeypatch.setattr(
        runner.suppressions_module, "apply", lambda findings, doc, **k: ([], [], [], [])
    )
    run, _ = runner.run_account(
        "000000000000",
        use_llm=False,
        findings_bucket="test-bucket",
    )

    check = next(c for c in run.checks if c.name == "root_account")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
