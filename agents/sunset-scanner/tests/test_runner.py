# SPDX-License-Identifier: Apache-2.0
import boto3
import pytest

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import SuppressionFile

from sunset_scanner import runner
from sunset_scanner.runner import _compose_headline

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


def _finding(finding_id: str = "sun-fake-lambda-runtime", severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="Lambda function on a deprecated runtime",
        description="x",
        resource=Resource(type="aws:lambda:function", ids=["fn-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="upgrade the runtime",
            confidence="high",
            action_type="manual_review",
        ),
    )


def _f(fid, sev, forced=False, days=None):
    return Finding(
        finding_id=fid,
        severity=sev,
        title="t",
        description="d",
        resource=Resource(type="aws:lambda:function", ids=["x"], region="us-east-1"),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(summary="s", confidence="high", action_type="manual_review"),
        tags=["lambda"],
        metadata={"forced": forced, "days_until": days},
    )


def test_headline_no_findings():
    assert _compose_headline([], "us-east-1", None) == "No end-of-support findings in us-east-1"


def test_headline_counts_and_forced_tail():
    findings = [
        _f("a", "critical", forced=True, days=10),
        _f("b", "high", forced=True, days=60),
        _f("c", "low", forced=False, days=None),
    ]
    h = _compose_headline(findings, "us-east-1", "Rotate the CA now.")
    assert "3 end-of-support findings in us-east-1" in h
    assert "1 critical" in h and "1 high" in h and "1 low" in h
    assert "2 forced within 90 days" in h
    assert h.endswith("Rotate the CA now.")


def test_run_region_partial_on_scanner_error(monkeypatch):
    # One scanner raises -> run is 'partial', not a crash.
    def boom(*a, **k):
        raise RuntimeError("kaboom")

    def ok(*a, **k):
        return [_f("sun-ok", "low")]

    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda region, session, account_id: [
            runner.PlannedScan("boom", "runtime", boom),
            runner.PlannedScan("ok", "runtime", ok),
        ],
    )

    class _FakeSession:
        def client(self, *a, **k):
            return object()

    run, results = runner.run_region(
        "123456789012", "us-east-1", use_llm=False, session=_FakeSession()
    )
    assert run.run_status == "partial"
    assert any(r.error for r in results) and any(not r.error for r in results)
    assert run.summary.findings_count == 1


def test_run_region_success_when_clean(monkeypatch):
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda region, session, account_id: [
            runner.PlannedScan("ok", "runtime", lambda: [_f("sun-ok", "medium")]),
        ],
    )

    class _FakeSession:
        def client(self, *a, **k):
            return object()

    run, results = runner.run_region("1", "us-east-1", use_llm=False, session=_FakeSession())
    assert run.run_status == "success" and run.summary.findings_count == 1


def test_headline_excludes_past_due_from_the_within_90_tally():
    findings = [
        _f("a", "critical", forced=True, days=-973),
        _f("b", "critical", forced=True, days=-6),
        _f("c", "critical", forced=True, days=0),
        _f("d", "high", forced=True, days=45),
        _f("e", "medium", forced=True, days=91),
    ]
    h = _compose_headline(findings, "us-east-1", None)
    assert "2 forced within 90 days" in h
    assert "2 already past due" in h


def test_headline_omits_the_past_due_clause_when_nothing_is_overdue():
    findings = [
        _f("a", "high", forced=True, days=0),
        _f("b", "high", forced=True, days=45),
    ]
    h = _compose_headline(findings, "us-east-1", None)
    assert "2 forced within 90 days" in h
    assert "past due" not in h


def test_run_records_a_check_per_planned_scan(fake_session):
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)
    assert run.checks is not None
    plan = runner._build_plan("us-east-1", fake_session)
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_session):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_lambda_runtimes", boom)
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "lambda_runtimes")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_session):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` instead of the post-review/post-suppression finding lists), which would
    leave a real finding invisible to the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_lambda_runtimes", lambda *a, **k: [finding])
    run, _ = runner.run_region("000000000000", "us-east-1", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "lambda_runtimes")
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
    monkeypatch.setattr(runner.scanners, "scan_lambda_runtimes", lambda *a, **k: [finding])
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

    check = next(c for c in run.checks if c.name == "lambda_runtimes")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
