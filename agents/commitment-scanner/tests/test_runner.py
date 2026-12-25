# SPDX-License-Identifier: Apache-2.0
import boto3
import pytest

from commitment_scanner import runner
from commitment_scanner.scanners import candidate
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


def _finding(finding_id: str = "com-fake-sp-coverage", severity: str = "high") -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="Savings Plans coverage is low",
        description="x",
        resource=Resource(type="aws:ce:savings-plans", ids=["account"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="buy more coverage",
            confidence="high",
            action_type="manual_review",
        ),
    )


def _f(fid, domain, usd):
    return candidate(
        finding_id=fid,
        severity="high",
        title="t",
        description="d",
        resource_type="aws:x:y",
        resource_ids=["x"],
        impact_usd_monthly=usd,
        evidence_query="q",
        evidence_raw={},
        rec_summary="s",
        tags=[f"domain:{domain}"],
    )


def test_compose_headline_segments_and_dollar_first():
    findings = [
        _f("a", "coverage", 1200.0),
        _f("b", "utilization", 340.0),
        _f("c", "expiry", 210.0),
    ]
    h = runner._compose_headline(findings, "renew the lapsing plan")
    # parseIdentifiedUsd on the dashboard matches the FIRST $N/mo; it must be identified savings.
    assert h.index("1,200") < h.index("340") < h.index("210")
    assert "identified savings" in h
    assert "underutilized" in h
    assert "expiring within 45 days" in h
    assert h.endswith("renew the lapsing plan")
    assert " — " in h  # dashboard splitHeadline delimiter


def test_compose_headline_no_findings():
    assert runner._compose_headline([], None) == "No commitment findings"


def test_compose_headline_excludes_suppressed_findings():
    live = _f("a", "coverage", 100.0)
    supp = _f("b", "coverage", 900.0)
    supp.metadata = {"suppressed": True}
    h = runner._compose_headline([live, supp], None)
    # Only the live $100 counts; the suppressed $900 drops out of the dollar total AND the count.
    assert "100/mo identified savings across 1 opportunity" in h
    assert "900" not in h and "1,000" not in h


def test_run_account_partial_when_one_scanner_errors(monkeypatch):
    good = runner.PlannedScan("good", "coverage", lambda: [_f("a", "coverage", 100.0)])

    def _boom():
        raise RuntimeError("ce down")

    bad = runner.PlannedScan("bad", "utilization", _boom)
    monkeypatch.setattr(runner, "_build_plan", lambda session: [good, bad])
    run, results = run_account_no_llm(monkeypatch)
    assert run.run_status == "partial"
    assert run.summary.findings_count == 1
    assert any(r.error for r in results)


def run_account_no_llm(monkeypatch):
    # session unused because _build_plan is stubbed; pass a dummy object.
    return runner.run_account("123456789012", use_llm=False, session=object())


def test_run_records_a_check_per_planned_scan(fake_session):
    run, _ = runner.run_account("000000000000", use_llm=False, session=fake_session)
    assert run.checks is not None
    plan = runner._build_plan(fake_session)
    assert {c.name for c in run.checks} == {p.name for p in plan}


def test_a_scanner_that_throws_is_recorded_as_an_error_check(monkeypatch, fake_session):
    def boom(*a, **k):
        raise PermissionError("denied")

    monkeypatch.setattr(runner.scanners, "scan_savings_plans_coverage", boom)
    run, _ = runner.run_account("000000000000", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "savings_plans_coverage")
    assert check.status == "error"
    assert check.error_kind == "PermissionError"


def test_a_scan_with_a_real_finding_is_recorded_as_a_fail(monkeypatch, fake_session):
    """A scanner that finds something must read `fail`, with the finding's own count/severity.

    Guards against `build_check_results` being handed the wrong lists at the call site (e.g. the
    plan's raw `results` instead of the post-review/post-suppression finding lists), which would
    leave a real finding invisible to the check it belongs to.
    """
    finding = _finding()
    monkeypatch.setattr(runner.scanners, "scan_savings_plans_coverage", lambda *a, **k: [finding])
    run, _ = runner.run_account("000000000000", use_llm=False, session=fake_session)

    check = next(c for c in run.checks if c.name == "savings_plans_coverage")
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
    monkeypatch.setattr(runner.scanners, "scan_savings_plans_coverage", lambda *a, **k: [finding])
    monkeypatch.setattr(runner.suppressions_module, "load", lambda *a, **k: SuppressionFile())
    monkeypatch.setattr(
        runner.suppressions_module, "apply", lambda findings, doc, **k: ([], [], [], [])
    )
    run, _ = runner.run_account(
        "000000000000",
        use_llm=False,
        session=fake_session,
        findings_bucket="test-bucket",
    )

    check = next(c for c in run.checks if c.name == "savings_plans_coverage")
    assert check.status == "accepted"
    assert check.findings_count == 1
    assert check.worst_severity == finding.severity
