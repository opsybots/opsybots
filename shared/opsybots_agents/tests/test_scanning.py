# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from opsybots_agents.scanning import (
    CHECK_TAG_PREFIX,
    PlannedScan,
    ScannerResult,
    build_check_results,
    check_name_of,
    run_scan,
)
from opsybots_agents.schema import CheckResult, Evidence, Finding, Recommendation, Resource


def make_finding(fid: str, severity: str = "medium", tags: list[str] | None = None) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=fid,
        description="d",
        resource=Resource(type="aws:ec2:volume", ids=["vol-1"]),
        evidence=Evidence(),
        recommendation=Recommendation(summary="s", confidence="high", action_type="manual_review"),
        tags=list(tags or []),
    )


def test_run_scan_tags_findings_with_the_check_name():
    scan = PlannedScan("sg_internet_exposure", None, lambda: [make_finding("f1")])
    result = run_scan(scan)
    assert result.error is None
    assert f"{CHECK_TAG_PREFIX}sg_internet_exposure" in result.findings[0].tags


def test_run_scan_also_tags_the_domain_when_given():
    scan = PlannedScan("cloudtrail_posture", "detection", lambda: [make_finding("f1")])
    result = run_scan(scan)
    assert "domain:detection" in result.findings[0].tags


def test_run_scan_does_not_duplicate_an_existing_tag():
    tagged = make_finding("f1", tags=["check:x"])
    result = run_scan(PlannedScan("x", None, lambda: [tagged]))
    assert result.findings[0].tags.count("check:x") == 1


def test_run_scan_captures_the_exception_class_separately_from_the_message():
    def boom():
        raise PermissionError("arn:aws:iam::123456789012:role/secret is denied")

    result = run_scan(PlannedScan("x", None, boom))
    assert result.error_kind == "PermissionError"
    assert result.findings == []
    assert "arn:aws:iam" in (result.error or "")  # run_error keeps the detail


def test_check_name_of_reads_the_tag():
    assert check_name_of(make_finding("f", tags=["domain:d", "check:abc"])) == "abc"
    assert check_name_of(make_finding("f", tags=["domain:d"])) is None


def test_a_check_with_no_findings_is_a_pass():
    results = [ScannerResult(name="c1", findings=[])]
    assert build_check_results(results, [], []) == [CheckResult(name="c1", status="pass")]


def test_a_check_whose_findings_survive_is_a_fail_with_the_worst_severity():
    f1 = make_finding("f1", "low", ["check:c1"])
    f2 = make_finding("f2", "critical", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[f1, f2])], [f1, f2], [f1, f2])
    assert checks[0].status == "fail"
    assert checks[0].findings_count == 2
    assert checks[0].worst_severity == "critical"


def test_a_fully_suppressed_check_is_accepted_not_pass():
    f1 = make_finding("f1", "high", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[f1])], [f1], [])
    assert checks[0].status == "accepted"
    assert checks[0].worst_severity == "high"


def test_a_partially_suppressed_check_still_fails():
    f1 = make_finding("f1", "high", ["check:c1"])
    f2 = make_finding("f2", "low", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[f1, f2])], [f1, f2], [f1])
    assert checks[0].status == "fail"
    assert checks[0].findings_count == 1


def test_a_check_whose_findings_the_llm_dropped_is_a_pass():
    """A dropped false positive is gone before this runs. That is a pass, not a fail."""
    candidate = make_finding("f1", "high", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[candidate])], [], [])
    assert checks[0].status == "pass"


def test_a_check_whose_findings_are_all_info_is_a_pass():
    """Info means informational and not actionable, so it is not a gap and must not read `fail`.

    The case that forced this: iam-auditor emits `iam-root-recent-login` at info precisely
    BECAUSE root credentials were centrally removed. Under the old rule that made
    `root-user-protected` permanently red on a correctly configured member account.
    """
    note = make_finding("f1", "info", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[note])], [note], [note])
    assert checks[0].status == "pass"
    assert checks[0].findings_count == 0
    assert checks[0].worst_severity is None


def test_an_info_finding_beside_an_actionable_one_neither_hides_nor_inflates_the_fail():
    note = make_finding("f1", "info", ["check:c1"])
    gap = make_finding("f2", "high", ["check:c1"])
    checks = build_check_results(
        [ScannerResult(name="c1", findings=[note, gap])], [note, gap], [note, gap]
    )
    assert checks[0].status == "fail"
    assert checks[0].worst_severity == "high"
    assert checks[0].findings_count == 1  # the info note is not what the fail is about


def test_an_actionable_finding_suppressed_away_is_still_accepted():
    """Suppression is untouched: the info rule must not turn an accepted gap into a pass."""
    note = make_finding("f1", "info", ["check:c1"])
    gap = make_finding("f2", "high", ["check:c1"])
    checks = build_check_results(
        [ScannerResult(name="c1", findings=[note, gap])], [note, gap], [note]
    )
    assert checks[0].status == "accepted"
    assert checks[0].worst_severity == "high"
    assert checks[0].findings_count == 1


def test_an_errored_check_is_an_error_and_carries_no_severity():
    results = [
        ScannerResult(
            name="c1", findings=[], error="PermissionError: x", error_kind="PermissionError"
        )
    ]
    checks = build_check_results(results, [], [])
    assert checks[0].status == "error"
    assert checks[0].error_kind == "PermissionError"
    assert checks[0].worst_severity is None


def test_untagged_findings_are_ignored_rather_than_misattributed():
    """The suppression notice finding carries no check tag and belongs to no check."""
    notice = make_finding("notice", "info")
    checks = build_check_results([ScannerResult(name="c1", findings=[])], [notice], [notice])
    assert checks[0].status == "pass"


def test_results_order_is_preserved():
    results = [ScannerResult(name=n, findings=[]) for n in ("c3", "c1", "c2")]
    assert [c.name for c in build_check_results(results, [], [])] == ["c3", "c1", "c2"]
