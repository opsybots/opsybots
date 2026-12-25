# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import ScanRefused, record_refusal
from opsybots_agents.scanning import (
    run_error_of,
    run_status_of,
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
    assert build_check_results(results, [], []) == [
        CheckResult(name="c1", status="pass", unread={})
    ]


def test_a_check_whose_findings_survive_is_a_fail_with_the_worst_severity():
    f1 = make_finding("f1", "low", ["check:c1"])
    f2 = make_finding("f2", "critical", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[f1, f2])], [f1, f2], [f1, f2])
    assert checks[0].status == "fail"
    assert checks[0].findings_count == 2
    assert checks[0].worst_severity == "critical"
    assert checks[0].unread == {}


def test_a_fully_suppressed_check_is_accepted_not_pass():
    f1 = make_finding("f1", "high", ["check:c1"])
    checks = build_check_results([ScannerResult(name="c1", findings=[f1])], [f1], [])
    assert checks[0].status == "accepted"
    assert checks[0].worst_severity == "high"
    assert checks[0].unread == {}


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


def _denied(op: str = "ListBuckets") -> ClientError:
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "Access Denied"}}, op)


def test_run_scan_keeps_what_the_scan_recorded():
    def fn():
        record_refusal("s3:GetBucketVersioning", 2)
        return []

    r = run_scan(PlannedScan("s3_versioning", None, fn))
    assert r.error is None and r.unread == {"s3:GetBucketVersioning": 2}


def test_an_uncaught_denial_is_a_refusal_not_a_crash():
    def fn():
        raise _denied()

    r = run_scan(PlannedScan("s3_posture", None, fn))
    assert r.error is None and r.error_kind is None and r.unread == {"ListBuckets": 1}


def test_scan_refused_stops_the_scan_without_an_error():
    def fn():
        record_refusal("iam:GenerateCredentialReport")
        raise ScanRefused()

    r = run_scan(PlannedScan("users_mfa", None, fn))
    assert r.error is None and r.unread == {"iam:GenerateCredentialReport": 1}


def test_a_crash_after_a_refusal_keeps_both():
    def fn():
        record_refusal("s3:GetBucketVersioning")
        raise ValueError("boom")

    r = run_scan(PlannedScan("s3_versioning", None, fn))
    assert r.error_kind == "ValueError" and r.unread == {"s3:GetBucketVersioning": 1}


def test_throttling_is_still_a_crash():
    def fn():
        raise ClientError({"Error": {"Code": "ThrottlingException", "Message": "m"}}, "ListBuckets")

    r = run_scan(PlannedScan("s3_posture", None, fn))
    assert r.error_kind == "ClientError" and r.unread == {}


def test_a_refusal_with_no_gap_is_an_error_named_access_denied():
    [c] = build_check_results([ScannerResult(name="c1", unread={"a:B": 2})], [], [])
    assert (c.status, c.error_kind, c.unread, c.findings_count, c.worst_severity) == (
        "error",
        "AccessDenied",
        {"a:B": 2},
        0,
        None,
    )


def test_a_refusal_beside_a_found_gap_stays_a_fail_and_carries_the_record():
    f = make_finding("f1", "high", tags=["check:c1"])
    [c] = build_check_results([ScannerResult(name="c1", unread={"a:B": 1})], [f], [f])
    assert (c.status, c.unread, c.findings_count) == ("fail", {"a:B": 1}, 1)


def test_a_refusal_cannot_be_accepted_away():
    f = make_finding("f1", "high", tags=["check:c1"])
    [c] = build_check_results([ScannerResult(name="c1", unread={"a:B": 1})], [f], [])
    assert (c.status, c.error_kind) == ("error", "AccessDenied")


def test_info_findings_do_not_rescue_a_refusal():
    f = make_finding("f1", "info", tags=["check:c1"])
    [c] = build_check_results([ScannerResult(name="c1", unread={"a:B": 1})], [f], [f])
    assert c.status == "error"


def test_a_clean_pass_writes_an_empty_record_not_null():
    [c] = build_check_results([ScannerResult(name="c1")], [], [])
    assert (c.status, c.unread) == ("pass", {})


def test_a_crash_carries_its_record():
    r = ScannerResult(name="c1", error="ValueError: x", error_kind="ValueError", unread={"a:B": 1})
    [c] = build_check_results([r], [], [])
    assert (c.status, c.error_kind, c.unread) == ("error", "ValueError", {"a:B": 1})


def test_status_quirk_is_preserved():
    # Today's arithmetic, kept exactly: errors include llm_review and suppressions entries.
    errs = [ScannerResult(name="a", error="x"), ScannerResult(name="llm_review", error="y")]
    assert run_status_of(errs, 2, []) == "failure"
    assert run_status_of(errs, 3, []) == "partial"


def test_no_errors_and_no_refusals_is_success():
    assert run_status_of([], 3, [CheckResult(name="a", status="pass", unread={})]) == "success"


def test_a_refusal_alone_makes_the_run_partial():
    checks = [CheckResult(name="a", status="error", error_kind="AccessDenied", unread={"x:Y": 1})]
    assert run_status_of([], 1, checks) == "partial"


def test_a_refusal_beside_a_found_gap_still_makes_the_run_partial():
    checks = [CheckResult(name="a", status="fail", unread={"x:Y": 1})]
    assert run_status_of([], 1, checks) == "partial"


def test_every_check_refused_is_partial_never_failure():
    checks = [
        CheckResult(name=n, status="error", error_kind="AccessDenied", unread={"x:Y": 1})
        for n in "abc"
    ]
    assert run_status_of([], 3, checks) == "partial"


def test_run_error_names_each_refused_check():
    checks = [
        CheckResult(
            name="s3_versioning",
            status="error",
            error_kind="AccessDenied",
            unread={"s3:GetBucketVersioning": 3},
        ),
        CheckResult(name="kms_no_rotation", status="fail", unread={"kms:GetKeyRotationStatus": 1}),
    ]
    assert run_error_of([ScannerResult(name="x", error="ValueError: v")], checks) == (
        "x: ValueError: v; s3_versioning: refused s3:GetBucketVersioning on 3 resources; "
        "kms_no_rotation: refused kms:GetKeyRotationStatus on 1 resource"
    )


def test_several_refused_actions_on_one_check_join_sorted():
    checks = [CheckResult(name="c", status="error", unread={"c:D": 1, "a:B": 2})]
    assert run_error_of([], checks) == "c: refused a:B on 2 resources, c:D on 1 resource"


def test_run_error_is_none_with_nothing_to_say():
    assert run_error_of([], [CheckResult(name="a", status="pass", unread={})]) is None


def test_scan_refused_with_nothing_recorded_is_a_crash_not_a_pass():
    def fn():
        raise ScanRefused()

    r = run_scan(PlannedScan("a", None, fn))
    assert r.error == "ScanRefused: raised with nothing recorded"
    assert r.error_kind == "ScanRefused"
    assert r.unread == {}
