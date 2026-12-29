# SPDX-License-Identifier: Apache-2.0
"""nodejs18.x was reported twice, with disagreeing counts (#296).

The Health lens said 25 affected Lambda functions, the runtime lens said 2, and both carried
days_until -337 and eol_date 2025-09-01, so they were unambiguously the same deprecation.

The cause was not a counting bug in either lens. `lambda.list_functions` returns only $LATEST
unless FunctionVersion=ALL is passed, so the runtime lens never saw published versions, while
AWS Health counts them. Both numbers were "right" about different questions, which is exactly
why a customer could not tell which to believe.

Resolution: the runtime lens reads every version (so a version still running behind an alias is
not invisible) but still reports the FUNCTION as the remediation unit, and the Health lens
defers to it when both describe the same deprecation.
"""

from datetime import date

import pytest

from sunset_scanner.runner import _fold_health_duplicates
from sunset_scanner.scanners.runtime import scan_lambda_runtimes

NOW = date(2026, 8, 6)
TABLE = {"nodejs18.x": date(2025, 9, 1), "python3.8": date(2026, 10, 1)}


class _FakeLambdaPaginator:
    def __init__(self, pages, seen):
        self._pages = pages
        self._seen = seen

    def paginate(self, **kwargs):
        self._seen.append(kwargs)
        return iter(self._pages)


class _FakeLambda:
    """Serves list_functions as pages, recording the kwargs it was called with.

    The kwargs matter as much as the data here: reading only $LATEST is the defect, so a test
    that did not assert FunctionVersion=ALL would pass against the old behaviour.
    """

    def __init__(self, function_pages):
        self.calls: list[dict] = []
        self._pages = [{"Functions": p} for p in function_pages]

    def get_paginator(self, name):
        assert name == "list_functions"
        return _FakeLambdaPaginator(self._pages, self.calls)


def _fn(name, runtime, version="$LATEST"):
    return {"FunctionName": name, "Runtime": runtime, "Version": version}


# --- the runtime lens --------------------------------------------------------------------------


def test_published_versions_are_read_not_just_latest():
    lam = _FakeLambda([[_fn("checkout", "nodejs18.x")]])

    scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE)

    assert lam.calls == [{"FunctionVersion": "ALL"}], (
        "list_functions defaults to $LATEST only, so a version still running on a deprecated "
        "runtime behind an alias would stay invisible"
    )


def test_versions_are_aggregated_onto_their_function():
    """The remediation unit is the function. 25 version ARNs is not a checklist a customer can
    work through, and migrating one function fixes all of its versions."""
    lam = _FakeLambda(
        [
            [
                _fn("checkout", "nodejs18.x", "$LATEST"),
                _fn("checkout", "nodejs18.x", "3"),
                _fn("checkout", "nodejs18.x", "4"),
                _fn("billing", "nodejs18.x", "12"),
            ]
        ]
    )

    findings = scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE)

    assert len(findings) == 1
    assert findings[0].resource.ids == ["billing", "checkout"]
    assert findings[0].resource.total_count == 2
    assert findings[0].evidence.raw["affected_versions"] == 4
    assert findings[0].evidence.raw["versions_by_function"] == {
        "billing": ["12"],
        "checkout": ["$LATEST", "3", "4"],
    }


def test_the_title_states_the_version_count_when_it_exceeds_the_function_count():
    lam = _FakeLambda(
        [[_fn("checkout", "nodejs18.x", "$LATEST"), _fn("checkout", "nodejs18.x", "3")]]
    )

    findings = scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE)

    assert "1 Lambda function(s)" in findings[0].title
    assert "(2 published versions affected)" in findings[0].title


def test_the_title_says_nothing_extra_when_every_function_has_one_version():
    """Otherwise every finding gains a clause that restates the number beside it."""
    lam = _FakeLambda([[_fn("checkout", "nodejs18.x")]])

    findings = scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE)

    assert "published versions affected" not in findings[0].title


def test_a_function_on_a_supported_runtime_is_ignored():
    lam = _FakeLambda([[_fn("modern", "nodejs22.x"), _fn("old", "nodejs18.x")]])

    findings = scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE)

    assert [f.resource.ids for f in findings] == [["old"]]


def test_a_container_image_function_has_no_runtime_and_is_skipped():
    """Image-packaged functions report no Runtime at all, and `None in table` must not raise."""
    lam = _FakeLambda([[{"FunctionName": "image-fn", "Version": "$LATEST"}]])

    assert scan_lambda_runtimes("us-east-1", lam, now=NOW, table=TABLE) == []


# --- the Health lens deferring --------------------------------------------------------------


def _health(eol_date, code="AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT", finding_id="sun-health-x-abc"):
    from opsybots_agents.headline_audit import sample_finding

    return sample_finding(
        finding_id=finding_id,
        severity="critical",
        metadata={
            "forced": True,
            "days_until": -337,
            "eol_date": eol_date,
            "event_type_code": code,
        },
    )


def _runtime(eol_date, finding_id="sun-lambda-runtime-nodejs18.x-us-east-1"):
    from opsybots_agents.headline_audit import sample_finding

    return sample_finding(
        finding_id=finding_id,
        severity="critical",
        metadata={"forced": True, "days_until": -337, "eol_date": eol_date},
    )


def test_the_health_duplicate_is_dropped_and_its_event_folded_onto_the_survivor():
    candidates = [_health("2025-09-01"), _runtime("2025-09-01")]

    kept = _fold_health_duplicates(candidates)

    assert [f.finding_id for f in kept] == ["sun-lambda-runtime-nodejs18.x-us-east-1"]
    assert kept[0].metadata["aws_health_event"] == "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT"


def test_a_health_event_with_no_owning_finding_is_kept():
    """The whole point of the Health lens is telling a customer about things no other lens can
    see. Dropping an event just because it is a Lambda event would lose real notices."""
    candidates = [_health("2025-09-01")]

    kept = _fold_health_duplicates(candidates)

    assert [f.finding_id for f in kept] == ["sun-health-x-abc"]


def test_a_health_event_on_a_different_date_is_not_treated_as_the_same_deprecation():
    """Matching is on (event code, date). Two Lambda lifecycle events with different dates are
    different deprecations, and collapsing them would hide one."""
    candidates = [_health("2026-11-01"), _runtime("2025-09-01")]

    kept = _fold_health_duplicates(candidates)

    assert {f.finding_id for f in kept} == {
        "sun-health-x-abc",
        "sun-lambda-runtime-nodejs18.x-us-east-1",
    }


def test_an_unrelated_health_event_code_is_never_folded():
    candidates = [
        _health("2025-09-01", code="AWS_RDS_PLANNED_LIFECYCLE_EVENT"),
        _runtime("2025-09-01"),
    ]

    kept = _fold_health_duplicates(candidates)

    assert len(kept) == 2


def test_a_health_event_with_no_date_is_left_alone():
    candidates = [_health(None), _runtime("2025-09-01")]

    kept = _fold_health_duplicates(candidates)

    assert len(kept) == 2


def test_a_run_with_no_health_findings_is_returned_unchanged():
    candidates = [_runtime("2025-09-01")]

    kept = _fold_health_duplicates(candidates)

    assert kept == candidates
    assert "aws_health_event" not in (kept[0].metadata or {})


@pytest.mark.parametrize("order", [0, 1])
def test_folding_does_not_depend_on_scanner_order(order):
    pair = [_health("2025-09-01"), _runtime("2025-09-01")]
    candidates = pair if order == 0 else list(reversed(pair))

    kept = _fold_health_duplicates(candidates)

    assert [f.finding_id for f in kept] == ["sun-lambda-runtime-nodejs18.x-us-east-1"]


# --- the fold is actually WIRED into the run ---------------------------------------------------
#
# The unit tests above cover _fold_health_duplicates. They do NOT cover the one line in
# run_region that calls it: deleting that call left the whole suite green, which is the shape of
# a helper that is perfectly tested and never runs.


def test_run_region_ships_one_finding_not_two(monkeypatch):
    from sunset_scanner import runner

    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda region, session, account_id: [
            runner.PlannedScan("health", "maintenance", lambda: [_health("2025-09-01")]),
            runner.PlannedScan("runtime", "runtime", lambda: [_runtime("2025-09-01")]),
        ],
    )

    class _FakeSession:
        def client(self, *a, **k):
            return object()

    run, _ = runner.run_region("1", "us-east-1", use_llm=False, session=_FakeSession())

    assert [f.finding_id for f in run.findings] == ["sun-lambda-runtime-nodejs18.x-us-east-1"]
    assert run.summary.findings_count == 1
    assert run.findings[0].metadata["aws_health_event"] == "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT"


def test_run_region_folds_before_the_headline_is_composed(monkeypatch):
    """The headline counts findings, so folding after composing it would leave the run claiming
    a finding it does not carry, which is exactly the class #297's invariant guards."""
    from sunset_scanner import runner

    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda region, session, account_id: [
            runner.PlannedScan("health", "maintenance", lambda: [_health("2025-09-01")]),
            runner.PlannedScan("runtime", "runtime", lambda: [_runtime("2025-09-01")]),
        ],
    )

    class _FakeSession:
        def client(self, *a, **k):
            return object()

    run, _ = runner.run_region("1", "us-east-1", use_llm=False, session=_FakeSession())

    assert "1 end-of-support findings" in run.summary.headline
