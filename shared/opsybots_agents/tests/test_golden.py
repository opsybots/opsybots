# SPDX-License-Identifier: Apache-2.0
"""The golden harness's own logic (#190). No Bedrock: the review function is injected."""

import json
import re
from dataclasses import dataclass
from pathlib import Path

import pytest

from opsybots_agents.golden import (
    CAPTURED,
    CaseResult,
    GoldenAccount,
    GoldenCase,
    GoldenFixture,
    load_fixture,
    reachable_severities,
    run_golden,
)
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Scope
from opsybots_agents.severity import RANK, SEVERITY_CEILING_KEY


def _finding(
    fid: str, severity: str, tags: list[str] | None = None, metadata: dict | None = None
) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title=f"{fid} title",
        description="x",
        resource=Resource(type="aws:s3:bucket", ids=["bucket-001"]),
        evidence=Evidence(query="q", raw=["bucket-001"]),
        recommendation=Recommendation(
            summary="do a thing", confidence="high", action_type="manual_review"
        ),
        tags=tags or [],
        metadata=metadata,
    )


@dataclass
class _Item:
    finding_id: str
    severity: str
    recommendation_summary: str = "reviewed"
    tags: list[str] = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.tags is None:
            self.tags = []


@dataclass
class _Review:
    narrative: str
    finding_reviews: list


def _apply(_agent_id, candidates, review):
    """Stand-in for output_contract.apply_review: applies verdicts with no clamping."""
    verdicts = {r.finding_id: r.severity for r in review.finding_reviews}
    out = [
        c.model_copy(update={"severity": verdicts.get(c.finding_id, c.severity)})
        for c in candidates
    ]

    @dataclass
    class _Outcome:
        findings: list
        narrative: str
        violations: dict

    return _Outcome(findings=out, narrative=review.narrative, violations={})


_SCOPE = Scope(aws_account_id="111122223333", aws_region="us-east-1", environment="prod")


def _fixture(*pairs, cases=None) -> GoldenFixture:
    candidates = [_finding(fid, sev) for fid, sev in pairs]
    return GoldenFixture(
        accounts=[
            GoldenAccount(
                CAPTURED,
                "captured",
                _SCOPE,
                candidates,
                cases or [GoldenCase(fid, "low", "high", "why") for fid, _ in pairs],
            )
        ]
    )


def _review_returning(**severities):
    def fn(candidates, scope):
        return _Review(
            narrative="n",
            finding_reviews=[_Item(fid, sev) for fid, sev in severities.items()],
        ), {}

    return fn


class TestBand:
    def test_a_band_is_inclusive_at_both_ends(self):
        case = GoldenCase("f", "medium", "high", "why")
        assert case.contains("medium") and case.contains("high")
        assert not case.contains("low") and not case.contains("critical")

    def test_a_single_level_band_renders_without_a_range(self):
        assert GoldenCase("f", "info", "info", "w").band() == "info"
        assert GoldenCase("f", "low", "high", "w").band() == "low..high"


class TestScoring:
    def test_a_severity_inside_the_band_passes(self):
        report = run_golden("a", _fixture(("f1", "low")), _review_returning(f1="medium"), _apply)
        assert report.failures == []
        assert report.results[0].actual == "medium"
        assert report.results[0].draft == "low"

    def test_a_severity_outside_the_band_fails_and_says_what_it_wanted(self):
        fx = _fixture(("f1", "low"), cases=[GoldenCase("f1", "info", "low", "small thing")])
        report = run_golden("a", fx, _review_returning(f1="critical"), _apply)
        assert [r.finding_id for r in report.failures] == ["f1"]
        assert "want=info..low" in report.failures[0].line()
        assert "got=critical" in report.failures[0].line()

    def test_a_finding_the_model_ignored_is_reported_as_MISSING_not_as_a_pass(self):
        # apply_review keeps an unreviewed candidate at its draft, unless it carries a signal that
        # the contract bumps mechanically, so the draft (or bumped) severity would silently
        # satisfy the band. Silence from the model is not evidence it agreed.
        fx = _fixture(("f1", "medium"), ("f2", "medium"))
        report = run_golden("a", fx, _review_returning(f1="medium"), _apply)
        assert report.missing == ["f2"]
        assert [r.finding_id for r in report.results] == ["f1"]

    def test_moved_counts_only_findings_whose_severity_changed(self):
        fx = _fixture(("f1", "low"), ("f2", "medium"))
        report = run_golden("a", fx, _review_returning(f1="medium", f2="medium"), _apply)
        assert [r.finding_id for r in report.moved] == ["f1"]

    def test_a_case_is_marked_clamped_only_when_the_contract_corrected_a_MOVED_finding(self):
        # A run where the contract fired should not tar findings the model left alone: those were
        # never the model's doing, and marking them would hide which verdict actually needed
        # correcting.
        def apply_with_violation(_agent_id, candidates, review):
            outcome = _apply(_agent_id, candidates, review)
            outcome.violations = {"severity-out-of-band": 1}
            return outcome

        fx = _fixture(("f1", "low"), ("f2", "medium"))
        report = run_golden(
            "a", fx, _review_returning(f1="medium", f2="medium"), apply_with_violation
        )
        assert [r.finding_id for r in report.clamped] == ["f1"]

    def test_a_case_is_marked_clamped_by_a_per_finding_ceiling_violation_too(self):
        # The per-finding severity ceiling (threat-scanner's controls/threats lenses, #377) fires
        # a DIFFERENT violation id, `severity-above-finding-ceiling`, than the delta clamp. A
        # controls or threats case at draft `high` that the model grades `critical` is only in
        # band because THIS violation corrected it, so it must show [clamped] too, or the report
        # would look like a clean pass the model actually got wrong.
        def apply_with_ceiling_violation(_agent_id, candidates, review):
            outcome = _apply(_agent_id, candidates, review)
            outcome.violations = {"severity-above-finding-ceiling": 1}
            return outcome

        fx = _fixture(("f1", "low"), ("f2", "medium"))
        report = run_golden(
            "a", fx, _review_returning(f1="medium", f2="medium"), apply_with_ceiling_violation
        )
        assert [r.finding_id for r in report.clamped] == ["f1"]

    def test_an_unclamped_run_marks_nothing_clamped(self):
        fx = _fixture(("f1", "low"))
        report = run_golden("a", fx, _review_returning(f1="high"), _apply)
        assert report.clamped == []

    def test_the_summary_reports_the_pass_count(self):
        fx = _fixture(("f1", "low"), cases=[GoldenCase("f1", "info", "low", "w")])
        report = run_golden("a", fx, _review_returning(f1="critical"), _apply)
        assert report.summary().startswith("a: 0/1 in band")


class TestFixtureLoading:
    def _write(self, tmp_path, candidates, expectations, scope=None):
        p = tmp_path / "golden.json"
        p.write_text(
            json.dumps(
                {
                    "scope": scope
                    or {
                        "aws_account_id": "111122223333",
                        "aws_region": "us-east-1",
                        "environment": "prod",
                    },
                    "candidates": [
                        json.loads(_finding(f, s).model_dump_json()) for f, s in candidates
                    ],
                    "expectations": expectations,
                }
            )
        )
        return p

    def test_loads_candidates_and_cases(self, tmp_path):
        p = self._write(
            tmp_path,
            [("f1", "low")],
            [{"finding_id": "f1", "expect_min": "low", "expect_max": "high", "why": "w"}],
        )
        fx = load_fixture(p)
        assert [c.finding_id for c in fx.accounts[0].candidates] == ["f1"]
        assert fx.accounts[0].cases[0].expect_max == "high"

    def test_an_expectation_with_no_candidate_is_refused(self, tmp_path):
        # The failure mode this prevents: a renamed candidate leaves its expectation orphaned,
        # the set silently scores one fewer case, and nothing fails.
        p = self._write(
            tmp_path,
            [("f1", "low")],
            [{"finding_id": "renamed", "expect_min": "low", "expect_max": "high", "why": "w"}],
        )
        with pytest.raises(ValueError, match="no candidate"):
            load_fixture(p)

    def test_an_inverted_band_is_refused(self, tmp_path):
        # min > max can never pass, so it would read as a permanently broken agent rather than a
        # typo in the fixture.
        p = self._write(
            tmp_path,
            [("f1", "low")],
            [{"finding_id": "f1", "expect_min": "high", "expect_max": "low", "why": "w"}],
        )
        with pytest.raises(ValueError, match="inverted band"):
            load_fixture(p)


def _shipped_fixture_paths() -> list[Path]:
    """Every agent's `golden.json`, sorted.

    One helper for all three shipped-fixture tests below, so the glob and its "did this match
    anything" guard live in exactly one place (#389): before this, only one of the three callers
    asserted the glob found anything, so a broken path or an agent tree renamed out from under it
    would have silently scored the other two as vacuously green instead of failing loudly.
    """
    root = Path(__file__).resolve().parents[3] / "agents"
    paths = sorted(root.glob("*/tests/golden.json"))
    assert paths, "no golden fixtures found; the harness would be scoring nothing"
    return paths


def _vacuous(case: GoldenCase, reachable: set[str]) -> str | None:
    """None when `case`'s band is a checkable claim about `reachable`. Otherwise, why it is not.

    Two different rules apply, chosen by the shape of `reachable` (#389):

    - **Exactly one reachable value** (a `SEVERITY_PINNED_TAGS` tag, or a ceiling and signal bump
      that collapse the set to one) means the case cannot fail on severity no matter what the
      model says. The band must equal that one value, so the case still asserts the pin holds and
      fails if the tag comes off or the scanner's draft moves.
    - **Two or more reachable values** means the band must exclude at least one of them, or every
      answer the case could give would pass.

    These do not collapse into one predicate: a band containing a singleton is always a superset
    of it, including the exact single-value band the first rule requires, so "the band covers the
    whole reachable set" would be unsatisfiable for every pinned case.

    Also guards `known_gap`: set but outside the reachable set names a value the case can never
    actually produce, so it would never match an observed severity and the case would fail
    forever for a reason invisible in the fixture diff.
    """
    if case.known_gap is not None and case.known_gap not in reachable:
        return (
            f"{case.finding_id} known_gap={case.known_gap!r} is not in its reachable set "
            f"{sorted(reachable)}"
        )
    if len(reachable) == 1:
        only = next(iter(reachable))
        if (case.expect_min, case.expect_max) != (only, only):
            return (
                f"{case.finding_id} can only produce {only}; band must be exactly {only}, got "
                f"{case.expect_min}..{case.expect_max}"
            )
        return None
    if all(case.contains(s) for s in reachable):
        return f"{case.finding_id} band covers all of {sorted(reachable)}"
    return None


class TestShippedFixtures:
    """The committed fixtures must be loadable and complete, which needs no Bedrock."""

    def test_every_shipped_fixture_parses_and_has_a_reason_per_case(self):
        for path in _shipped_fixture_paths():
            fx = load_fixture(path)
            assert fx.accounts, f"{path}: no accounts"
            for acct in fx.accounts:
                assert acct.candidates, f"{path}: {acct.name}: no candidates"
                # Every candidate is scored: an unscored candidate is dead weight in the prompt
                # that costs tokens and asserts nothing.
                scored = {c.finding_id for c in acct.cases}
                assert scored == {c.finding_id for c in acct.candidates}, (
                    f"{path}: {acct.name}: unscored candidates"
                )
                for case in acct.cases:
                    assert case.why.strip() and case.why != "TODO", (
                        f"{path}: {acct.name}: {case.finding_id} has no rationale"
                    )

    def test_a_finding_the_model_DROPPED_is_not_scored_as_a_pass_either(self):
        # apply_review can drop a finding the model called a false positive. The case asserts a
        # severity and there is none, so it must be reported rather than quietly disappearing
        # from the denominator.
        def apply_dropping_f2(_agent_id, candidates, review):
            outcome = _apply(_agent_id, candidates, review)
            outcome.findings = [f for f in outcome.findings if f.finding_id != "f2"]
            return outcome

        fx = _fixture(("f1", "medium"), ("f2", "medium"))
        report = run_golden("a", fx, _review_returning(f1="medium", f2="medium"), apply_dropping_f2)
        assert report.dropped == ["f2"]
        assert [r.finding_id for r in report.results] == ["f1"]

    def test_no_shipped_band_covers_its_whole_reachable_set(self):
        """A band that admits every answer a case can produce measures nothing (#389).

        18 of 47 cases were in this state: `coverage`/`summary` tags pin a finding to one
        severity, and a ceiling or a signal bump can collapse the set the same way, while the
        band still spanned two levels. Each cost Bedrock tokens per run and asserted nothing.

        The predicate itself is `_vacuous`, exercised directly by `TestVacuousGuard` below: this
        test only drives it, so it can only see fixtures that already pass, and a break in the
        predicate (an inverted comparison, an `elif` that should be an `if`) would go unnoticed
        here.
        """
        vacuous = []
        for path in _shipped_fixture_paths():
            agent_id = path.parts[-3]
            for acct in load_fixture(path).accounts:
                by_id = {c.finding_id: c for c in acct.candidates}
                for case in acct.cases:
                    reachable = reachable_severities(agent_id, by_id[case.finding_id])
                    msg = _vacuous(case, reachable)
                    if msg:
                        vacuous.append(f"{agent_id}/{acct.name}/{msg}")
        assert not vacuous, "bands that cannot fail:\n  " + "\n  ".join(vacuous)


# AWS's documentation account ids: the scanned account, and a foreign principal's account.
_DOCUMENTATION_ACCOUNT_IDS = {"111122223333", "444455556666"}


def test_shipped_scenarios_use_only_documentation_account_ids():
    """`agents/` ships public, so a scenario's every 12-digit id must be a documentation one.

    A scenario is synthetic AWS responses written by hand; an id copied from a real account (an
    ARN pasted from a console, a stored run) would publish it. The export's leak scan denies the
    ids it knows; this refuses every id it does not expect.
    """
    agents = Path(__file__).resolve().parents[3] / "agents"  # as _shipped_fixture_paths resolves it
    paths = sorted(agents.glob("*/tests/golden_scenarios/*.json"))
    assert paths, "no shipped scenarios found; the check would pass on nothing"
    for p in paths:
        ids = set(re.findall(r"(?<!\d)\d{12}(?!\d)", p.read_text()))
        assert ids <= _DOCUMENTATION_ACCOUNT_IDS, f"{p}: {sorted(ids - _DOCUMENTATION_ACCOUNT_IDS)}"


class TestAccounts:
    def _acct(self, name, ids, source="captured", expect=None, scope_id="111122223333"):
        return {
            "name": name,
            "source": source,
            "scope": {
                "aws_account_id": scope_id,
                "aws_region": "us-east-1",
                "environment": "prod",
            },
            "candidates": [json.loads(_finding(f, "low").model_dump_json()) for f in ids],
            "expectations": [
                {"finding_id": f, "expect_min": "low", "expect_max": "high", "why": "w"}
                for f in (expect if expect is not None else ids)
            ],
        }

    def _write(self, tmp_path, accounts):
        p = tmp_path / "golden.json"
        p.write_text(json.dumps({"accounts": accounts}))
        return p

    def test_a_legacy_fixture_loads_as_one_captured_account(self, tmp_path):
        p = tmp_path / "golden.json"
        a = self._acct("x", ["f1"])
        p.write_text(
            json.dumps(
                {
                    "scope": a["scope"],
                    "candidates": a["candidates"],
                    "expectations": a["expectations"],
                }
            )
        )
        fx = load_fixture(p)
        assert len(fx.accounts) == 1
        acct = fx.accounts[0]
        assert (acct.name, acct.source) == ("captured", "captured")
        assert acct.scope.aws_account_id == "111122223333"
        assert [c.finding_id for c in acct.candidates] == ["f1"]

    def test_an_accounts_fixture_loads_each_account_with_its_own_scope_and_cases(self, tmp_path):
        p = self._write(
            tmp_path,
            [
                self._acct("a", ["f1"]),
                self._acct("b", ["g1", "g2"], source="scenarios", scope_id="444455556666"),
            ],
        )
        fx = load_fixture(p)
        assert [a.name for a in fx.accounts] == ["a", "b"]
        assert [a.source for a in fx.accounts] == ["captured", "scenarios"]
        assert [a.scope.aws_account_id for a in fx.accounts] == ["111122223333", "444455556666"]
        assert [len(a.cases) for a in fx.accounts] == [1, 2]

    def test_the_same_finding_id_may_appear_in_two_accounts(self, tmp_path):
        p = self._write(tmp_path, [self._acct("a", ["f1"]), self._acct("b", ["f1"])])
        assert len(load_fixture(p).accounts) == 2

    def test_a_duplicate_finding_id_within_one_account_is_refused(self, tmp_path):
        p = self._write(tmp_path, [self._acct("a", ["f1", "f1"], expect=["f1"])])
        with pytest.raises(ValueError, match="duplicate finding_id"):
            load_fixture(p)

    def test_an_expectation_is_matched_only_within_its_own_account(self, tmp_path):
        p = self._write(tmp_path, [self._acct("a", ["f1"]), self._acct("b", ["f2"], expect=["f1"])])
        with pytest.raises(ValueError, match="no candidate"):
            load_fixture(p)

    def test_duplicate_account_names_are_refused(self, tmp_path):
        p = self._write(tmp_path, [self._acct("a", ["f1"]), self._acct("a", ["f2"])])
        with pytest.raises(ValueError, match="duplicate account"):
            load_fixture(p)

    def test_an_unknown_source_is_refused(self, tmp_path):
        p = self._write(tmp_path, [self._acct("a", ["f1"], source="invented")])
        with pytest.raises(ValueError, match="source"):
            load_fixture(p)

    def test_an_account_with_no_source_is_refused_naming_the_file_and_the_account(self, tmp_path):
        # Never defaulted: the capture rewrites every "scenarios" account and drops one that has
        # no scenarios, so a hand-added account read as "scenarios" would be silently deleted.
        acct = self._acct("hand-added", ["f1"])
        del acct["source"]
        p = self._write(tmp_path, [acct])
        with pytest.raises(ValueError, match=r"golden\.json: account 'hand-added'.*no source"):
            load_fixture(p)

    def test_run_golden_makes_one_review_call_per_account_per_run(self):
        scope_b = Scope(aws_account_id="444455556666", aws_region="us-east-1", environment="prod")
        fx = GoldenFixture(
            accounts=[
                GoldenAccount(
                    "a",
                    "scenarios",
                    _SCOPE,
                    [_finding("f1", "low")],
                    [GoldenCase("f1", "low", "high", "w")],
                ),
                GoldenAccount(
                    "b",
                    "scenarios",
                    scope_b,
                    [_finding("f1", "low"), _finding("f2", "low")],
                    [GoldenCase("f1", "low", "high", "w"), GoldenCase("f2", "low", "high", "w")],
                ),
            ]
        )
        calls = []

        def review(candidates, scope):
            calls.append(([c.finding_id for c in candidates], scope.aws_account_id))
            return _Review("n", [_Item(c.finding_id, "low") for c in candidates]), {}

        report = run_golden("a", fx, review, _apply, runs=3)
        assert len(calls) == 6
        assert calls.count((["f1"], "111122223333")) == 3
        assert calls.count((["f1", "f2"], "444455556666")) == 3
        assert len(report.results) == 3

    def test_a_scenario_account_case_is_labelled_account_slash_finding_id(self):
        fx = GoldenFixture(
            accounts=[
                GoldenAccount(
                    "rds",
                    "scenarios",
                    _SCOPE,
                    [_finding("f1", "low")],
                    [GoldenCase("f1", "low", "high", "w")],
                )
            ]
        )
        report = run_golden("a", fx, _review_returning(f1="low"), _apply)
        assert report.results[0].label == "rds/f1"
        assert "rds/f1" in report.results[0].line()

    def test_a_captured_case_keeps_its_bare_finding_id(self):
        report = run_golden("a", _fixture(("f1", "low")), _review_returning(f1="low"), _apply)
        result: CaseResult = report.results[0]
        assert result.account == CAPTURED
        assert result.label == "f1"

    def test_missing_and_dropped_are_labelled_by_account(self):
        def acct(name, fid):
            return GoldenAccount(
                name,
                "scenarios",
                _SCOPE,
                [_finding(fid, "low")],
                [GoldenCase(fid, "low", "high", "w")],
            )

        fx = GoldenFixture(accounts=[acct("a", "f1"), acct("b", "f2")])

        def review(candidates, scope):
            # account a: no verdict for f1; account b: verdict for f2
            items = [_Item(c.finding_id, "low") for c in candidates if c.finding_id == "f2"]
            return _Review("n", items), {}

        def apply_dropping_f2(agent_id, candidates, rev):
            outcome = _apply(agent_id, candidates, rev)
            outcome.findings = [f for f in outcome.findings if f.finding_id != "f2"]
            return outcome

        report = run_golden("a", fx, review, apply_dropping_f2)
        assert report.missing == ["a/f1"] and report.dropped == ["b/f2"]


class TestVacuousGuard:
    """`_vacuous` on synthetic cases, so a broken predicate cannot hide behind fixtures that
    already happen to pass it (#389: an earlier draft had this comparison inverted and nothing
    caught it, because every shipped fixture at the time satisfied both the correct and the
    inverted version)."""

    def test_a_vacuous_multi_value_band_fails(self):
        case = GoldenCase("f", "low", "high", "w")
        assert _vacuous(case, {"low", "medium", "high"}) is not None

    def test_a_strict_subset_multi_value_band_passes(self):
        case = GoldenCase("f", "medium", "high", "w")
        assert _vacuous(case, {"low", "medium", "high"}) is None

    def test_a_singleton_reachable_with_a_wider_band_fails(self):
        case = GoldenCase("f", "low", "high", "w")
        assert _vacuous(case, {"medium"}) is not None

    def test_a_singleton_reachable_with_an_exact_band_passes(self):
        case = GoldenCase("f", "medium", "medium", "w")
        assert _vacuous(case, {"medium"}) is None

    def test_a_known_gap_outside_the_reachable_set_fails(self):
        # Otherwise a typo'd known_gap, or one whose reachable set moved out from under it,
        # names a value the case can never produce and fails forever for an invisible reason.
        case = GoldenCase("f", "low", "low", "w", known_gap="critical")
        assert _vacuous(case, {"low", "medium"}) is not None

    def test_a_known_gap_inside_the_reachable_set_passes(self):
        case = GoldenCase("f", "low", "low", "w", known_gap="medium")
        assert _vacuous(case, {"low", "medium"}) is None


class TestContractViolations:
    """The golden run is the only place the contract meets real model output, and it was
    discarding almost everything it measured: `outcome.violations` was read for the two severity
    rules and thrown away otherwise.

    That matters for any rule whose false-positive rate can only be established against live
    output. The offline suite can prove a rule fires on the strings it is given; only a golden
    run can say how often it fires on what the model actually writes.
    """

    def _apply_with(self, violations):
        def apply(_agent_id, candidates, review):
            outcome = _apply(_agent_id, candidates, review)
            outcome.violations = dict(violations)
            return outcome

        return apply

    def test_a_clean_run_reports_no_violations(self):
        fx = _fixture(("f1", "medium"))
        report = run_golden("a", fx, _review_returning(f1="medium"), _apply)
        assert report.violations == {}

    def test_violations_are_surfaced_on_the_report(self):
        fx = _fixture(("f1", "medium"))
        report = run_golden(
            "a",
            fx,
            _review_returning(f1="medium"),
            self._apply_with({"recommendation-numeric-claim": 2}),
        )
        assert report.violations == {"recommendation-numeric-claim": 2}

    def test_violations_accumulate_across_repeated_runs(self):
        """`runs=N` re-reviews the same fixture, so a rate needs the total, not the last run."""
        fx = _fixture(("f1", "medium"))
        report = run_golden(
            "a",
            fx,
            _review_sequence("medium", "medium", "medium"),
            self._apply_with({"recommendation-em-dash": 1}),
            runs=3,
        )
        assert report.violations == {"recommendation-em-dash": 3}

    def test_violations_appear_in_the_detail_output(self):
        """The report is read by a human comparing before and after a prompt change, so a
        counter nobody prints is a counter nobody sees."""
        fx = _fixture(("f1", "medium"))
        report = run_golden(
            "a",
            fx,
            _review_returning(f1="medium"),
            self._apply_with({"recommendation-numeric-claim": 1}),
        )
        assert "recommendation-numeric-claim" in report.detail()


class TestKnownGaps:
    """A recorded gap is tolerated, reported, and pinned to its exact value."""

    def test_a_recorded_gap_is_reported_but_does_not_fail_the_run(self):
        fx = _fixture(
            ("f1", "high"),
            cases=[GoldenCase("f1", "medium", "high", "w", known_gap="critical")],
        )
        report = run_golden("a", fx, _review_returning(f1="critical"), _apply)
        assert report.failures == []
        assert [r.finding_id for r in report.gaps] == ["f1"]
        assert "GAP " in report.gaps[0].line()

    def test_a_gap_is_NOT_counted_as_in_band(self):
        # The headline number must keep telling the truth, or recording a gap would quietly
        # improve the score and remove the reason to fix it.
        fx = _fixture(
            ("f1", "high"),
            cases=[GoldenCase("f1", "medium", "high", "w", known_gap="critical")],
        )
        report = run_golden("a", fx, _review_returning(f1="critical"), _apply)
        summary = report.summary()
        assert summary.startswith("a: 0/1 in band")
        assert "1 known gap(s)" in summary

    def test_a_DIFFERENT_wrong_answer_still_fails(self):
        # The whole point of pinning the exact value: this tolerates a known disagreement, not
        # any disagreement. A model that starts answering "info" here must be caught.
        fx = _fixture(
            ("f1", "high"),
            cases=[GoldenCase("f1", "medium", "high", "w", known_gap="critical")],
        )
        report = run_golden("a", fx, _review_returning(f1="info"), _apply)
        assert [r.finding_id for r in report.failures] == ["f1"]

    def test_a_gap_that_comes_back_INTO_band_reads_as_a_plain_pass(self):
        # When the underlying issue is fixed, the case simply passes; the stale known_gap does
        # not have to be removed first for the run to be honest.
        fx = _fixture(
            ("f1", "high"),
            cases=[GoldenCase("f1", "medium", "high", "w", known_gap="critical")],
        )
        report = run_golden("a", fx, _review_returning(f1="high"), _apply)
        assert report.failures == [] and report.gaps == []
        assert report.summary().startswith("a: 1/1 in band")


def _review_sequence(*severities):
    """A review fn that answers differently on each successive call, to model temperature."""
    calls = {"n": 0}

    def fn(candidates, scope):
        sev = severities[min(calls["n"], len(severities) - 1)]
        calls["n"] += 1
        return _Review(narrative="n", finding_reviews=[_Item("f1", sev)]), {}

    return fn


class TestMultipleRuns:
    """The model is at temperature 0.2, so a case on a band edge can pass one sample and fail
    the next. Repetition is what turns the set from a smoke test into evidence."""

    def test_every_run_is_recorded(self):
        fx = _fixture(("f1", "low"))
        report = run_golden("a", fx, _review_sequence("low", "medium", "low"), _apply, runs=3)
        assert report.results[0].observed == ("low", "medium", "low")

    def test_out_of_band_on_ANY_run_fails_even_if_most_runs_pass(self):
        # Majority vote would hide exactly the boundary cases worth knowing about.
        fx = _fixture(("f1", "low"), cases=[GoldenCase("f1", "info", "low", "w")])
        report = run_golden("a", fx, _review_sequence("low", "critical", "low"), _apply, runs=3)
        assert [r.finding_id for r in report.failures] == ["f1"]

    def test_an_inconsistent_case_is_flagged_unstable_and_shows_every_answer(self):
        fx = _fixture(("f1", "low"))
        report = run_golden("a", fx, _review_sequence("low", "medium"), _apply, runs=2)
        assert report.results[0].unstable
        assert "low/medium" in report.results[0].line()
        assert "[unstable]" in report.results[0].line()

    def test_a_consistent_case_is_not_flagged_unstable(self):
        fx = _fixture(("f1", "low"))
        report = run_golden("a", fx, _review_sequence("medium", "medium"), _apply, runs=2)
        assert not report.results[0].unstable

    def test_an_INTERMITTENT_gap_is_still_only_a_gap(self):
        # The real shape found in the fleet: one case answered `high` on some runs and stayed in
        # band on others. Recording the gap must cover the intermittent case too, or the set
        # goes red at random.
        fx = _fixture(
            ("f1", "medium"),
            cases=[GoldenCase("f1", "low", "medium", "w", known_gap="high")],
        )
        report = run_golden("a", fx, _review_sequence("medium", "high", "medium"), _apply, runs=3)
        assert report.failures == []
        assert [r.finding_id for r in report.gaps] == ["f1"]

    def test_a_gap_plus_a_DIFFERENT_wrong_answer_still_fails(self):
        fx = _fixture(
            ("f1", "medium"),
            cases=[GoldenCase("f1", "low", "medium", "w", known_gap="high")],
        )
        report = run_golden("a", fx, _review_sequence("high", "critical"), _apply, runs=2)
        assert [r.finding_id for r in report.failures] == ["f1"]

    def test_a_finding_missing_from_ANY_run_is_reported_missing(self):
        def fn(candidates, scope):
            fn.n = getattr(fn, "n", 0) + 1
            items = [_Item("f1", "medium")] if fn.n == 1 else []
            return _Review(narrative="n", finding_reviews=items), {}

        fx = _fixture(("f1", "medium"))
        report = run_golden("a", fx, fn, _apply, runs=2)
        assert report.missing == ["f1"]

    def test_a_declared_severity_ceiling_in_a_fixture_is_a_real_severity(self):
        # A typo here is silent: finding_ceiling() ignores anything unrecognised, so the ceiling
        # simply stops applying and the case would go back to failing for a reason nobody could
        # see in the diff.
        for path in _shipped_fixture_paths():
            for acct in load_fixture(path).accounts:
                for c in acct.candidates:
                    declared = (c.metadata or {}).get(SEVERITY_CEILING_KEY)
                    if declared is not None:
                        assert declared in RANK, f"{path}: {c.finding_id} ceiling {declared!r}"

    def test_a_declared_known_gap_in_a_fixture_is_a_real_severity(self):
        # Same failure mode as the ceiling above, on the other field load_fixture reads with a
        # bare .get and never validates: golden.py stores `known_gap` as whatever string the
        # JSON carries, with nothing checking it against RANK, so a typo can never match an
        # observed severity and the case would fail forever for a reason invisible in the diff.
        for path in _shipped_fixture_paths():
            for acct in load_fixture(path).accounts:
                for case in acct.cases:
                    if case.known_gap is not None:
                        assert case.known_gap in RANK, (
                            f"{path}: {case.finding_id} known_gap {case.known_gap!r}"
                        )


class TestReachableSeverities:
    def test_a_pinned_candidate_reaches_only_its_draft(self):
        c = _finding("f1", "medium", tags=["summary"])

        assert reachable_severities("threat-scanner", c) == {"medium"}

    def test_an_unpinned_candidate_reaches_its_delta_window(self):
        # threat-scanner's MAX_DELTA is 1, so a medium draft reaches low..high.
        c = _finding("f1", "medium", tags=["triage"])

        assert reachable_severities("threat-scanner", c) == {"low", "medium", "high"}

    def test_a_per_finding_ceiling_truncates_the_set(self):
        c = _finding("f1", "medium", tags=["triage"], metadata={SEVERITY_CEILING_KEY: "medium"})

        assert reachable_severities("threat-scanner", c) == {"low", "medium"}

    def test_signal_bumps_lift_the_floor(self):
        # reliability-scanner carries 2 signals, so every verdict is bumped 2 bands. An `info`
        # verdict is clamped to info and then bumped to medium, so the floor is medium, not info.
        c = _finding(
            "f1", "medium", tags=["x"], metadata={"prod_signal": True, "compliance_signal": True}
        )

        assert reachable_severities("reliability-scanner", c) == {"medium", "high", "critical"}

    def test_an_agent_wide_max_severity_truncates_the_set(self):
        c = _finding("f1", "high", tags=["x"])

        assert "critical" not in reachable_severities("cost-watchdog", c)


class TestTheHeadlineSaysHowMuchTheModelDecided:
    """ "47/47 in band" reads as fleet calibration and is not one (#455).

    Two different things inflate it. The set covers under a third of the finding types the fleet
    can emit, which is a static fact and belongs in `check-agents`. The other is visible right
    here: a case whose reachable set is a single severity cannot fail on the model's account, so
    counting its pass alongside a genuinely graded one overstates what was measured. `_vacuous`
    keeps those cases honest as PINS, and they are worth their place, but they are evidence the
    contract held rather than evidence the model judged well.

    So the summary now says how many of the passes the model could actually have got wrong.
    """

    def _pinned(self, fid, severity):
        # `coverage` is in SEVERITY_PINNED_TAGS, so the contract fixes this at its draft.
        return _finding(fid, severity, tags=["coverage"])

    def _fixture_of(self, candidates, cases):
        return GoldenFixture(
            accounts=[GoldenAccount(CAPTURED, "captured", _SCOPE, candidates, cases)]
        )

    def test_a_pinned_case_is_not_counted_as_model_graded(self):
        fx = self._fixture_of(
            [self._pinned("pinned", "info")],
            [GoldenCase("pinned", "info", "info", "pinned by the coverage tag")],
        )

        report = run_golden("a", fx, _review_returning(pinned="info"), _apply)

        assert "1/1 in band (0 of 1 model-graded)" in report.summary()

    def test_an_open_case_is_counted_as_model_graded(self):
        fx = _fixture(("open", "low"), cases=[GoldenCase("open", "low", "high", "w")])

        report = run_golden("a", fx, _review_returning(open="medium"), _apply)

        assert "1/1 in band (1 of 1 model-graded)" in report.summary()

    def test_a_mixed_fixture_reports_the_split(self):
        """The shape that made the old headline misleading: a clean pass rate over a set where
        part of the answer was never the model's to give."""
        fx = self._fixture_of(
            [self._pinned("pinned", "info"), _finding("open", "low")],
            [
                GoldenCase("pinned", "info", "info", "pinned"),
                GoldenCase("open", "low", "high", "open"),
            ],
        )

        report = run_golden("a", fx, _review_returning(pinned="info", open="medium"), _apply)

        assert "2/2 in band (1 of 2 model-graded)" in report.summary()

    def test_the_split_is_reported_even_when_everything_is_graded(self):
        """Always present, so its absence never has to be interpreted."""
        fx = _fixture(("a1", "low"), ("a2", "low"))

        report = run_golden("a", fx, _review_returning(a1="medium", a2="medium"), _apply)

        assert "(2 of 2 model-graded)" in report.summary()


class TestTheRegulatedOrgContext:
    """The regulated path is a selling point and had no golden coverage at all (#455).

    `ORG_CONTEXT` is woven into every agent's system prompt and shapes its compliance-severity
    reasoning. #455 assumed testing it needed a deliberately constructed fixture, "a departure
    from how the set is built". It does not: the value is an ENVIRONMENT VARIABLE read by
    `config.org_context()`, not fixture data, so the same captured fixtures exercise the
    regulated path with nothing more than an export.

    These two guards exist because the failure mode is silent. A regulated run that resolves to
    the neutral default still passes, still costs Bedrock tokens, and still reads like coverage,
    which is the defect class #389 and #451 both found from other directions.
    """

    def test_the_regulated_context_is_not_the_neutral_default(self):
        from opsybots_agents.config import DEFAULT_ORG_CONTEXT
        from opsybots_agents.golden import REGULATED_ORG_CONTEXT

        assert REGULATED_ORG_CONTEXT != DEFAULT_ORG_CONTEXT

    def test_it_names_a_regulated_regime_the_neutral_default_does_not(self):
        """The point is compliance-severity reasoning, so the string has to give the model
        something to reason from. A generic company name would resolve to the same posture."""
        from opsybots_agents.golden import REGULATED_ORG_CONTEXT

        assert "HIPAA" in REGULATED_ORG_CONTEXT

    def test_setting_it_is_what_the_prompt_actually_reads(self, monkeypatch):
        """Pins the mechanism the agent tests rely on. If `org_context()` ever stops reading the
        environment, every regulated golden run would quietly revert to neutral."""
        from opsybots_agents.config import org_context
        from opsybots_agents.golden import REGULATED_ORG_CONTEXT

        monkeypatch.setenv("ORG_CONTEXT", REGULATED_ORG_CONTEXT)

        assert org_context() == REGULATED_ORG_CONTEXT
