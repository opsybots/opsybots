# SPDX-License-Identifier: Apache-2.0
"""Golden-set harness for LLM judgment quality (#190).

Severity assignment IS the product, and until now nothing measured it. A prompt edit or a model
swap could regrade every finding in the fleet and every test would stay green, because the tests
mock the LLM away. This is the instrument that answers "did that change make findings better or
worse".

**How to use it**: `make golden` (all agents) or `OPSYBOTS_GOLDEN=1 pytest tests/test_golden.py`
in one agent. It calls Bedrock for real, so it is deliberately OPT-IN and NOT a CI gate: a
per-PR Bedrock bill is recurring cost for a signal that only matters when the prompt or the model
changes. Run it before and after such a change and compare.

**Why BANDS rather than exact severities.** The model runs at temperature 0.2, not 0, so an exact
expectation would fail on noise and get muted, which is worse than not having it. A band states
the range a careful reviewer would accept and fails only on a move outside it. The bands are
narrow where the rubric is objective (dollar figures) and wider where it is a judgment call.

**The bands are NOT a snapshot of current output.** Encoding today's behaviour would make this a
change-detector that ratifies whatever it found, including miscalibration; #300 turned up a real
one (the cost pillar outranking security) that such a snapshot would have frozen in place. Each
band is set from the rubric's intent and carries a `why`. Where current output sits outside its
band, that is a FINDING about the agent, not a reason to widen the band.

**What it covers, and what it cannot.** It scores the severity the customer ends up with, which
is `apply_review`'s output: the model's verdict AFTER the output contract's delta clamp and
ceiling. So a report can be green because the model was right, or because the clamp caught it
being wrong. `CaseResult.clamped` distinguishes those, and a case that is only ever right because
it was clamped is a warning, not a pass to be pleased about.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Literal, Protocol

from .output_contract import SEVERITY_PINNED_TAGS, clamp_severity, finding_ceiling, signal_bumps
from .schema import Finding, Scope, Severity
from .severity import ORDER, RANK


@dataclass(frozen=True)
class GoldenCase:
    """One expectation: the band this finding's FINAL severity must land in."""

    finding_id: str
    expect_min: Severity
    expect_max: Severity
    why: str
    #: An out-of-band severity the fleet is KNOWN to produce today, recorded rather than
    #: accommodated.
    #:
    #: The alternative to this field was widening the band until the run went green, which would
    #: have deleted the finding, or leaving the run permanently red, which trains everyone to
    #: ignore it. Neither is acceptable for the one instrument that measures judgment quality.
    #:
    #: A gap is reported on every run and never counts as a pass. It also pins the EXACT current
    #: value, so if the model later moves to a different wrong answer the case fails: this
    #: tolerates a known disagreement, not any disagreement.
    known_gap: Severity | None = None

    def contains(self, severity: Severity) -> bool:
        return RANK[self.expect_min] <= RANK[severity] <= RANK[self.expect_max]

    def band(self) -> str:
        return (
            self.expect_min
            if self.expect_min == self.expect_max
            else f"{self.expect_min}..{self.expect_max}"
        )


#: The account name a legacy single-scope fixture loads as, and the one whose cases keep a bare
#: finding_id label.
CAPTURED = "captured"


def _label(account: str, finding_id: str) -> str:
    return finding_id if account == CAPTURED else f"{account}/{finding_id}"


@dataclass(frozen=True)
class CaseResult:
    finding_id: str
    draft: Severity
    #: The severity from the LAST run. With runs > 1 read `observed` instead: a case can be in
    #: band on one sample and out on the next, and the single value hides that.
    actual: Severity
    #: One entry per run, in order. Length > 1 only when `runs` was raised.
    observed: tuple[Severity, ...]
    case: GoldenCase
    ok: bool
    #: True when the output contract had to correct the model to reach `actual`. A case that
    #: passes ONLY because of this is not evidence the model judged it well.
    clamped: bool
    #: Out of band, but at the exact value recorded as a known gap. Reported, not failed.
    gap: bool = False
    #: False when this case's reachable set is a single severity, i.e. the contract fixes the
    #: answer and no model verdict could have moved it. Such a case is still worth its place
    #: (`_vacuous` requires an exact band, so it fails if the pin comes off or the draft moves)
    #: but its pass is evidence the CONTRACT held, not that the model judged well. Counted
    #: separately so a clean pass rate cannot be read as calibration it did not measure (#455).
    model_graded: bool = True
    #: The fixture account this case belongs to. Last, with a default, so every existing
    #: construction keeps working.
    account: str = CAPTURED

    @property
    def label(self) -> str:
        """The bare finding_id for the captured account, else `account/finding_id`."""
        return _label(self.account, self.finding_id)

    @property
    def unstable(self) -> bool:
        """The model did not answer the same way every run."""
        return len(set(self.observed)) > 1

    def line(self) -> str:
        mark = "GAP " if self.gap else ("ok  " if self.ok else "FAIL")
        clamp = "  [clamped]" if self.clamped else ""
        got = self.actual if not self.unstable else "/".join(self.observed)
        flap = "  [unstable]" if self.unstable else ""
        return (
            f"  {mark} {self.label:<48} draft={self.draft:<8} "
            f"got={got:<8} want={self.case.band()}{clamp}{flap}"
        )


@dataclass(frozen=True)
class GoldenReport:
    agent_id: str
    results: list[CaseResult]
    #: Labels (see `CaseResult.label`) of the cases the model returned NO verdict for.
    #:
    #: Tracked separately, and derived from the review rather than from the final findings,
    #: because `apply_review` deliberately keeps an unreviewed candidate at its draft severity,
    #: unless it carries a signal, which the contract bumps mechanically with no model verdict
    #: needed. Scoring that draft would report "in band" for a finding the model never actually
    #: judged, which is the golden set silently measuring nothing.
    missing: list[str]
    #: Labels of the cases the model reviewed but that did not survive into the output, i.e. it
    #: judged them false positives. Also not a pass: the case asserts a severity, and there is none.
    dropped: list[str]
    #: Every contract violation raised across every run, summed by rule id.
    #:
    #: This run is the only place the output contract meets real model output, and it used to
    #: read `outcome.violations` for the two severity rules and discard the rest. For any rule
    #: whose false-positive rate can only be established against live output (the offline suite
    #: can only prove a rule fires on strings it is handed), that made the one instrument that
    #: could measure it throw the measurement away.
    violations: dict[str, int] = field(default_factory=dict)

    @property
    def failures(self) -> list[CaseResult]:
        """Cases that are out of band and NOT a recorded known gap. These fail the run."""
        return [r for r in self.results if not r.ok and not r.gap]

    @property
    def gaps(self) -> list[CaseResult]:
        return [r for r in self.results if r.gap]

    @property
    def unstable(self) -> list[CaseResult]:
        return [r for r in self.results if r.unstable]

    @property
    def clamped(self) -> list[CaseResult]:
        return [r for r in self.results if r.clamped]

    @property
    def moved(self) -> list[CaseResult]:
        return [r for r in self.results if r.actual != r.draft]

    @property
    def model_graded(self) -> list[CaseResult]:
        """Cases the model could actually have got wrong."""
        return [r for r in self.results if r.model_graded]

    def summary(self) -> str:
        n = len(self.results)
        passed = sum(1 for r in self.results if r.ok)
        parts = [
            f"{self.agent_id}: {passed}/{n} in band ({len(self.model_graded)} of {n} model-graded)"
        ]
        if self.gaps:
            parts.append(f"{len(self.gaps)} known gap(s)")
        if self.moved:
            parts.append(f"{len(self.moved)} moved off draft")
        if self.unstable:
            parts.append(f"{len(self.unstable)} unstable across runs")
        if self.clamped:
            parts.append(f"{len(self.clamped)} needed the contract clamp")
        if self.missing:
            parts.append(f"{len(self.missing)} MISSING from the review")
        if self.dropped:
            parts.append(f"{len(self.dropped)} DROPPED as false positives")
        return ", ".join(parts)

    def detail(self) -> str:
        lines = [self.summary()]
        if self.violations:
            lines.append("  contract violations across all runs:")
            lines.extend(f"    {rule}: {n}" for rule, n in sorted(self.violations.items()))
        lines.extend(r.line() for r in self.results)
        lines.extend(
            f"  MISSING {fid} (the model returned no verdict for it)" for fid in self.missing
        )
        lines.extend(
            f"  DROPPED {fid} (the model judged it a false positive)" for fid in self.dropped
        )
        for r in self.gaps:
            lines.append(f"  known gap: {r.label} -> {r.actual}. {r.case.why}")
        return "\n".join(lines)


class ReviewFn(Protocol):
    """`review_findings_with_llm`, which every agent's `agent.py` exposes identically."""

    def __call__(self, candidates: list[Finding], scope: Scope) -> tuple[object, dict]: ...


@dataclass(frozen=True)
class GoldenAccount:
    """One account's worth of fixture: its own scope, candidates and expectations.

    Each account is reviewed in its own model call, so one account's findings never sit in the
    context of another's.
    """

    name: str
    source: Literal["captured", "scenarios"]
    scope: Scope
    candidates: list[Finding]
    cases: list[GoldenCase]


@dataclass
class GoldenFixture:
    accounts: list[GoldenAccount]


_SOURCES = ("captured", "scenarios")


def _load_account(path: str | Path, raw: dict, name: str, source: str) -> GoldenAccount:
    where = f"{path}: account {name!r}"
    if source not in _SOURCES:
        raise ValueError(f"{where}: unknown source {source!r}, expected one of {list(_SOURCES)}.")
    candidates = [Finding.model_validate(c) for c in raw["candidates"]]
    seen: set[str] = set()
    for c in candidates:
        if c.finding_id in seen:
            raise ValueError(f"{where}: duplicate finding_id {c.finding_id!r} among candidates.")
        seen.add(c.finding_id)
    cases = [
        GoldenCase(
            finding_id=c["finding_id"],
            expect_min=c["expect_min"],
            expect_max=c["expect_max"],
            why=c["why"],
            known_gap=c.get("known_gap"),
        )
        for c in raw["expectations"]
    ]
    orphans = sorted({c.finding_id for c in cases} - seen)
    if orphans:
        raise ValueError(
            f"{where}: expectations reference finding_ids with no candidate: {orphans}. "
            "A renamed candidate must have its expectation renamed with it, or the set is "
            "silently scoring nothing."
        )
    for case in cases:
        if RANK[case.expect_min] > RANK[case.expect_max]:
            raise ValueError(
                f"{where}: {case.finding_id} has an inverted band "
                f"({case.expect_min}..{case.expect_max}), which can never pass."
            )
    return GoldenAccount(
        name=name,
        source=source,  # type: ignore[arg-type]
        scope=Scope.model_validate(raw["scope"]),
        candidates=candidates,
        cases=cases,
    )


def load_fixture(path: str | Path) -> GoldenFixture:
    """Read an agent's golden fixture, in either shape.

    A file with an `accounts` list holds one entry per account, each naming its `source`. A file
    without one is the legacy shape (top-level scope, candidates and expectations) and loads as a
    single account named `captured`.

    Candidates and expectations live in ONE file on purpose. Split across two, a renamed
    finding_id silently drops its expectation and the set gets quietly weaker rather than
    failing; `load_fixture` refuses that here instead, per account.
    """
    data = json.loads(Path(path).read_text())
    if "accounts" not in data:
        return GoldenFixture(accounts=[_load_account(path, data, CAPTURED, "captured")])
    accounts: list[GoldenAccount] = []
    names: set[str] = set()
    for raw in data["accounts"]:
        name = raw["name"]
        if name in names:
            raise ValueError(f"{path}: duplicate account name {name!r}.")
        names.add(name)
        # Never defaulted: the capture rewrites every "scenarios" account and drops one with no
        # scenarios left, so a hand-added account read as "scenarios" would be silently deleted.
        if "source" not in raw:
            raise ValueError(
                f"{path}: account {name!r} has no source; say which it is, one of {list(_SOURCES)}."
            )
        accounts.append(_load_account(path, raw, name, raw["source"]))
    return GoldenFixture(accounts=accounts)


# The org context every agent's regulated golden run uses.
#
# `ORG_CONTEXT` is read from the ENVIRONMENT by `config.org_context()` and woven into each
# agent's system prompt, where it shapes compliance-severity reasoning. It is not fixture data,
# which is why the regulated path needs no constructed fixture: the captured candidates are the
# same, and only the context the model reads them in changes (#455).
#
# Named and specific on purpose. A vague string ("a regulated company") gives the model nothing
# to reason from and the run resolves to roughly the neutral posture while still looking like
# coverage.
REGULATED_ORG_CONTEXT = (
    "Meridian Health Partners, a HIPAA-regulated telehealth provider whose AWS account "
    "processes and stores electronic protected health information (ePHI)"
)


def reachable_severities(agent_id: str, candidate: Finding) -> set[Severity]:
    """Every final severity this candidate can end up with, over all possible model verdicts.

    Derived by driving the shipped contract rather than restating its rules, so a change to
    MAX_DELTA, MAX_SEVERITY, SIGNAL_BUMPS or a scanner's ceiling re-derives this on the next run.
    Restating them here would let the guard and the contract drift, which is the class of defect
    this exists to catch.
    """
    if SEVERITY_PINNED_TAGS.intersection(candidate.tags):
        return {candidate.severity}
    steps, cap = signal_bumps(agent_id, candidate)
    ceiling = finding_ceiling(candidate)
    return {
        clamp_severity(agent_id, candidate.severity, assigned, ceiling, steps, cap)[0]
        for assigned in ORDER
    }


def run_golden(
    agent_id: str,
    fixture: GoldenFixture,
    review_fn: ReviewFn,
    apply_review: Callable[[str, list[Finding], object], object],
    runs: int = 1,
) -> GoldenReport:
    """Send the fixture's candidates through the agent's real LLM review and score the result.

    `apply_review` is passed in rather than imported so this scores exactly what the RUNNER
    produces, contract enforcement included, rather than the raw model verdict the customer
    never sees.

    `runs` > 1 repeats the whole review and records every answer. Worth paying for when the
    question is "did this model or prompt change help", because the model runs at temperature
    0.2 and a case sitting on a band edge can pass on one sample and fail on the next: one such
    case was found here answering `high` on roughly two runs in five and `medium` otherwise. A
    single sample is a smoke test; a comparison wants several. A case is out of band if ANY run
    put it there, so raising `runs` can only reveal instability, never hide it.
    """
    runs = max(1, runs)
    results: list[CaseResult] = []
    missing: list[str] = []
    dropped: list[str] = []
    all_violations: dict[str, int] = {}

    for account in fixture.accounts:
        per_run: list[dict[str, Severity]] = []
        reviewed_all: list[set[str]] = []
        clamped_runs: list[bool] = []
        drafts: dict[str, Severity] = {f.finding_id: f.severity for f in account.candidates}
        by_id: dict[str, Finding] = {f.finding_id: f for f in account.candidates}

        for _ in range(runs):
            review, _metrics = review_fn(account.candidates, account.scope)
            outcome = apply_review(agent_id, account.candidates, review)
            per_run.append({f.finding_id: f.severity for f in outcome.findings})
            # From the REVIEW, not from the findings. apply_review keeps an unreviewed candidate
            # at its draft severity, unless it carries a signal, which the contract bumps
            # mechanically, so the findings always contain every candidate and asking them "did
            # the model judge this?" always answers yes. Scoring the draft in that case reports
            # "in band" for a verdict that was never given.
            reviewed_all.append({r.finding_id for r in getattr(review, "finding_reviews", [])})
            violations = getattr(outcome, "violations", {}) or {}
            clamped_runs.append(
                bool(
                    violations.get("severity-out-of-band")
                    or violations.get("severity-above-ceiling")
                    or violations.get("severity-above-finding-ceiling")
                )
            )
            # Summed across accounts and runs rather than kept per run: the same fixture is
            # reviewed once per account per run, and a rate needs the total.
            for rule, n in violations.items():
                all_violations[rule] = all_violations.get(rule, 0) + n

        for case in account.cases:
            label = _label(account.name, case.finding_id)
            if any(case.finding_id not in reviewed for reviewed in reviewed_all):
                missing.append(label)
                continue
            if any(final.get(case.finding_id) is None for final in per_run):
                dropped.append(label)
                continue
            observed = tuple(final[case.finding_id] for final in per_run)
            draft = drafts[case.finding_id]
            # Out of band if ANY run put it there: intermittently wrong is still wrong, and the
            # alternative (majority vote) would hide exactly the boundary cases worth knowing
            # about.
            out_of_band = [sev for sev in observed if not case.contains(sev)]
            results.append(
                CaseResult(
                    finding_id=case.finding_id,
                    draft=draft,
                    actual=observed[-1],
                    observed=observed,
                    case=case,
                    ok=not out_of_band,
                    # Tolerated only when EVERY out-of-band answer is the exact recorded value,
                    # so a move to some other wrong answer still fails.
                    gap=bool(out_of_band) and all(sev == case.known_gap for sev in out_of_band),
                    # Per-run rather than per-finding: apply_review counts violations by RULE,
                    # not by finding, so this marks that the run needed the clamp somewhere, and
                    # only for findings the model actually moved. Narrowing it to the exact
                    # finding would need apply_review to report per-id, which it deliberately
                    # does not.
                    clamped=any(clamped_runs) and any(sev != draft for sev in observed),
                    # Derived from the shipped contract via the same helper `_vacuous` uses, so a
                    # change to a ceiling, a bump or a pinned tag re-derives this rather than
                    # leaving a stale hand-maintained flag behind.
                    model_graded=len(reachable_severities(agent_id, by_id[case.finding_id])) > 1,
                    account=account.name,
                )
            )
    return GoldenReport(
        agent_id=agent_id,
        results=results,
        missing=missing,
        dropped=dropped,
        violations=all_violations,
    )
