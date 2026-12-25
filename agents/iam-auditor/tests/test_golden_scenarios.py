# SPDX-License-Identifier: Apache-2.0
"""The scenario-built golden accounts are what the scanners emit today (#455).

Offline, no Bedrock. `golden.json`'s scenario-built accounts are captured from the scenarios in
`golden_scenarios/`, run through this agent's real plan (`golden_capture.py`), which goes through
`scanners.build_context` the way the runner does. When a scanner's wording, draft severity or
finding id moves, these candidates go stale and the golden set would go on grading a candidate no
scanner emits; the first test fails instead, naming the command that recaptures them. The
expectations are hand-written from the rubric and never recaptured.
"""

from pathlib import Path

from opsybots_agents.golden import load_fixture
from opsybots_agents.golden_scenarios import (
    Scenario,
    ScenarioSession,
    load_adapter,
    load_baseline,
    stale_accounts,
)

TESTS = Path(__file__).parent

# The signal-bearing finding types no captured account could produce (#455 stage 2). Each must
# have at least one scenario-built case. iam-auditor's findings are account-global, so the ids
# carry no region suffix.
TARGETED = {
    "iam-root-recent-login",
    "iam-root-mfa-disabled",
    "iam-root-access-keys-present",
    "iam-root-old-signing-cert",
    "iam-password-policy-missing",
    "iam-password-policy-weak",
    "iam-users-no-mfa",
    "iam-roles-cross-account-no-externalid",
    "iam-inline-wildcard-admin",
}


def _scenario_accounts():
    return [a for a in load_fixture(TESTS / "golden.json").accounts if a.source == "scenarios"]


def test_the_scenario_built_golden_accounts_match_what_the_scanners_emit_today():
    stale = stale_accounts(TESTS)
    assert not stale, f"run `make golden-capture AGENT=iam-auditor`; stale: {stale}"


def test_every_targeted_type_has_a_scenario_built_case():
    ids = {c.finding_id for a in _scenario_accounts() for c in a.cases}
    missing = TARGETED - ids
    assert not missing, f"targeted types with no scenario-built case: {sorted(missing)}"


def test_every_scenario_built_candidate_has_an_expectation():
    # The spec puts this rule on the currency test; TestShippedFixtures checks every account too.
    accounts = _scenario_accounts()
    assert accounts, "no scenario-built accounts in golden.json"
    for a in accounts:
        assert {c.finding_id for c in a.cases} == {f.finding_id for f in a.candidates}, a.name


def test_the_baseline_alone_builds_a_context_with_no_errors_or_refusals():
    """Every scenario runs over `_baseline.json`, and `build_context` prefetches for every check
    whatever checks a scenario names, so the baseline must answer each of those reads cleanly
    on its own. A prefetch error or a stored refusal here would surface in every scenario as a
    failed capture naming the wrong scenario; an unanswered call would mean the baseline is not
    a whole account."""
    baseline = load_baseline(TESTS / "golden_scenarios" / "_baseline.json")
    nothing = Scenario(
        name="baseline-only",
        account="baseline-only",
        region="us-east-1",
        checks=("root_account",),
        why="The baseline's answers and nothing else.",
        responses={},
    )
    session = ScenarioSession(nothing, baseline)

    ctx = load_adapter(TESTS).context_for(nothing, session)

    assert ctx.prefetch_errors == {}
    assert ctx.refusals == {}
    assert session.unanswered == []
