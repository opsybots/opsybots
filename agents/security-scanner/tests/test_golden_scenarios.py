# SPDX-License-Identifier: BUSL-1.1
"""The scenario-built golden accounts are what the scanners emit today (#455).

Offline, no Bedrock. `golden.json`'s scenario-built accounts are captured from the scenarios in
`golden_scenarios/`, run through this agent's real plan (`golden_capture.py`). When a scanner's
wording, draft severity or finding id moves, these candidates go stale and the golden set would
go on grading a candidate no scanner emits; the first test fails instead, naming the command that
recaptures them. The expectations are hand-written from the rubric and never recaptured.
"""

from pathlib import Path

from opsybots_agents.golden import load_fixture
from opsybots_agents.golden_scenarios import stale_accounts

TESTS = Path(__file__).parent

# The signal-bearing finding types no captured account could produce (#455 stage 2), by their
# region-free id. Each must have at least one scenario-built case.
TARGETED = {
    "sec-s3-public-policy",
    "sec-s3-no-default-encryption",
    "sec-guardduty-not-enabled",
    "sec-vpc-no-flow-logs",
    "sec-config-not-enabled",
    "sec-config-recorder-issues",
    "sec-cloudtrail-no-multiregion",
    "sec-cloudtrail-posture",
    "sec-kms-no-rotation",
    "sec-rds-no-backup",
    "sec-rds-no-deletion-protection",
    "sec-rds-public",
    "sec-rds-unencrypted",
    "sec-ec2-imdsv1",
    "sec-elb-deprecated-tls",
    "sec-apigw-api-deprecated-tls",
    "sec-apigw-domain-deprecated-tls",
    "sec-elasticache-no-transit-encryption",
    "sec-elasticache-cluster-no-transit-encryption",
}


def _scenario_accounts():
    return [a for a in load_fixture(TESTS / "golden.json").accounts if a.source == "scenarios"]


def test_the_scenario_built_golden_accounts_match_what_the_scanners_emit_today():
    stale = stale_accounts(TESTS)
    assert not stale, f"run `make golden-capture AGENT=security-scanner`; stale: {stale}"


def test_every_targeted_type_has_a_scenario_built_case():
    ids = {c.finding_id for a in _scenario_accounts() for c in a.cases}
    missing = TARGETED - {i.removesuffix("-us-east-1") for i in ids}
    assert not missing, f"targeted types with no scenario-built case: {sorted(missing)}"


def test_every_scenario_built_candidate_has_an_expectation():
    # The spec puts this rule on the currency test; TestShippedFixtures checks every account too.
    accounts = _scenario_accounts()
    assert accounts, "no scenario-built accounts in golden.json"
    for a in accounts:
        assert {c.finding_id for c in a.cases} == {f.finding_id for f in a.candidates}, a.name
