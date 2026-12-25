# SPDX-License-Identifier: Apache-2.0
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

# The finding types the three scenario accounts produce, by their region-free id (the stems of
# Tasks 3 to 6). Each must have at least one scenario-built case.
TARGETED = {
    "qr-elb-classical",
    "qr-apigw-rest-classical",
    "qr-transfer-classical",
    "qr-acm-p256-chrome",
    "qr-kms-classical-encryption",
    "qr-kms-classical-signing",
    "qr-private-ca-classical",
    "qr-aws-api-classical",
    "qr-rds-postgres-upgrade",
    "qr-rds-postgres-ssl-groups",
    "qr-vpn-classical",
    "qr-opensearch-classical",
}


def _scenario_accounts():
    return [a for a in load_fixture(TESTS / "golden.json").accounts if a.source == "scenarios"]


def test_the_scenario_built_golden_accounts_match_what_the_scanners_emit_today():
    stale = stale_accounts(TESTS)
    assert not stale, f"run `make golden-capture AGENT=quantum-scanner`; stale: {stale}"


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
