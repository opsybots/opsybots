# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cause an outage, lose data or an address, or cannot be undone,
end with a warning that says so."""

import json
from datetime import datetime, timedelta, timezone

import pytest
from opsybots_agents.output_contract import bump_candidates
from opsybots_agents.schema import Finding

from commitment_scanner import runner
from commitment_scanner.agent import _candidate_payload
from commitment_scanner.scanners.coverage import (
    scan_database_coverage,
    scan_savings_plans_coverage,
)
from commitment_scanner.scanners.expiry import scan_rds_ri_expiry, scan_savings_plans_expiry
from commitment_scanner.scanners.utilization import scan_rds_ri_utilization

_SAVINGS_PLAN = "A Savings Plan cannot be canceled. Only one of $100 an hour or less can be returned, within 7 days of purchase and in the same calendar month."

WARNINGS = {
    "commitment-coverage-compute-sp": _SAVINGS_PLAN,
    "commitment-coverage-ec2-sp": _SAVINGS_PLAN,
    "commitment-coverage-database": (
        "Neither a Reserved Instance nor a Savings Plan can be canceled. Only a Savings Plan of $100 an hour or less can be returned, within 7 days of purchase and in the same calendar month."
    ),
    "commitment-expiry-sp-sp-0a1b2c3d": (
        "A Savings Plan cannot be canceled once it starts, so queue the replacement to begin when the current one ends, or you pay for both until it does."
    ),
    "commitment-expiry-rds-ri-orders-ri": (
        "A Reserved Instance cannot be canceled, so buy the replacement close to the end of the current one, or you pay for both until it ends."
    ),
    "commitment-utilization-rds-ri": (
        "Changing a database's instance class to fit a reservation interrupts the database, and turning off Multi-AZ to fit one gives up its standby."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


class _CostExplorer:
    """Recommends every Savings Plan asked for, and an RDS reservation, unless told not to."""

    def __init__(self, ri=True, plan=True):
        self._ri = ri
        self._plan = plan

    def get_savings_plans_purchase_recommendation(self, **kwargs):
        summary = (
            {"EstimatedMonthlySavingsAmount": "90.0", "HourlyCommitmentToPurchase": "0.40"}
            if self._plan
            else {}
        )
        return {
            "SavingsPlansPurchaseRecommendation": {
                "SavingsPlansPurchaseRecommendationSummary": summary
            }
        }

    def get_paginator(self, name):
        assert name == "get_reservation_purchase_recommendation"
        summary = {"TotalEstimatedMonthlySavingsAmount": "60.0"}
        return _Paginator(
            "Recommendations", [{"RecommendationSummary": summary}] if self._ri else []
        )


class _SavingsPlans:
    def describe_savings_plans(self, **kwargs):
        end = datetime.now(timezone.utc) + timedelta(days=20)
        plan = {"savingsPlanId": "sp-0a1b2c3d", "end": end.isoformat(), "commitment": "0.40"}
        return {"savingsPlans": [plan]}


class _ReservedRDS:
    def get_paginator(self, name):
        assert name == "describe_reserved_db_instances"
        reservation = {
            "ReservedDBInstanceId": "orders-ri",
            "State": "active",
            "StartTime": datetime.now(timezone.utc) - timedelta(days=345),
            "Duration": 365 * 86400,
            "FixedPrice": 1200.0,
        }
        return _Paginator("ReservedDBInstances", [reservation])


class _Utilization:
    def get_reservation_utilization(self, **kwargs):
        return {"Total": {"UtilizationPercentage": "60", "UnrealizedSavings": "80.0"}}


def database_candidate(ri: bool, plan: bool) -> Finding:
    (finding,) = scan_database_coverage(_CostExplorer(ri=ri, plan=plan))
    return finding


def warned_candidates() -> dict[str, Finding]:
    findings = [
        *scan_savings_plans_coverage(_CostExplorer()),
        database_candidate(ri=True, plan=True),
        *scan_savings_plans_expiry(_SavingsPlans()),
        *scan_rds_ri_expiry(_ReservedRDS()),
        *scan_rds_ri_utilization(_Utilization()),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("commitment-scanner", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    # check_recommendation guards the model's wording only, and refuses the "$" that the return
    # limit needs, so the warning is held to the house style instead.
    assert "\u2014" not in warning
    assert warning.endswith(".")
    assert warning not in json.dumps(_candidate_payload([draft]))


def test_a_reserved_instance_only_offer_never_mentions_savings_plans():
    recommendation = database_candidate(ri=True, plan=False).recommendation
    assert recommendation.warning == "A Reserved Instance cannot be canceled."
    assert "Savings Plan" not in recommendation.summary + recommendation.warning


def test_a_savings_plan_only_offer_never_mentions_reserved_instances():
    recommendation = database_candidate(ri=False, plan=True).recommendation
    assert recommendation.warning == _SAVINGS_PLAN
    assert "Reserved Instance" not in recommendation.summary + recommendation.warning


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = database_candidate(ri=True, plan=True)
    plan = runner.PlannedScan("database_coverage", "coverage", lambda: [draft])
    monkeypatch.setattr(runner, "_build_plan", lambda session: [plan])
    run, _results = runner.run_account("111122223333", use_llm=use_llm, session=object())
    (finding,) = run.findings
    return finding.recommendation.summary, (
        f"{draft.recommendation.summary} {WARNINGS['commitment-coverage-database']}"
    )


def test_a_run_without_the_model_stores_the_warning(monkeypatch):
    stored, expected = _stored_run(monkeypatch, use_llm=False)
    assert stored == expected


def test_a_run_whose_review_raises_stores_the_warning(monkeypatch):
    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)
    stored, expected = _stored_run(monkeypatch, use_llm=True)
    assert stored == expected
