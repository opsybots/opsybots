# SPDX-License-Identifier: Apache-2.0
from commitment_scanner.scanners import candidate, parse_money


def test_parse_money_handles_strings_none_and_empty():
    assert parse_money("123.45") == 123.45
    assert parse_money(10) == 10.0
    assert parse_money(None) == 0.0
    assert parse_money("") == 0.0
    assert parse_money("not-a-number") == 0.0


def test_candidate_sets_rounded_dollar_impact_and_region():
    f = candidate(
        finding_id="x-1",
        severity="high",
        title="t",
        description="d",
        resource_type="aws:savingsplans:coverage",
        resource_ids=["COMPUTE_SP"],
        impact_usd_monthly=123.456,
        evidence_query="q",
        evidence_raw={"k": "v"},
        rec_summary="do the thing",
        tags=["savings-plan"],
    )
    assert f.finding_id == "x-1"
    assert f.recommendation.estimated_impact_usd_monthly == 123.46
    assert f.resource.region == "us-east-1"
    assert f.recommendation.action_type == "manual_review"
