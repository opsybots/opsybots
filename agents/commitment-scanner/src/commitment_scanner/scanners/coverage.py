# SPDX-License-Identifier: Apache-2.0
"""Under-coverage lens: eligible steady-state spend running on-demand that a commitment
would discount. AWS's own purchase recommendation supplies the actionable dollars; we
compute both the 1yr-no-upfront floor and the 3yr-all-upfront ceiling for the lock-in range."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.schema import Finding

from ..severity import severity_from_monthly_usd
from ._common import candidate, is_data_unavailable, parse_money

# Report an opportunity only when the conservative (1yr no-upfront) monthly saving clears this.
COVERAGE_FLOOR_USD = 10.0

# The warning on every offer that includes a Savings Plan and no Reserved Instance.
_SAVINGS_PLAN_WARNING = (
    "A Savings Plan cannot be canceled. Only one of $100 an hour or less can be returned, within "
    "7 days of purchase and in the same calendar month."
)

# (program_key, human label, SavingsPlansType)
_SP_PROGRAMS = [
    ("compute-sp", "Compute Savings Plan", "COMPUTE_SP"),
    ("ec2-sp", "EC2 Instance Savings Plan", "EC2_INSTANCE_SP"),
]


def _sp_summary(ce, sp_type: str, term: str, payment: str) -> dict:
    try:
        resp = ce.get_savings_plans_purchase_recommendation(
            SavingsPlansType=sp_type,
            TermInYears=term,
            PaymentOption=payment,
            LookbackPeriodInDays="THIRTY_DAYS",
        )
    except ClientError as e:
        if is_data_unavailable(e):
            return {}  # no eligible usage to recommend against
        raise
    rec = resp.get("SavingsPlansPurchaseRecommendation") or {}
    return rec.get("SavingsPlansPurchaseRecommendationSummary") or {}


def scan_savings_plans_coverage(ce) -> list[Finding]:
    findings: list[Finding] = []
    for key, label, sp_type in _SP_PROGRAMS:
        floor = _sp_summary(ce, sp_type, "ONE_YEAR", "NO_UPFRONT")
        floor_monthly = parse_money(floor.get("EstimatedMonthlySavingsAmount"))
        if floor_monthly < COVERAGE_FLOOR_USD:
            continue
        ceil = _sp_summary(ce, sp_type, "THREE_YEARS", "ALL_UPFRONT")
        ceil_monthly = parse_money(ceil.get("EstimatedMonthlySavingsAmount"))
        hourly = parse_money(floor.get("HourlyCommitmentToPurchase"))
        on_demand = parse_money(floor.get("CurrentOnDemandSpend"))
        findings.append(
            candidate(
                finding_id=f"commitment-coverage-{key}",
                severity=severity_from_monthly_usd(floor_monthly),
                title=f"Uncommitted {label} spend: save up to ${ceil_monthly:,.0f}/mo",
                description=(
                    f"Steady-state on-demand usage is eligible for a {label}. A 1-year no-upfront "
                    f"commitment of ${hourly:.2f}/hr saves about ${floor_monthly:,.0f}/mo; a 3-year "
                    f"all-upfront commitment saves about ${ceil_monthly:,.0f}/mo (deeper lock-in)."
                ),
                resource_type="aws:savingsplans:coverage",
                resource_ids=[sp_type],
                impact_usd_monthly=floor_monthly,
                evidence_query=(
                    f"ce.get_savings_plans_purchase_recommendation(SavingsPlansType={sp_type})"
                ),
                evidence_raw={"one_year_no_upfront": floor, "three_year_all_upfront": ceil},
                rec_summary=(
                    f"Purchase a {label} (1yr no-upfront about ${hourly:.2f}/hr) to cover "
                    f"steady-state usage; weigh the 3-year option for a deeper discount."
                ),
                rec_warning=_SAVINGS_PLAN_WARNING,
                tags=["savings-plan", "under-coverage"],
                metadata={
                    "one_year_monthly_savings_usd": round(floor_monthly, 2),
                    "three_year_monthly_savings_usd": round(ceil_monthly, 2),
                    "current_on_demand_spend_usd": round(on_demand, 2),
                },
            )
        )
    return findings


def _rds_summary(ce, term: str, payment: str) -> tuple[dict, int]:
    try:
        recs: list[dict] = []
        for page in ce.get_paginator("get_reservation_purchase_recommendation").paginate(
            Service="Amazon Relational Database Service",
            TermInYears=term,
            PaymentOption=payment,
            LookbackPeriodInDays="THIRTY_DAYS",
        ):
            recs.extend(page.get("Recommendations") or [])
    except ClientError as e:
        if is_data_unavailable(e):
            return {}, 0  # no eligible usage to recommend against
        raise
    # First recommendation only, and #295 settled WHY rather than leaving it assumed.
    #
    # The worry was that NextPageToken walks the RecommendationDetails rows inside one
    # recommendation, re-sending the same RecommendationSummary on each page, so summing would
    # report a multiple of the real savings. That premise is wrong. botocore's service model,
    # generated from AWS's own API definition, documents PageSize as "the number of
    # RECOMMENDATIONS returned in a single response object", and each RecommendationSummary as
    # a summary of "this recommendation". Pagination walks the Recommendations LIST; distinct
    # recommendations never share a summary, so the multiply-by-page-count hazard cannot occur.
    #
    # A ReservationPurchaseRecommendation also echoes AccountScope, LookbackPeriodInDays,
    # TermInYears, PaymentOption and ServiceSpecification, every one of which this call pins,
    # so only one combination can come back. Measured live on two accounts, 30 queries across
    # 7 services and all 3 account scopes with PageSize=1: every response held 0 or 1
    # recommendation and not one returned a NextPageToken.
    #
    # So recs[0] is the whole answer and summing would return the same number. It stays recs[0]
    # rather than becoming a sum because the failure directions are not symmetric: this value
    # becomes impact_usd_monthly, the headline $X/mo and the dashboard's cost-pillar rollup, and
    # under-reporting savings is recoverable while inflating them is a claim we made to a
    # customer. The count is returned alongside so a response that ever breaks the observed
    # shape is visible in the finding's evidence instead of being silently discarded.
    #
    # The pagination above is still required: page one can carry no recommendations at all.
    summary = (recs[0].get("RecommendationSummary") if recs else {}) or {}
    return summary, len(recs)


def _database_sp_summary(ce) -> dict:
    """Database Savings Plans are sold on ONE term only: 1 year, no upfront (Savings Plans FAQ).
    There is no 3-year or upfront variant to price a ceiling with."""
    return _sp_summary(ce, "DATABASE_SP", "ONE_YEAR", "NO_UPFRONT")


def scan_database_coverage(ce) -> list[Finding]:
    """One finding for steady-state DATABASE spend, comparing the two ways to commit it.

    An RDS Reserved Instance and a Database Savings Plan cannot both apply to the same workload
    (AWS: for the same workload, you cannot combine Database Savings Plans with RDS Reserved
    Instances), and each purchase recommendation assumes it covers the whole eligible base.
    Summing them would count the same spend twice, so the finding counts the LARGER of the two
    1-year no-upfront figures, which are the same term and payment option on both sides. A mix of
    the two could beat that, but no API prices a mix, and under-reporting is recoverable where
    inflating is a claim made to a customer (#295).

    The Database plan recommendation breaks down by Region, instance family and account, not by
    service, so its figure may include DynamoDB, ElastiCache or other spend the RDS figure does
    not. The description says so rather than implying the two numbers price the same base.
    """
    ri_1yr_summary, ri_1yr_recs = _rds_summary(ce, "ONE_YEAR", "NO_UPFRONT")
    ri_1yr = parse_money(ri_1yr_summary.get("TotalEstimatedMonthlySavingsAmount"))
    has_ri = ri_1yr >= COVERAGE_FLOOR_USD
    ri_3yr_summary, ri_3yr_recs = (
        _rds_summary(ce, "THREE_YEARS", "ALL_UPFRONT") if has_ri else ({}, 0)
    )
    ri_3yr = parse_money(ri_3yr_summary.get("TotalEstimatedMonthlySavingsAmount"))

    sp_summary = _database_sp_summary(ce)
    sp_1yr = parse_money(sp_summary.get("EstimatedMonthlySavingsAmount"))
    sp_hourly = parse_money(sp_summary.get("HourlyCommitmentToPurchase"))
    has_sp = sp_1yr >= COVERAGE_FLOOR_USD

    if not (has_ri or has_sp):
        return []

    ri_counted = ri_1yr if has_ri else 0.0
    sp_counted = sp_1yr if has_sp else 0.0
    counted = max(ri_counted, sp_counted)
    counted_option = "rds_ri" if has_ri and ri_counted >= sp_counted else "database_sp"
    up_to = max(ri_3yr if has_ri else 0.0, counted)

    sentences = ["Steady-state database usage is running on-demand."]
    if has_ri:
        sentences.append(
            f"RDS Reserved Instances: a 1-year no-upfront purchase saves about ${ri_1yr:,.0f}/mo "
            f"and 3-year all-upfront about ${ri_3yr:,.0f}/mo, locked to one Region, engine and "
            f"instance class."
        )
    if has_sp:
        sentences.append(
            f"A Database Savings Plan (1 year, no upfront, about ${sp_hourly:.2f}/hr) saves about "
            f"${sp_1yr:,.0f}/mo and applies across engines, instance families, sizes, Regions "
            f"and database services, though for provisioned instances only to Generation 7 and "
            f"newer."
        )
    if has_ri and has_sp:
        sentences.append(
            "The two cannot cover the same workload, so only the larger 1-year saving is counted. "
            "The Database Savings Plan figure can include DynamoDB, ElastiCache or other database "
            "spend that the RDS figure does not, because AWS does not break it down by service."
        )

    if has_ri and has_sp:
        rec = (
            "Commit steady-state database spend with either RDS Reserved Instances (deeper "
            "discount, locked to Region, engine and class) or a Database Savings Plan (1 year, "
            "flexible across engines and database services); the two cannot cover the same "
            "workload."
        )
        warning = (
            "Neither a Reserved Instance nor a Savings Plan can be canceled. Only a Savings Plan "
            "of $100 an hour or less can be returned, within 7 days of purchase and in the same "
            "calendar month."
        )
    elif has_ri:
        rec = (
            "Purchase RDS Reserved Instances (1yr no-upfront) for steady-state databases; "
            "weigh the 3-year option for a deeper discount."
        )
        warning = "A Reserved Instance cannot be canceled."
    else:
        rec = (
            f"Purchase a Database Savings Plan (1yr no-upfront about ${sp_hourly:.2f}/hr) to "
            f"cover steady-state database usage."
        )
        warning = _SAVINGS_PLAN_WARNING

    ids = (["Amazon Relational Database Service"] if has_ri else []) + (
        ["DATABASE_SP"] if has_sp else []
    )
    tags = ["database", "under-coverage"]
    if has_ri:
        tags += ["reserved-instance", "rds"]
    if has_sp:
        tags.append("savings-plan")

    return [
        candidate(
            finding_id="commitment-coverage-database",
            severity=severity_from_monthly_usd(counted),
            title=f"Uncommitted database spend: save up to ${up_to:,.0f}/mo",
            description=" ".join(sentences),
            resource_type="aws:commitment:database-coverage",
            resource_ids=ids,
            impact_usd_monthly=counted,
            evidence_query=(
                "ce.get_reservation_purchase_recommendation(Service=RDS) + "
                "ce.get_savings_plans_purchase_recommendation(SavingsPlansType=DATABASE_SP)"
            ),
            evidence_raw={
                "rds_ri": {
                    "one_year_no_upfront": ri_1yr_summary,
                    "three_year_all_upfront": ri_3yr_summary,
                    # Expected to be 1 each. Anything else means CE returned a shape neither its
                    # own model nor 30 live queries produced, and only the first was used (#295).
                    "recommendation_counts": {"one_year": ri_1yr_recs, "three_year": ri_3yr_recs},
                },
                "database_savings_plan": {"one_year_no_upfront": sp_summary},
            },
            rec_summary=rec,
            rec_warning=warning,
            tags=tags,
            metadata={
                "counted_option": counted_option,
                "one_year_monthly_savings_usd": round(counted, 2),
                "three_year_monthly_savings_usd": round(ri_3yr, 2) if has_ri else None,
                "rds_ri_one_year_monthly_savings_usd": round(ri_1yr, 2) if has_ri else None,
                "database_sp_monthly_savings_usd": round(sp_1yr, 2) if has_sp else None,
            },
        )
    ]
