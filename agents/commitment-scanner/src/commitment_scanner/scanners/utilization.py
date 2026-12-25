# SPDX-License-Identifier: Apache-2.0
"""Under-utilization lens: commitments already purchased but not fully consumed over the
last 30 days. You pay for committed capacity whether or not it is used, so the unused
portion is active waste, the mirror image of the coverage lens."""

from __future__ import annotations

from datetime import date, timedelta

from botocore.exceptions import ClientError

from opsybots_agents.schema import Finding

from ..severity import severity_from_monthly_usd
from ._common import candidate, is_data_unavailable, parse_money

UTILIZATION_FLOOR_PCT = 95.0


def _last_30_days() -> dict:
    end = date.today()
    return {"Start": (end - timedelta(days=30)).isoformat(), "End": end.isoformat()}


def scan_savings_plans_utilization(ce) -> list[Finding]:
    try:
        resp = ce.get_savings_plans_utilization(TimePeriod=_last_30_days())
    except ClientError as e:
        if is_data_unavailable(e):
            return []  # no Savings Plans in this account
        raise
    total = (resp.get("Total") or {}).get("Utilization") or {}
    if parse_money(total.get("TotalCommitment")) <= 0:
        return []
    pct = parse_money(total.get("UtilizationPercentage"))
    unused = parse_money(total.get("UnusedCommitment"))
    if pct >= UTILIZATION_FLOOR_PCT or unused <= 0:
        return []
    return [
        candidate(
            finding_id="commitment-utilization-savings-plans",
            severity=severity_from_monthly_usd(unused),
            title=f"Savings Plans only {pct:.0f}% utilized: about ${unused:,.0f}/mo wasted",
            description=(
                f"Over the last 30 days Savings Plan commitment was {pct:.0f}% utilized, leaving "
                f"about ${unused:,.0f} of committed spend unused. You pay for committed capacity "
                f"whether or not it is consumed."
            ),
            resource_type="aws:savingsplans:utilization",
            resource_ids=["savings-plans"],
            impact_usd_monthly=unused,
            evidence_query="ce.get_savings_plans_utilization(last_30d)",
            evidence_raw=total,
            rec_summary=(
                "An existing Savings Plan cannot be changed: let the over-committed plan lapse "
                "at the end of its term and size the next one to sustained usage, so you stop "
                "paying for unused capacity."
            ),
            tags=["savings-plan", "under-utilization"],
            metadata={"utilization_pct": round(pct, 1), "unused_commitment_usd": round(unused, 2)},
        )
    ]


def scan_rds_ri_utilization(ce) -> list[Finding]:
    try:
        resp = ce.get_reservation_utilization(
            TimePeriod=_last_30_days(),
            Filter={
                "Dimensions": {
                    "Key": "SERVICE",
                    "Values": ["Amazon Relational Database Service"],
                }
            },
        )
    except ClientError as e:
        if is_data_unavailable(e):
            return []  # no RDS Reserved Instances in this account
        raise
    total = resp.get("Total") or {}
    pct_raw = total.get("UtilizationPercentage")
    if pct_raw in (None, ""):
        return []
    pct = parse_money(pct_raw)
    unrealized = parse_money(total.get("UnrealizedSavings"))
    if pct >= UTILIZATION_FLOOR_PCT or unrealized <= 0:
        return []
    return [
        candidate(
            finding_id="commitment-utilization-rds-ri",
            severity=severity_from_monthly_usd(unrealized),
            title=f"RDS Reserved Instances only {pct:.0f}% utilized: about ${unrealized:,.0f}/mo unrealized",
            description=(
                f"Over the last 30 days RDS Reserved Instance utilization was {pct:.0f}%, leaving "
                f"about ${unrealized:,.0f} of expected savings unrealized because reserved capacity "
                f"went unused (stopped or deleted databases, or no running database matching a "
                f"reservation's Region, engine, license model and instance family, plus the exact "
                f"instance class and Multi-AZ setting for SQL Server and Oracle License Included)."
            ),
            resource_type="aws:rds:reserved-instance-utilization",
            resource_ids=["Amazon Relational Database Service"],
            impact_usd_monthly=unrealized,
            evidence_query="ce.get_reservation_utilization(SERVICE=RDS, last_30d)",
            evidence_raw=total,
            rec_summary=(
                "Realign running databases to match idle RDS Reserved Instances (same Region, "
                "engine, license model and instance family, plus the exact instance class and "
                "Multi-AZ setting for SQL Server and Oracle License Included), or let mismatched "
                "reservations expire, since a reservation cannot be modified."
            ),
            rec_warning=(
                "Changing a database's instance class to fit a reservation interrupts the database, "
                "and turning off Multi-AZ to fit one gives up its standby."
            ),
            tags=["reserved-instance", "rds", "under-utilization"],
            metadata={
                "utilization_pct": round(pct, 1),
                "unrealized_savings_usd": round(unrealized, 2),
            },
        )
    ]
