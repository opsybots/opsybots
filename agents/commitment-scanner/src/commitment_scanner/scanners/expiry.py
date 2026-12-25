# SPDX-License-Identifier: Apache-2.0
"""Expiry / renewal-risk lens: active commitments ending within the window. On lapse the
covered spend reverts to on-demand, a silent bill increase. Monthly-at-risk dollars are
estimates from the commitment's own hourly/recurring rate."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from opsybots_agents.schema import Finding

from ..severity import severity_from_monthly_usd
from ._common import HOURS_PER_MONTH, candidate, parse_money

EXPIRY_WINDOW_DAYS = 45


def _parse_iso(value) -> datetime:
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _days_until(when: datetime, now: datetime) -> float:
    return (when - now).total_seconds() / 86400.0


def _all_savings_plans(sp_client, states: list[str]) -> list[dict]:
    """Every active plan, following `nextToken` by hand.

    botocore ships no paginator for savingsplans.DescribeSavingsPlans even though it pages,
    so `check-agents` Check 9 was structurally blind to this call and it read only the first
    page (#299). An account past one page lost every plan beyond it, which for this scanner
    means silently under-reporting renewal risk in dollars.

    Terminates on a missing token, an empty page, or a token that stops advancing. The last
    of those guards against spinning forever on a service that echoes its token back, and is
    deliberately NOT a page cap: a cap would reintroduce the silent truncation being fixed.
    """
    plans: list[dict] = []
    token: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict = {"states": states}
        if token is not None:
            kwargs["nextToken"] = token
        resp = sp_client.describe_savings_plans(**kwargs)
        page = resp.get("savingsPlans") or []
        plans.extend(page)
        token = resp.get("nextToken")
        if not token or not page or token in seen:
            return plans
        seen.add(token)


def scan_savings_plans_expiry(sp_client, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    for sp in _all_savings_plans(sp_client, ["active"]):
        end_raw = sp.get("end")
        if not end_raw:
            continue
        end = _parse_iso(end_raw)
        days = _days_until(end, now)
        if days < 0 or days > EXPIRY_WINDOW_DAYS:
            continue
        hourly = parse_money(sp.get("commitment"))
        monthly = hourly * HOURS_PER_MONTH
        sp_id = sp.get("savingsPlanId") or "unknown"
        findings.append(
            candidate(
                finding_id=f"commitment-expiry-sp-{sp_id}",
                severity=severity_from_monthly_usd(monthly),
                title=(
                    f"Savings Plan {sp_id} expires in {days:.0f} days: "
                    f"about ${monthly:,.0f}/mo reverts to on-demand"
                ),
                description=(
                    f"Savings Plan {sp_id} (commitment ${hourly:.2f}/hr) ends "
                    f"{end.date().isoformat()}. On lapse, about ${monthly:,.0f}/mo of covered "
                    f"spend reverts to on-demand rates."
                ),
                resource_type="aws:savingsplans:savingsplan",
                resource_ids=[sp_id],
                impact_usd_monthly=monthly,
                evidence_query="savingsplans.describe_savings_plans(states=[active])",
                evidence_raw=sp,
                rec_summary=(
                    f"Plan the renewal of Savings Plan {sp_id} before {end.date().isoformat()} to "
                    f"avoid covered spend reverting to on-demand."
                ),
                rec_warning=(
                    "A Savings Plan cannot be canceled once it starts, so queue the replacement to "
                    "begin when the current one ends, or you pay for both until it does."
                ),
                tags=["savings-plan", "expiry"],
                metadata={"days_until_expiry": round(days, 1), "end": end.isoformat()},
            )
        )
    return findings


def scan_rds_ri_expiry(rds_client, now: datetime | None = None) -> list[Finding]:
    now = now or datetime.now(timezone.utc)
    reserved = [
        ri
        for page in rds_client.get_paginator("describe_reserved_db_instances").paginate()
        for ri in page.get("ReservedDBInstances") or []
    ]
    findings: list[Finding] = []
    for ri in reserved:
        if ri.get("State") != "active":
            continue
        start, duration = ri.get("StartTime"), ri.get("Duration")
        if start is None or duration is None:
            continue
        end = _parse_iso(start) + timedelta(seconds=int(duration))
        days = _days_until(end, now)
        if days < 0 or days > EXPIRY_WINDOW_DAYS:
            continue
        count = int(ri.get("DBInstanceCount") or 1)
        recurring = sum(
            parse_money(c.get("RecurringChargeAmount")) for c in ri.get("RecurringCharges") or []
        )
        fixed = parse_money(ri.get("FixedPrice"))
        months = max(int(duration) / (86400 * 30), 1.0)
        monthly = (recurring * HOURS_PER_MONTH + fixed / months) * count
        ri_id = ri.get("ReservedDBInstanceId") or "unknown"
        findings.append(
            candidate(
                finding_id=f"commitment-expiry-rds-ri-{ri_id}",
                severity=severity_from_monthly_usd(monthly),
                title=(
                    f"RDS Reserved Instance {ri_id} expires in {days:.0f} days: "
                    f"about ${monthly:,.0f}/mo at risk"
                ),
                description=(
                    f"RDS Reserved Instance {ri_id} ({count}x {ri.get('DBInstanceClass', '?')}) ends "
                    f"{end.date().isoformat()}. On lapse, about ${monthly:,.0f}/mo of discounted "
                    f"database spend reverts to on-demand rates."
                ),
                resource_type="aws:rds:reserved-instance",
                resource_ids=[ri_id],
                impact_usd_monthly=monthly,
                evidence_query="rds.describe_reserved_db_instances()",
                evidence_raw={
                    k: ri.get(k)
                    for k in (
                        "ReservedDBInstanceId",
                        "DBInstanceClass",
                        "DBInstanceCount",
                        "State",
                        "Duration",
                        "FixedPrice",
                        "RecurringCharges",
                    )
                },
                rec_summary=(
                    f"Plan the renewal of RDS Reserved Instance {ri_id} before "
                    f"{end.date().isoformat()} to keep the reserved discount."
                ),
                rec_warning=(
                    "A Reserved Instance cannot be canceled, so buy the replacement close to the "
                    "end of the current one, or you pay for both until it ends."
                ),
                tags=["reserved-instance", "rds", "expiry"],
                metadata={"days_until_expiry": round(days, 1), "end": end.isoformat()},
            )
        )
    return findings
