# SPDX-License-Identifier: Apache-2.0
"""Shared helpers for the commitment scanners: a dollar-aware Finding factory and a
Cost-Explorer-safe number parser (CE returns numeric fields as strings)."""

from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

HOURS_PER_MONTH = 730.0


def parse_money(value: Any) -> float:
    """Parse a Cost Explorer numeric field (usually a string) to float, tolerating None/''."""
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def is_data_unavailable(err: ClientError) -> bool:
    """Cost Explorer raises DataUnavailableException (rather than returning an empty result)
    when the account has no Savings Plans / Reserved Instances for the query. Callers treat it
    as 'nothing to report' and return no findings; any other ClientError is re-raised so a real
    problem (e.g. AccessDenied) still surfaces as a scanner error."""
    return err.response.get("Error", {}).get("Code") == "DataUnavailableException"


def candidate(
    *,
    finding_id: str,
    severity: Severity,
    title: str,
    description: str,
    resource_type: str,
    resource_ids: list[str],
    impact_usd_monthly: float,
    evidence_query: str,
    evidence_raw: Any,
    rec_summary: str,
    rec_warning: str | None = None,
    action_type: str = "manual_review",
    confidence: str = "high",
    tags: list[str] | None = None,
    metadata: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title=title,
        description=description,
        resource=Resource.capped(type=resource_type, ids=resource_ids, region="us-east-1"),
        evidence=Evidence(query=evidence_query, raw=evidence_raw),
        recommendation=Recommendation(
            summary=rec_summary,
            warning=rec_warning,
            estimated_impact_usd_monthly=round(impact_usd_monthly, 2),
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )
