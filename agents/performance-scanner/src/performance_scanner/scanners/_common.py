# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

# Name substrings / env-tag values that mark a resource as production. The LLM does the real
# judgment; this only sets metadata.prod_signal so it can bump prod findings one level.
_PROD_TOKENS = ("prod", "production", "prd", "live")
_ENV_TAG_KEYS = ("environment", "env", "stage", "tier")
_PROD_TAG_VALUES = ("prod", "production", "prd")

# The three shapes AWS uses to say "you may not read this resource". S3 answers AccessDenied,
# most modern JSON services AccessDeniedException, EC2-family APIs UnauthorizedOperation.
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"})


def is_access_denied(err: ClientError) -> bool:
    """True when the caller is not permitted to read THIS resource.

    A scanner that enumerates a service account-wide and then calls a per-resource API will
    meet resources it may not read: an explicit Deny in a permissions boundary, a restrictive
    resource policy, a bucket owned by another team. Callers skip those and keep scanning; any
    other ClientError (throttling, a genuine API failure) is re-raised so a real problem still
    surfaces as a scanner error. Losing the whole scanner to one denied resource is the false
    all-clear shape, since it reports zero findings for every OTHER resource too.
    """
    return err.response.get("Error", {}).get("Code", "") in _ACCESS_DENIED_CODES


def _tag_value(tags: list[dict] | None, key: str) -> str | None:
    for t in tags or []:
        if str(t.get("Key", "")).lower() == key.lower():
            return t.get("Value")
    return None


def looks_prod(name: str | None, tags: list[dict] | None = None) -> bool:
    n = (name or "").lower()
    if any(tok in n for tok in _PROD_TOKENS):
        return True
    for k in _ENV_TAG_KEYS:
        v = (_tag_value(tags, k) or "").lower()
        if any(pv in v for pv in _PROD_TAG_VALUES):
            return True
    return False


def prod_signal_for(
    names: list[str | None], tags_by_name: dict[str, list[dict]] | None = None
) -> dict:
    """Performance is COMPLIANCE-NEUTRAL: emit only prod_signal, never compliance_signal.
    True if ANY resource in the group looks production."""
    tags_by_name = tags_by_name or {}
    prod = any(looks_prod(n, tags_by_name.get(n or "")) for n in names)
    return {"prod_signal": prod}


def metric_stat(
    cloudwatch,
    *,
    namespace: str,
    metric: str,
    dimensions: list[dict],
    stat: str,
    days: int = 14,
    period: int = 86400,
    extended: bool = False,
) -> float | None:
    """Reduce a CloudWatch metric over the lookback to a single number, or None if no datapoints.

    stat: a standard statistic ("Sum" | "Maximum" | "Minimum" | "Average") when extended=False,
    or a percentile ("p95") when extended=True. Reduction across the per-`period` datapoints:
    Sum -> total; Average -> mean; Maximum/p95 -> worst (max) day; Minimum -> lowest day.
    """
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=days)
    kwargs: dict[str, Any] = dict(
        Namespace=namespace,
        MetricName=metric,
        Dimensions=dimensions,
        StartTime=start,
        EndTime=end,
        Period=period,
    )
    if extended:
        kwargs["ExtendedStatistics"] = [stat]
    else:
        kwargs["Statistics"] = [stat]
    try:
        resp = cloudwatch.get_metric_statistics(**kwargs)
    except ClientError:
        return None
    pts = resp.get("Datapoints") or []
    if not pts:
        return None

    def val(p: dict) -> float:
        return p["ExtendedStatistics"][stat] if extended else p[stat]

    if stat == "Sum":
        return sum(val(p) for p in pts)
    if stat == "Average":
        return sum(val(p) for p in pts) / len(pts)
    if stat == "Minimum":
        return min(val(p) for p in pts)
    return max(val(p) for p in pts)


def _candidate(
    *,
    finding_id: str,
    severity_str: Severity,
    title: str,
    description: str,
    resource_type: str,
    resource_ids: list[str],
    region: str | None,
    evidence_query: str,
    evidence_raw: Any,
    rec_summary: str,
    confidence: str = "high",
    action_type: str = "manual_review",
    tags: list[str] | None = None,
    metadata: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity_str,
        title=title,
        description=description,
        resource=Resource.capped(type=resource_type, ids=resource_ids, region=region),
        evidence=Evidence(query=evidence_query, raw=evidence_raw),
        recommendation=Recommendation(
            summary=rec_summary,
            estimated_impact_usd_monthly=None,
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )
