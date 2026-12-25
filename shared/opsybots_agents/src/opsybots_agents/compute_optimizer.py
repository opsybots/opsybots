# SPDX-License-Identifier: Apache-2.0
"""AWS Compute Optimizer rightsizing source, shared by cost-watchdog (over-provisioned)
and performance-scanner (under-provisioned). Normalizes the six supported resource types
into a flat RightsizingRec list split by direction.

Only savingsOpportunity.estimatedMonthlySavings is read (never ...AfterDiscounts), so the
rightsizing dollars stay disjoint from commitment-scanner's Savings-Plans/RI rate axis."""

from __future__ import annotations

from dataclasses import dataclass

from botocore.exceptions import ClientError

from opsybots_agents.refusals import is_access_denied


# What resizing interrupts or loses, appended to the recommendation for that type. Only these two
# types have one: changing a Lambda function's memory, a volume, a service's task size or a launch
# template stops nothing by itself.
RESIZE_WARNINGS: dict[str, str] = {
    "ec2": (
        "Stopping an instance clears its instance store volumes and releases its public IP "
        "address, unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, "
        "the group may terminate it when it stops and launch a replacement."
    ),
    "rds": (
        "The DB instance is unavailable while its class changes; a Multi-AZ instance, or an Aurora "
        "writer with a replica, fails over instead with a brief interruption."
    ),
}


@dataclass
class RightsizingRec:
    resource_arn: str
    resource_type: str  # ec2 | asg | ebs | lambda | ecs | rds
    current_config: str
    recommended_config: str
    direction: str  # over | under
    finding_reason: str
    estimated_monthly_savings: float  # 0.0 for under-provisioned
    performance_risk: str | None
    currency: str


def resource_key(arn_or_id: str) -> str:
    """The comparable resource identifier: the last segment after the final '/' or ':'.
    Used to reconcile Compute Optimizer ARNs against scanner-emitted bare identifiers."""
    tail = arn_or_id.rsplit("/", 1)[-1]
    return tail.rsplit(":", 1)[-1]


# Compute Optimizer answers this when the account has not opted in. No permission can fix it,
# so it is an answer ("nothing to report for this type"), not a refusal.
_NOT_OPTED_IN_CODES = frozenset({"OptInRequiredException"})


def enrollment_status(compute_optimizer) -> str:
    """Account-level Compute Optimizer opt-in state. Any regional client answers this."""
    return compute_optimizer.get_enrollment_status().get("status", "Inactive")


def _top_option(options: list[dict]) -> dict:
    return options[0] if options else {}


def _savings(option: dict) -> tuple[float, str]:
    """Read savingsOpportunity.estimatedMonthlySavings (NEVER ...AfterDiscounts)."""
    ems = (option.get("savingsOpportunity") or {}).get("estimatedMonthlySavings") or {}
    return float(ems.get("value") or 0.0), ems.get("currency") or "USD"


# currentPerformanceRisk levels that keep a zero-savings recommendation in the PERFORMANCE lens.
# AWS documents the SAME five-level scale for both ASG and EBS recommendations, very low through
# very high, so one frozenset serves both. (An earlier version of this comment claimed EBS ran to
# VeryHigh while ASG topped out at High. That was wrong: the two pages carry near-identical
# wording. It never affected behaviour, since both resource types have always been matched
# against this one set, but it is the kind of invented differential that sends the next reader
# looking for a distinction that does not exist.) Anything below High is not evidence the current
# size is failing the workload.
_HIGH_PERFORMANCE_RISK = frozenset({"High", "VeryHigh"})


def _direction_from_finding(
    finding: str,
    savings: float,
    reason_codes: list[str],
    performance_risk: str | None = None,
) -> str | None:
    """over | under | None(skip). Explicit Over/Under-provisioned wins; NotOptimized falls
    back to the reason codes, then to the savings sign, then to the recommendation's own
    performance risk.

    That last step is the tie-break, and it exists because AWS documents ASG and EBS as only
    ever Optimized or Not optimized, and describes NotOptimized as direction-AMBIGUOUS: a
    fixed-pool group is "not optimized when the group is either oversized or running workloads
    that might cause performance issues". The old fallback resolved that ambiguity toward
    "under" whenever a dollar figure was missing, which is exactly the case on an account that
    has not opted in (savings data requires opting into Cost Explorer AND activating EC2
    resource recommendations there), so cost right-sizing candidates landed in
    performance-scanner and cost-watchdog never saw them.

    SCOPE, stated because the sentence above overclaims if left alone: AWS scopes that
    ambiguity to FIXED-POOL groups. For a dynamically-scaling or fixed-schedule ASG it defines
    NotOptimized purely as a cost signal, other instance types meeting the same demand more
    cheaply, which is unambiguous. The recommendation payload this function reads carries no
    scaling-policy type, so the tie-break is applied uniformly to all three shapes. The residual
    is narrow: a cost-only NotOptimized on a dynamic or scheduled group, with no stated saving
    AND a High performance risk, routes to the performance lens when the cost lens would be
    better. Deliberately not narrowed here, because doing so needs a field this call does not
    return and would revisit the recorded owner ruling this rule implements.

    The rule: a stated saving routes to the cost lens; with no saving, only a stated
    performance risk keeps it in the performance lens. An ABSENT risk field is not a high one.
    """
    f = (finding or "").lower()
    if f == "overprovisioned":
        return "over"
    if f == "underprovisioned":
        return "under"
    if f in ("optimized", "", "unavailable"):
        return None
    codes = " ".join(reason_codes or []).lower()
    if "underprovisioned" in codes:
        return "under"
    if "overprovisioned" in codes:
        return "over"
    if savings > 0:
        return "over"
    return "under" if (performance_risk or "") in _HIGH_PERFORMANCE_RISK else "over"


def _normalize_ec2(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("recommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("finding", ""), savings, it.get("findingReasonCodes", [])
        )
        if direction is None:
            continue
        out.append(
            RightsizingRec(
                resource_arn=it.get("instanceArn", ""),
                resource_type="ec2",
                current_config=it.get("currentInstanceType", ""),
                recommended_config=opt.get("instanceType", ""),
                direction=direction,
                finding_reason=", ".join(it.get("findingReasonCodes", [])) or it.get("finding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=(
                    str(opt.get("performanceRisk"))
                    if opt.get("performanceRisk") is not None
                    else None
                ),
                currency=currency,
            )
        )
    return out


def _normalize_asg(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("recommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("finding", ""),
            savings,
            it.get("findingReasonCodes", []),
            it.get("currentPerformanceRisk"),
        )
        if direction is None:
            continue
        rec_type = (opt.get("configuration") or {}).get("instanceType", "")
        out.append(
            RightsizingRec(
                resource_arn=it.get("autoScalingGroupArn", ""),
                resource_type="asg",
                current_config=it.get("autoScalingGroupName", ""),
                recommended_config=rec_type,
                direction=direction,
                finding_reason=it.get("finding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=(
                    str(opt.get("performanceRisk"))
                    if opt.get("performanceRisk") is not None
                    else None
                ),
                currency=currency,
            )
        )
    return out


def _normalize_ebs(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("volumeRecommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("finding", ""), savings, [], it.get("currentPerformanceRisk")
        )
        if direction is None:
            continue
        cur = it.get("currentConfiguration") or {}
        rec = opt.get("configuration") or {}
        out.append(
            RightsizingRec(
                resource_arn=it.get("volumeArn", ""),
                resource_type="ebs",
                current_config=f"{cur.get('volumeType', '')} {cur.get('volumeSize', '')}GiB".strip(),
                recommended_config=f"{rec.get('volumeType', '')} {rec.get('volumeSize', '')}GiB".strip(),
                direction=direction,
                finding_reason=it.get("finding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=(
                    str(opt.get("performanceRisk"))
                    if opt.get("performanceRisk") is not None
                    else None
                ),
                currency=currency,
            )
        )
    return out


def _normalize_lambda(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("memorySizeRecommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("finding", ""), savings, it.get("findingReasonCodes", [])
        )
        if direction is None:
            continue
        out.append(
            RightsizingRec(
                resource_arn=it.get("functionArn", ""),
                resource_type="lambda",
                current_config=str(it.get("currentMemorySize", "")),
                recommended_config=str(opt.get("memorySize", "")),
                direction=direction,
                finding_reason=", ".join(it.get("findingReasonCodes", [])) or it.get("finding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=None,
                currency=currency,
            )
        )
    return out


def _normalize_ecs(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("serviceRecommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("finding", ""), savings, it.get("findingReasonCodes", [])
        )
        if direction is None:
            continue
        cur = it.get("currentServiceConfiguration") or {}
        out.append(
            RightsizingRec(
                resource_arn=it.get("serviceArn", ""),
                resource_type="ecs",
                current_config=f"{cur.get('cpu', '')}cpu/{cur.get('memory', '')}mem".strip("/"),
                recommended_config=f"{opt.get('cpu', '')}cpu/{opt.get('memory', '')}mem".strip("/"),
                direction=direction,
                finding_reason=it.get("finding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=None,
                currency=currency,
            )
        )
    return out


def _normalize_rds(page_items: list[dict]) -> list[RightsizingRec]:
    out: list[RightsizingRec] = []
    for it in page_items:
        opt = _top_option(it.get("instanceRecommendationOptions", []))
        savings, currency = _savings(opt)
        direction = _direction_from_finding(
            it.get("instanceFinding", ""), savings, it.get("instanceFindingReasonCodes", [])
        )
        if direction is None:
            continue
        out.append(
            RightsizingRec(
                resource_arn=it.get("resourceArn", ""),
                resource_type="rds",
                current_config=it.get("currentDBInstanceClass", ""),
                recommended_config=opt.get("dbInstanceClass", ""),
                direction=direction,
                finding_reason=it.get("instanceFinding", ""),
                estimated_monthly_savings=savings if direction == "over" else 0.0,
                performance_risk=(
                    str(opt.get("performanceRisk"))
                    if opt.get("performanceRisk") is not None
                    else None
                ),
                currency=currency,
            )
        )
    return out


# (client method, response list key, normalizer)
_TYPE_SPECS = [
    ("get_ec2_instance_recommendations", "instanceRecommendations", _normalize_ec2),
    ("get_auto_scaling_group_recommendations", "autoScalingGroupRecommendations", _normalize_asg),
    ("get_ebs_volume_recommendations", "volumeRecommendations", _normalize_ebs),
    ("get_lambda_function_recommendations", "lambdaFunctionRecommendations", _normalize_lambda),
    ("get_ecs_service_recommendations", "ecsServiceRecommendations", _normalize_ecs),
    ("get_rds_database_recommendations", "rdsDBRecommendations", _normalize_rds),
]


def _paginate(compute_optimizer, method_name: str, list_key: str) -> list[dict]:
    method = getattr(compute_optimizer, method_name)
    items: list[dict] = []
    token: str | None = None
    while True:
        resp = method(nextToken=token) if token else method()
        items.extend(resp.get(list_key, []))
        token = resp.get("nextToken")
        if not token:
            return items


def fetch_recommendations(compute_optimizer, region: str) -> list[RightsizingRec]:
    """Fetch and normalize every supported resource type.

    A type the account has not opted in to is skipped by name. An access denial re-raises
    (an IAM gap the run should surface): it propagates out of the scan, and `run_scan` records
    it under the action the denial message names (compute-optimizer:Get...Recommendations),
    so no per-type recorder is needed here. Every other code, throttling included, also
    re-raises rather than quietly dropping one resource type from the answer.
    """
    recs: list[RightsizingRec] = []
    for method_name, list_key, normalizer in _TYPE_SPECS:
        try:
            items = _paginate(compute_optimizer, method_name, list_key)
        except ClientError as err:
            if is_access_denied(err):
                raise
            if err.response.get("Error", {}).get("Code") in _NOT_OPTED_IN_CODES:
                continue
            raise
        recs.extend(normalizer(items))
    return recs


def partition_by_direction(
    recs: list[RightsizingRec],
) -> tuple[list[RightsizingRec], list[RightsizingRec]]:
    over = [r for r in recs if r.direction == "over"]
    under = [r for r in recs if r.direction == "under"]
    return over, under
