# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from opsybots_agents import compute_optimizer as compute_optimizer_module
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.schema import Finding

from ..severity import CO_UNDERPROVISIONED, OPSYBOTS_OWN
from ._common import _candidate, prod_signal_for

_CO_TYPE_LABEL = {
    "ec2": "EC2 instance",
    "asg": "Auto Scaling group",
    "ebs": "EBS volume",
    "lambda": "Lambda function",
    "ecs": "ECS service",
    "rds": "RDS database",
}

# What Compute Optimizer itself reported, per type. EBS volumes and Auto Scaling groups are only
# ever classified Optimized or Not optimized, and the shared module reads a Not optimized one with
# no cost saving attached as under-provisioned, so the text must not claim AWS used that word.
_CO_BASIS = {
    "ec2": "an Under-provisioned finding",
    "asg": "a Not optimized finding with no cost saving attached (which this check reads "
    "as under-provisioned)",
    "ebs": "a Not optimized finding with no cost saving attached (which this check reads "
    "as under-provisioned)",
    "lambda": "a Memory under-provisioned finding reason",
    "ecs": "an Under-provisioned finding",
    "rds": "an Under-provisioned instance finding",
}


def _own_functions_finding(
    region: str, recs: list[compute_optimizer_module.RightsizingRec]
) -> list[Finding]:
    """OpsyBots' own functions, whose memory the customer can't set."""
    if not recs:
        return []
    return [
        _candidate(
            finding_id=f"perf-co-underprovisioned-lambda-opsybots-{region}",
            severity_str=OPSYBOTS_OWN.severity(len(recs)),
            title=(
                f"{len(recs)} of OpsyBots' own Lambda functions could use more memory in {region}"
            ),
            description=(
                "OpsyBots created these functions and its releases set their memory. Compute "
                "Optimizer says they would run faster with more."
            ),
            resource_type="aws:lambda:function",
            resource_ids=[r.resource_arn for r in recs],
            region=region,
            evidence_query=(
                "compute-optimizer lambda recommendations needing more capacity, OpsyBots' own "
                "functions"
            ),
            evidence_raw=[
                {
                    "resource": r.resource_arn,
                    "current": r.current_config,
                    "recommended": r.recommended_config,
                    "reason": r.finding_reason,
                }
                for r in recs
            ],
            rec_summary="No change needed.",
            action_type="informational",
            tags=["right-sizing", "opsybots", "info"],
            metadata=OPSYBOTS_OWN.with_ceiling({}),
        )
    ]


def scan_compute_optimizer_underprovisioned(
    region: str, compute_optimizer, own: OwnResources = OwnResources()
) -> list[Finding]:
    """Under-provisioned Compute Optimizer recommendations -> grouped performance findings.
    No dollar figure (performance-scanner is $-free). No nudge when not enrolled (cost-watchdog
    owns the single enrollment nudge)."""
    if compute_optimizer_module.enrollment_status(compute_optimizer) != "Active":
        return []

    recs = compute_optimizer_module.fetch_recommendations(compute_optimizer, region)
    _over, under = compute_optimizer_module.partition_by_direction(recs)
    if not under:
        return []

    ours = [r for r in under if own.resource(r.resource_arn)]
    under = [r for r in under if r not in ours]
    findings: list[Finding] = _own_functions_finding(region, ours)
    for rtype, label in _CO_TYPE_LABEL.items():
        group = [r for r in under if r.resource_type == rtype]
        if not group:
            continue
        ids = [r.resource_arn for r in group]
        findings.append(
            _candidate(
                finding_id=f"perf-co-underprovisioned-{rtype}-{region}",
                severity_str=CO_UNDERPROVISIONED.severity(len(group)),
                title=(
                    f"{len(group)} {label}(s) flagged by Compute Optimizer as needing "
                    f"more capacity in {region}"
                ),
                description=(
                    f"Compute Optimizer returned {_CO_BASIS[rtype]} for {len(group)} {label}(s) "
                    f"in {region}. Under-provisioned means at least one specification, such as "
                    "CPU, memory or throughput, does not meet the workload's performance needs, "
                    "which can degrade latency under load."
                ),
                resource_type=f"aws:compute-optimizer:{rtype}",
                resource_ids=ids,
                region=region,
                evidence_query=f"compute-optimizer {rtype} recommendations needing more capacity",
                evidence_raw=[
                    {
                        "resource": r.resource_arn,
                        "current": r.current_config,
                        "recommended": r.recommended_config,
                        "performance_risk": r.performance_risk,
                        "reason": r.finding_reason,
                    }
                    for r in group
                ],
                rec_summary=(
                    "Move each resource up to the Compute Optimizer recommended size to restore "
                    "headroom; confirm the load is legitimate and not a runaway before scaling up."
                ),
                rec_warning=compute_optimizer_module.RESIZE_WARNINGS.get(rtype),
                tags=[
                    "right-sizing",
                    "source:compute-optimizer",
                    f"resource-type:{rtype}",
                    "direction:under",
                ],
                metadata=CO_UNDERPROVISIONED.with_ceiling(
                    prod_signal_for([compute_optimizer_module.resource_key(i) for i in ids])
                ),
            )
        )
    return findings
