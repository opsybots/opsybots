# SPDX-License-Identifier: Apache-2.0
"""Reconcile Compute Optimizer rightsizing findings against cost-watchdog's own idle/delete
heuristics so no resource is counted twice in the headline $/mo. The Compute Optimizer finding
yields: any resource already named by a non-CO finding is removed from the CO finding, and the
CO finding's summed savings + severity are recomputed (dropped entirely if emptied).

The exception is a resource the other finding names but claims no saving for (`no_saving_ids` in its
metadata). Compute Optimizer's figure is then the only one there is, so it stays."""

from __future__ import annotations

from opsybots_agents.compute_optimizer import resource_key
from opsybots_agents.schema import Finding
from opsybots_agents.suppressions import SAVINGS_BY_ID_KEY

from .severity import severity_from_active_waste

_CO_TAG = "source:compute-optimizer"

# Map a Compute Optimizer resource-type token to the AWS service token the heuristic
# scanners' resource.type uses, so reconcile compares like-with-like (e.g. a Lambda rec
# must not be suppressed by a "/aws/lambda/<fn>" log-group finding that shares the tail token).
_CO_SERVICE = {
    "ec2": "ec2",
    "asg": "autoscaling",
    "ebs": "ec2",
    "lambda": "lambda",
    "ecs": "ecs",
    "rds": "rds",
}


def _service_of(finding: Finding) -> str:
    # resource.type looks like "aws:rds:db" or "aws:compute-optimizer:rds"
    parts = finding.resource.type.split(":")
    if len(parts) >= 3 and parts[1] == "compute-optimizer":
        return _CO_SERVICE.get(parts[2], parts[2])
    return parts[1] if len(parts) >= 2 else finding.resource.type


def reconcile_compute_optimizer(candidates: list[Finding]) -> list[Finding]:
    co_findings = [f for f in candidates if _CO_TAG in f.tags]
    others = [f for f in candidates if _CO_TAG not in f.tags]
    if not co_findings:
        return candidates

    flagged = {
        (_service_of(f), resource_key(rid))
        for f in others
        for rid in set(f.resource.ids) - set((f.metadata or {}).get("no_saving_ids", []))
    }

    kept: list[Finding] = list(others)
    for f in co_findings:
        savings = (f.metadata or {}).get(SAVINGS_BY_ID_KEY, {})
        dropped = {rid for rid in f.resource.ids if (_service_of(f), resource_key(rid)) in flagged}
        if dropped:
            f.resource = f.resource.without(dropped)
            if not f.resource.ids and not f.resource.unlisted_count:
                continue  # fully covered by a larger-action heuristic; drop
            # Subtract what was dropped rather than summing what is still listed: a finding over
            # more resources than it can list keeps the cost and evidence of the unlisted ones.
            total = -(f.recommendation.estimated_impact_usd_monthly or 0.0) - sum(
                savings.get(rid, 0.0) for rid in dropped
            )
            f.recommendation.estimated_impact_usd_monthly = -round(total, 2)
            f.severity = severity_from_active_waste(total)
            if isinstance(f.evidence.raw, list):
                f.evidence.raw = [r for r in f.evidence.raw if r.get("resource") not in dropped]
            if savings:
                left = {rid: usd for rid, usd in savings.items() if rid not in dropped}
                f.metadata = {**f.metadata, SAVINGS_BY_ID_KEY: left}
        kept.append(f)
    return kept
