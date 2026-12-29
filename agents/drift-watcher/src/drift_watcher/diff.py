# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import re

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

from .inventory import name_of, resource_type_of


def diff_inventory(prior: set[str], current: set[str]) -> tuple[list[str], list[str]]:
    return sorted(current - prior), sorted(prior - current)


def type_slug(resource_type: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", resource_type.lower()).strip("-") or "unknown"


_DEFAULT_REC_SUMMARY = (
    "Confirm this change was expected. Investigate the actor/time in CloudTrail if "
    "it looks unexpected."
)


def _finding(finding_id, title, description, ids, region, tags, rec_summary=None) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity="info",
        title=title,
        description=description,
        resource=Resource.capped(type="aws:drift:resource", ids=ids, region=region),
        evidence=Evidence(query="tag:GetResources snapshot diff", raw={"count": len(ids)}),
        recommendation=Recommendation(
            summary=rec_summary or _DEFAULT_REC_SUMMARY,
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="informational",
        ),
        tags=tags,
    )


def build_added_findings(added: list[str], region: str) -> list[Finding]:
    # Group by the SLUGGED type so two raw types that normalize to the same slug
    # merge into one finding — guaranteeing a unique finding_id per (type, region).
    groups: dict[str, dict] = {}
    for arn in added:
        rtype = resource_type_of(arn) or "unknown"
        slug = type_slug(rtype)
        g = groups.setdefault(slug, {"rtype": rtype, "arns": []})
        g["arns"].append(arn)
    findings: list[Finding] = []
    for slug, g in sorted(groups.items()):
        rtype = g["rtype"]
        arns = g["arns"]
        names = ", ".join(name_of(a) for a in arns[:10])
        findings.append(
            _finding(
                finding_id=f"drift-added-{slug}-{region}",
                title=f"{len(arns)} {rtype} resource(s) appeared in {region}: {names}",
                description=(
                    f"{len(arns)} resource(s) of type {rtype} now appear in {region} that were not "
                    "present at the previous snapshot. This can mean the resource(s) were created, or "
                    "that an existing resource was tagged for the first time: drift-watcher discovers "
                    "resources via the AWS Resource Groups Tagging API, which does not track a resource "
                    "until it has been tagged. drift-watcher reports appearance only; it does not judge "
                    "configuration (the security-scanner does that separately)."
                ),
                ids=sorted(arns),
                region=region,
                tags=["drift", "added", rtype],
            )
        )
    return findings


def build_removed_finding(removed: list[str], region: str) -> Finding | None:
    if not removed:
        return None
    names = ", ".join(name_of(a) for a in removed[:10])
    return _finding(
        finding_id=f"drift-removed-{region}",
        title=f"{len(removed)} resource(s) disappeared from {region}: {names}",
        description=(
            f"{len(removed)} resource(s) present at the previous snapshot no longer appear in "
            f"{region}. This can mean the resource(s) were deleted, or, in some cases, that "
            "their tags were removed: drift-watcher discovers resources via the AWS Resource "
            "Groups Tagging API, which does not return untagged resources."
        ),
        ids=sorted(removed),
        region=region,
        tags=["drift", "removed"],
    )


def build_own_findings(added: list[str], removed: list[str], region: str) -> list[Finding]:
    """What appeared and disappeared among OpsyBots' own resources, whatever their types: an install
    or an update changes many at once, for one reason."""
    findings: list[Finding] = []
    if added:
        findings.append(
            _finding(
                finding_id=f"drift-opsybots-added-{region}",
                title=f"{len(added)} of OpsyBots' own resources appeared in {region}",
                description=(
                    "OpsyBots created these resources. An install or an update adds them, and so "
                    "does turning on an agent."
                ),
                ids=sorted(added),
                region=region,
                tags=["drift", "added", "opsybots"],
                rec_summary=(
                    "No change needed if somebody installed or updated OpsyBots, or turned on an "
                    "agent. Otherwise, look in CloudTrail for who created them."
                ),
            )
        )
    if removed:
        findings.append(
            _finding(
                finding_id=f"drift-opsybots-removed-{region}",
                title=f"{len(removed)} of OpsyBots' own resources disappeared from {region}",
                description=(
                    "OpsyBots created these resources. An update removes what a new release no "
                    "longer uses, and turning off an agent removes what it ran on."
                ),
                ids=sorted(removed),
                region=region,
                tags=["drift", "removed", "opsybots"],
                rec_summary=(
                    "No change needed if somebody updated OpsyBots or turned off an agent. "
                    "Otherwise, look in CloudTrail for who deleted them."
                ),
            )
        )
    return findings


def build_baseline_finding(count: int, region: str) -> Finding:
    return _finding(
        finding_id=f"drift-baseline-{region}",
        title=f"Baseline established: tracking {count} resource(s) in {region}",
        description=(
            f"First drift-watcher run for {region}. Recorded a baseline of {count} resource(s); "
            "future runs will report appearances and disappearances against it."
        ),
        ids=[],
        region=region,
        tags=["drift", "baseline"],
        rec_summary=(
            "No action needed. This is the first drift-watcher run for this region; there is no "
            "prior snapshot to compare against yet."
        ),
    )
