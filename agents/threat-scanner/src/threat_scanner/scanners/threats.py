# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding
from opsybots_agents.severity import SEVERITY_CEILING_KEY

from ._common import _candidate, guardduty_severity, stable_id, tier_mix

_BATCH = 50
_CAP = 500


def _gd_resource(d: dict) -> str:
    r = d.get("Resource", {}) or {}
    rtype = r.get("ResourceType", "unknown")
    inst = r.get("InstanceDetails") or {}
    if inst.get("InstanceId"):
        return f"{rtype}:{inst['InstanceId']}"
    ak = r.get("AccessKeyDetails") or {}
    if ak.get("UserName"):
        return f"{rtype}:{ak['UserName']}"
    buckets = r.get("S3BucketDetails") or []
    if buckets:
        return f"{rtype}:{buckets[0].get('Name', '?')}"
    eks = r.get("EksClusterDetails") or {}
    if eks.get("Name"):
        return f"{rtype}:{eks['Name']}"
    rds = r.get("RdsDbInstanceDetails") or {}
    if rds.get("DbInstanceIdentifier"):
        return f"{rtype}:{rds['DbInstanceIdentifier']}"
    lam = r.get("LambdaDetails") or {}
    if lam.get("FunctionName"):
        return f"{rtype}:{lam['FunctionName']}"
    ecs = r.get("EcsClusterDetails") or {}
    if ecs.get("Name"):
        return f"{rtype}:{ecs['Name']}"
    return rtype


def scan_guardduty_threats(region: str, gd) -> list[Finding]:
    try:
        detector_ids = [
            d
            for page in gd.get_paginator("list_detectors").paginate()
            for d in page.get("DetectorIds", [])
        ]
    except ClientError as e:
        # A refusal is recorded (the check reads "not verified"); anything else, throttling
        # included, is a real failure and propagates.
        if skip_if_refused(e, "guardduty:ListDetectors"):
            return []
        raise
    if not detector_ids:
        return []  # security-scanner owns "GuardDuty not enabled"; stay silent
    detector_id = detector_ids[0]

    active_ids: list[str] = []
    try:
        for page in gd.get_paginator("list_findings").paginate(
            DetectorId=detector_id,
            FindingCriteria={"Criterion": {"service.archived": {"Eq": ["false"]}}},
            SortCriteria={"AttributeName": "severity", "OrderBy": "DESC"},
        ):
            active_ids.extend(page.get("FindingIds", []))
    except ClientError as e:
        if skip_if_refused(e, "guardduty:ListFindings"):
            return []
        raise
    if not active_ids:
        return []
    total_active = len(active_ids)
    active_ids = active_ids[:_CAP]

    details: list[dict] = []
    for i in range(0, len(active_ids), _BATCH):
        # No try/except, deliberately. A swallowed batch dropped up to 50 findings from
        # `details` with no counter and no disclosure, and because `total_active` is captured
        # from list_findings BEFORE this loop, an account under the 500 cap fired no truncation
        # notice either: the loss was invisible in the output. Letting it raise degrades the
        # region to `partial` with `guardduty_threats` named, which is this codebase's recorded
        # preference after #290, where swallow-and-return let an account holding 148,813
        # findings report success with zero. The whole lens is withheld for the run, which is
        # the conservative half of the trade and the point.
        details.extend(
            gd.get_findings(DetectorId=detector_id, FindingIds=active_ids[i : i + _BATCH]).get(
                "Findings", []
            )
        )

    major: dict[tuple[str, str], dict] = {}
    minor: list[dict] = []
    for d in details:
        score = float(d.get("Severity", 0) or 0)
        sev = guardduty_severity(score)
        gtype = d.get("Type", "unknown")
        res = _gd_resource(d)
        if sev in ("critical", "high"):
            agg = major.setdefault(
                (gtype, res),
                {"sev": sev, "count": 0, "max_score": 0.0, "desc": d.get("Description") or gtype},
            )
            agg["count"] += 1
            agg["max_score"] = max(agg["max_score"], score)
            if sev == "critical":
                agg["sev"] = "critical"
        else:
            minor.append({"type": gtype, "sev": sev, "res": res})

    out: list[Finding] = []
    for (gtype, res), agg in major.items():
        suffix = f" (x{agg['count']})" if agg["count"] > 1 else ""
        out.append(
            _candidate(
                finding_id=stable_id("threat-gd", gtype, res, region),
                severity_str=agg["sev"],
                title=f"GuardDuty {agg['sev']}: {gtype}{suffix}",
                description=agg["desc"],
                resource_type="aws:guardduty:finding",
                resource_ids=[res],
                region=region,
                evidence_query="guardduty.list_findings(service.archived=false) + get_findings",
                evidence_raw={
                    "type": gtype,
                    "resource": res,
                    "occurrences": agg["count"],
                    "max_severity_score": agg["max_score"],
                },
                rec_summary=(
                    "Investigate in the GuardDuty console and confirm whether the activity is "
                    "malicious or expected; remediate a real threat, and archive an expected one "
                    "(from the GuardDuty administrator account in a multi-account setup), adding "
                    "a suppression rule if it will recur."
                ),
                tags=["guardduty", "threat", "triage"],
                # Same passthrough rule as the controls lens beside it. No oscillation was
                # observed here, and this is deliberately not the reason: both lenses are
                # documented as one native-severity passthrough, so bounding one and leaving
                # the other free to escalate would make that single claim false for half of
                # what it covers.
                metadata={SEVERITY_CEILING_KEY: agg["sev"]},
            )
        )

    if minor:
        has_medium = any(m["sev"] == "medium" for m in minor)
        type_counts: dict[str, int] = {}
        for m in minor:
            type_counts[m["type"]] = type_counts.get(m["type"], 0) + 1
        top = sorted(type_counts.items(), key=lambda x: -x[1])[:5]
        out.append(
            _candidate(
                finding_id=f"threat-gd-minor-{region}",
                severity_str="medium" if has_medium else "low",
                title=f"{len(minor)} lower-severity GuardDuty finding(s) in {region}",
                description=(
                    "Medium and low active GuardDuty findings, grouped. Review in bulk and archive "
                    "expected patterns with suppression rules."
                ),
                resource_type="aws:guardduty:finding",
                resource_ids=sorted({m["res"] for m in minor}),
                region=region,
                evidence_query="guardduty.list_findings(service.archived=false) + get_findings (minor bucket)",
                evidence_raw={
                    "total": len(minor),
                    # The tier mix is what `has_medium` grades on, so without it a stored run
                    # cannot say whether a severity change was the account moving or the model
                    # regrading: losing the only medium flips the draft while `total` and
                    # often `top_types` stay put (#390).
                    "by_severity": tier_mix(m["sev"] for m in minor),
                    "top_types": [{"type": t, "count": c} for t, c in top],
                },
                rec_summary=(
                    "Triage the lower-severity GuardDuty findings in bulk; archive expected patterns "
                    "to keep signal clean."
                ),
                tags=["guardduty", "threat", "summary"],
            )
        )

    if total_active > _CAP:
        out.append(
            _candidate(
                finding_id=f"threat-gd-truncated-{region}",
                severity_str="medium",
                title=f"Only the {_CAP} most severe of {total_active} GuardDuty findings were read in {region}",
                description=(
                    "GuardDuty reports more active findings than this agent reads in one run. The "
                    "threat findings above are the most severe; they are not the complete set."
                ),
                resource_type="aws:guardduty:coverage",
                resource_ids=["(detector)"],
                region=region,
                evidence_query="guardduty.list_findings(service.archived=false), severity DESC",
                evidence_raw={"read": _CAP, "total": total_active},
                rec_summary=(
                    "Review GuardDuty directly for the full finding set, and archive expected "
                    "patterns so the active set reflects real risk."
                ),
                action_type="informational",
                tags=["guardduty", "threat", "coverage", "truncated"],
            )
        )
    return out
