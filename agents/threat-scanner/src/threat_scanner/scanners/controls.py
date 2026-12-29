# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding
from opsybots_agents.severity import SEVERITY_CEILING_KEY, max_severity

from ._common import _candidate, securityhub_severity, stable_id, tier_mix

_CAP = 500
_EXCLUDED_PRODUCTS = ["GuardDuty", "Inspector"]

# `arn:partition:service:region:account:<rest>`; `rest` holds the kind for most services.
_ARN = re.compile(r"^arn:[^:]*:([^:]+):[^:]*:[^:]*:(.*)$")
# The honest type when the ids are control IDs rather than ARNs (the minor roll-up), or when
# they name more than one service so no single resource type is true.
_CONTROL_TYPE = "aws:securityhub:control"

# Controls about GuardDuty's OWN configuration ("GuardDuty Runtime Monitoring should be enabled").
# The security-pillar split gives detector enablement and config posture to
# security-scanner and gives threat-scanner the job of reading what the detectors found, and the
# existing carve-out already keeps this agent silent when GuardDuty is off. These reach us through
# Security Hub rather than a direct check, so that carve-out never caught them, and the result was
# that "turn on a GuardDuty feature" outranked every real GuardDuty detection this agent reports
# (#378).
#
# Filtered HERE and not in `_control_filters`, and the reason is load-bearing: Security
# Hub offers no reliable filter field for a control-id prefix, a wrong field makes the live API
# raise, the raise is swallowed by the `except ClientError` below, and the lens silently returns
# nothing. Mocked tests cannot catch that. A client-side prefix match has no such failure mode.
#
# Narrow on purpose. Security Hub controls cover everything and many are posture-shaped; a general
# "drop posture controls" rule has no crisp line to draw and would gut the lens. This family is
# defensible only because the carve-out already names this exact overlap.
# security-scanner covers these directly now (#386): `scan_guardduty_feature_coverage` reads the
# detector's own feature configuration, so coverage of the underlying gap is not lost. The shape
# of the report does change: three `high` per-control findings here become one `medium`
# per-region feature-coverage finding there, which is the intended outcome of the pillar split,
# not a side effect to gloss over.
_EXCLUDED_CONTROL_PREFIX = "GuardDuty."


def _resource_type_for(ids: list[str]) -> str:
    """Name the RESOURCE these ids point at, not the detector that reported them (#374).

    A control finding declared `aws:securityhub:control` while carrying EC2, KMS, ECS and
    GuardDuty ARNs, which is not a resource type at all: it names Security Hub. The output
    contract's `resource_audit` flags exactly that mismatch, and on the reference corpus it fired
    on 199 of this lens's 283 findings. Nothing repairs it, so the finding shipped mislabelled
    and anything grouping by resource type routed it to a service the customer does not operate.

    Derivable because a control targets one resource kind: 57 of 57 findings measured carried
    ARNs of exactly ONE service. `threat-vuln` already does this, emitting aws:ecr:repository
    rather than aws:inspector2:finding.

    Falls back to `_CONTROL_TYPE` rather than guessing when the ids name several services. That
    was never observed, and the point of not guessing is that a silent first-wins would misroute
    every id after the first. The fallback is still a mismatch the audit will flag, which is the
    correct outcome: a finding spanning services genuinely has no single true resource type.
    """
    services: set[str] = set()
    kinds: set[str | None] = set()
    for value in ids:
        match = _ARN.match(value)
        if match is None:
            continue
        services.add(match.group(1))
        rest = match.group(2)
        # `security-group/sg-0c70` and `cluster:prd` both yield their kind; a bare `my-bucket`
        # (arn:aws:s3:::my-bucket) has none, and inventing one from the bucket name would put a
        # customer identifier in a type field.
        kinds.add(re.split(r"[/:]", rest, maxsplit=1)[0] if re.search(r"[/:]", rest) else None)
    if len(services) != 1:
        return _CONTROL_TYPE
    kind = kinds.pop() if len(kinds) == 1 else None
    return f"aws:{services.pop()}:{kind or 'resource'}"


_DISABLED_CODES = {
    "InvalidAccessException",
    "ResourceNotFoundException",
    "SubscriptionRequiredException",
}


def _control_filters(region: str) -> dict:
    """Active, failing control checks only, excluding GuardDuty/Inspector product findings.

    Scoped to `region` because a cross-region finding aggregator makes GetFindings in the
    aggregation region return every linked region's findings as well. This lens runs once per
    region, so without the scope the aggregation region re-reports every other region's failing
    controls under its own region, and they spend its `_CAP` too. `Region` is a documented
    AwsSecurityFindingFilters field and was verified against the live API before shipping, which
    matters here: a wrong field raises, the raise is swallowed below, and the lens goes silent.
    """
    return {
        "Region": [{"Comparison": "EQUALS", "Value": region}],
        "RecordState": [{"Comparison": "EQUALS", "Value": "ACTIVE"}],
        "WorkflowStatus": [
            {"Comparison": "EQUALS", "Value": "NEW"},
            {"Comparison": "EQUALS", "Value": "NOTIFIED"},
        ],
        "ComplianceStatus": [{"Comparison": "EQUALS", "Value": "FAILED"}],
        "ProductName": [{"Comparison": "NOT_EQUALS", "Value": p} for p in _EXCLUDED_PRODUCTS],
    }


def _control_id(f: dict) -> str:
    comp = f.get("Compliance", {}) or {}
    if comp.get("SecurityControlId"):
        return comp["SecurityControlId"]
    pf = f.get("ProductFields", {}) or {}
    if pf.get("ControlId"):
        return pf["ControlId"]
    arn = pf.get("StandardsControlArn", "")
    if arn:
        return arn.split("/")[-1]
    return f.get("GeneratorId", "unknown")


def _is_own(resource: dict, own: OwnResources) -> bool:
    """`resource` is one of a finding's Resources, which carry the resource's own tags."""
    tags = [{"Key": k, "Value": v} for k, v in (resource.get("Tags") or {}).items()]
    return own.resource(resource.get("Id") or "", lambda: tags)


def _own_controls_finding(region: str, minor: list[dict]) -> list[Finding]:
    """Lower-severity controls that fail on nothing but what OpsyBots created."""
    if not minor:
        return []
    return [
        _candidate(
            finding_id=f"threat-control-minor-opsybots-{region}",
            severity_str="info",
            title=(
                f"{len(minor)} lower-severity control(s) fail only on OpsyBots' own resources in "
                f"{region}"
            ),
            description=(
                "OpsyBots created every resource these Security Hub controls fail on, and its "
                "CloudFormation template sets how they are configured."
            ),
            resource_type=_CONTROL_TYPE,
            resource_ids=sorted(m["cid"] for m in minor),
            region=region,
            evidence_query=(
                "securityhub.get_findings(ComplianceStatus=FAILED) (minor bucket), controls "
                "failing only on OpsyBots' own resources"
            ),
            evidence_raw={
                "controls": len(minor),
                "by_severity": tier_mix(m["sev"] for m in minor),
                "failed_resources": sorted({r for m in minor for r in m["resources"]}),
            },
            rec_summary="No change needed.",
            action_type="informational",
            tags=["securityhub", "controls", "opsybots"],
            metadata={SEVERITY_CEILING_KEY: "info"},
        )
    ]


def scan_securityhub_controls(region: str, sh, own: OwnResources = OwnResources()) -> list[Finding]:
    try:
        sh.describe_hub()
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        if code in _DISABLED_CODES:
            return [
                _candidate(
                    finding_id=f"threat-securityhub-disabled-{region}",
                    severity_str="low",
                    title=f"Security Hub CSPM not enabled in {region}",
                    description=(
                        "Security Hub CSPM is off in this region, so no control-check results are "
                        "available. Enabling it surfaces failing controls for the standards you "
                        "turn on, such as AWS FSBP and the CIS AWS Foundations Benchmark."
                    ),
                    resource_type="aws:securityhub:hub",
                    resource_ids=["(none)"],
                    region=region,
                    evidence_query="securityhub.describe_hub",
                    evidence_raw={"error": code},
                    rec_summary=(
                        "Enable Security Hub CSPM and the standards you need (FSBP, CIS); enabling "
                        "Security Hub also enables it, but if you enable Security Hub CSPM on its "
                        "own, first turn on AWS Config resource recording in this region."
                    ),
                    action_type="informational",
                    tags=["securityhub", "controls", "coverage", "disabled"],
                )
            ]
        raise  # a denial is recorded by run_scan as a refusal; anything else is a scanner error

    raw: list[dict] = []
    stopped_at_cap = False
    try:
        for page in sh.get_paginator("get_findings").paginate(
            Filters=_control_filters(region),
            SortCriteria=[{"Field": "SeverityNormalized", "SortOrder": "desc"}],
        ):
            for f in page.get("Findings", []):
                # Exclude BEFORE the count, not after. This used to run further down, once
                # `raw` had already been built, capped and sliced, so GuardDuty.* controls
                # sorted near the top by SeverityNormalized spent cap slots and were then
                # thrown away: a real failing control sorted just past the pre-exclusion 500th
                # position was never read, and `stopped_at_cap` could fire purely because of
                # findings that were discarded. The filtering stays entirely client-side, for
                # the reason in the comment above _EXCLUDED_CONTROL_PREFIX.
                if _control_id(f).startswith(_EXCLUDED_CONTROL_PREFIX):
                    continue
                raw.append(f)
            if len(raw) > _CAP:
                stopped_at_cap = True
                break
    except ClientError as e:
        if skip_if_refused(e, "securityhub:GetFindings"):
            return []
        raise
    raw = raw[:_CAP]  # HARD cap to prevent overshoot
    if not raw:
        return []

    by_control: dict[str, dict] = {}
    for f in raw:
        cid = _control_id(f)
        sev = securityhub_severity((f.get("Severity", {}) or {}).get("Label", "INFORMATIONAL"))
        g = by_control.setdefault(
            cid, {"sev": sev, "title": f.get("Title") or cid, "resources": set(), "theirs": False}
        )
        g["sev"] = max_severity(g["sev"], sev)
        resources = [r for r in f.get("Resources", []) if r.get("Id")]
        g["resources"].update(r["Id"] for r in resources)
        # A failure that names no resource says nothing about whose it is, so it is the customer's.
        g["theirs"] |= not resources or not all(_is_own(r, own) for r in resources)

    out: list[Finding] = []
    minor: list[dict] = []
    for cid, g in by_control.items():
        if g["sev"] in ("critical", "high"):
            out.append(
                _candidate(
                    finding_id=stable_id("threat-control", cid, region),
                    severity_str=g["sev"],
                    title=f"Failing control {cid}: {g['title']}",
                    description=(
                        f"Security Hub reports control {cid} failing on {len(g['resources'])} "
                        f"resource(s) in {region}."
                    ),
                    resource_type=_resource_type_for(sorted(g["resources"])),
                    resource_ids=sorted(g["resources"]) or ["(none)"],
                    region=region,
                    evidence_query=(
                        "securityhub.get_findings(ComplianceStatus=FAILED, excl GuardDuty/"
                        "Inspector products, excl GuardDuty.* controls)"
                    ),
                    evidence_raw={"control_id": cid, "failed_resources": len(g["resources"])},
                    rec_summary=(
                        "Remediate the failing control per its Security Hub guidance, or suppress "
                        "with a documented exception."
                    ),
                    tags=["securityhub", "controls", "compliance"],
                    # Security Hub already graded this finding and this lens carries that grade
                    # through unchanged, so the review has no evidence the detector lacked and
                    # nothing to add above it. Capping at the native severity is what makes the
                    # passthrough claim true rather than merely intended: without it a native
                    # `high` could be graded `critical`, which is where #377's only surviving
                    # oscillation came from. A ceiling only caps, so a downgrade stays available.
                    metadata={SEVERITY_CEILING_KEY: g["sev"]},
                )
            )
        else:
            minor.append({"cid": cid, **g})

    # Only when every failure was read: past the cap, one of the customer's could be among the rest.
    # A serious control is never set apart, because OpsyBots leaves none failing on purpose.
    ours = [] if stopped_at_cap else [m for m in minor if not m["theirs"]]
    out += _own_controls_finding(region, ours)
    minor = [m for m in minor if m not in ours]
    if minor:
        has_medium = any(m["sev"] == "medium" for m in minor)
        out.append(
            _candidate(
                finding_id=f"threat-control-minor-{region}",
                severity_str="medium" if has_medium else "low",
                title=f"{len(minor)} lower-severity failing control(s) in {region}",
                description=(
                    "Medium and low failing Security Hub controls, grouped. Work down on the "
                    "compliance-remediation cadence."
                ),
                resource_type="aws:securityhub:control",
                resource_ids=[m["cid"] for m in minor],
                region=region,
                evidence_query="securityhub.get_findings(ComplianceStatus=FAILED) (minor bucket)",
                evidence_raw={
                    "controls": len(minor),
                    # Graded by `has_medium`, so the mix is the audit trail (#390).
                    "by_severity": tier_mix(m["sev"] for m in minor),
                },
                rec_summary="Remediate the lower-severity failing controls during routine compliance work.",
                tags=["securityhub", "controls", "summary"],
            )
        )

    if stopped_at_cap:
        out.append(
            _candidate(
                finding_id=f"threat-controls-truncated-{region}",
                severity_str="medium",
                title=f"Only the {_CAP} most severe failing control findings were read in {region}",
                description=(
                    "Security Hub reports more failing control findings than this agent reads in "
                    "one run, and the GetFindings call it pages through returns no total, so the "
                    "exact total is not known here. The control findings above are the most "
                    "severe; they are not the complete set."
                ),
                resource_type="aws:securityhub:coverage",
                resource_ids=["(hub)"],
                region=region,
                evidence_query="securityhub.get_findings(ComplianceStatus=FAILED), severity DESC",
                evidence_raw={"read": _CAP, "more_remain": True},
                rec_summary=(
                    "Review Security Hub directly for the full failing-control set, and disable "
                    "controls or standards that do not apply so the failing set reflects real gaps."
                ),
                action_type="informational",
                tags=["securityhub", "controls", "coverage", "truncated"],
            )
        )
    return out
