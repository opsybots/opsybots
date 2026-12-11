# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.schema import Finding, Severity

from ._common import EXTERNAL_ACCESS_ANALYZER_TYPES, _candidate

# ============ Tier 1: detection posture (per-region) ============


def _management_read_write_types(selectors: dict) -> set[str]:
    """The ReadWriteType of every MANAGEMENT event selector on a trail.

    Both shapes matter and only reading one is how this gap survives. The classic
    `EventSelectors` list carries `ReadWriteType` directly; `AdvancedEventSelectors`, which AWS
    defaults new trails to, expresses the same restriction as a field selector on `readOnly`,
    so a trail created in the last few years has no ReadWriteType field at all.

    An EMPTY set means the trail declares no management-event selector this role could read,
    which is not evidence of narrowing and must not be reported as an issue.
    """
    out: set[str] = set()
    for sel in selectors.get("EventSelectors") or []:
        if sel.get("IncludeManagementEvents", True):
            out.add(sel.get("ReadWriteType", "All"))
    for adv in selectors.get("AdvancedEventSelectors") or []:
        fields = {f.get("Field"): f for f in adv.get("FieldSelectors") or []}
        category = fields.get("eventCategory") or {}
        if "Management" not in (category.get("Equals") or []):
            continue
        read_only = fields.get("readOnly")
        if read_only is None:
            out.add("All")
        else:
            out.add("ReadOnly" if (read_only.get("Equals") or []) == ["true"] else "WriteOnly")
    return out


def scan_cloudtrail_posture(region: str, ct) -> list[Finding]:
    # Run once, in us-east-1 only: with includeShadowTrails=True a single region sees ALL trails
    # (incl. multi-region trails homed elsewhere), so running per-region would re-report each trail
    # once per region. Mirrors the account-global / us-east-1-only pattern used for the S3 checks.
    if region != "us-east-1":
        return []
    try:
        # includeShadowTrails=True so multi-region trails created in another region are visible here.
        trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    except ClientError as e:
        return [
            _candidate(
                finding_id=f"sec-cloudtrail-error-{region}",
                severity_str="high",
                title=f"CloudTrail describe-trails failed in {region}",
                description=f"Could not enumerate CloudTrail trails in {region}: {e}",
                resource_type="aws:cloudtrail:trail",
                resource_ids=["?"],
                region=region,
                evidence_query="cloudtrail.describe_trails",
                evidence_raw={"error": str(e)},
                rec_summary="Investigate CloudTrail API permissions and re-run.",
                tags=["cloudtrail", "error"],
            )
        ]
    multi_region = [t for t in trails if t.get("IsMultiRegionTrail")]
    if not multi_region:
        return [
            _candidate(
                finding_id=f"sec-cloudtrail-no-multiregion-{region}",
                severity_str="critical",
                title=f"No multi-region CloudTrail trail visible from {region}",
                description=(
                    "No multi-region trail returned from describe-trails in this region. CloudTrail is the "
                    "audit foundation for compliance and incident response; without a trail, API calls in a "
                    "region are kept only in CloudTrail's 90-day Event history."
                ),
                resource_type="aws:cloudtrail:trail",
                resource_ids=["(none)"],
                region=region,
                evidence_query="cloudtrail.describe_trails(includeShadowTrails=True)",
                evidence_raw={"trail_count": 0, "multi_region_count": 0},
                rec_summary="Create a multi-region trail with log file validation, KMS encryption, and CW Logs integration as the canonical audit source.",
                tags=["cloudtrail", "compliance", "detection"],
                metadata={"compliance_signal": True},
            )
        ]
    issues_per_trail: list[dict] = []
    stopped: list[str] = []
    for t in multi_region:
        name = t.get("Name")
        issues = []
        if not t.get("LogFileValidationEnabled"):
            issues.append("log_file_validation_disabled")
        if not t.get("KmsKeyId"):
            issues.append("not_kms_encrypted")
        if not t.get("CloudWatchLogsLogGroupArn"):
            issues.append("no_cwlogs_integration")
        # Configuration is not delivery. A trail can have all three controls set and be
        # STOPPED, and describe_trails says nothing about it, so this check read a stopped
        # multi-region trail as posture-clean on the fleet's flagship daily security check.
        target = t.get("TrailARN") or name
        # NOT caught here. A ClientError on either read below is left to PROPAGATE out of this
        # function, on purpose: `run_scan` (shared/opsybots_agents/scanning.py) turns an
        # uncaught exception into a named per-check error and degrades the run to partial,
        # which is what tells the customer this trail was not actually checked. Swallowing it
        # and continuing is the exact false all-clear LD9 exists to remove: an unreadable trail
        # would come out indistinguishable from a verified-healthy one, no finding and no error,
        # so a trail that is genuinely stopped or narrowed to WriteOnly reads clean and the run
        # still reports success. Both actions are already granted in both tracks, so a denial
        # here is transient or resource-level, not a permission gap, but "I could not check" is
        # not the same claim as "this trail is fine", and only propagating says the true thing.
        #
        # This deliberately differs from a per-resource skip such as cost-watchdog's idle-load-
        # balancer check, where staying silent on an unreadable resource is safe because the
        # finding there recommends DELETION and silence only means not recommending one. Here
        # silence means missing a real detection gap, so the safe direction is inverted: unknown
        # must surface as an error, not as clean.
        if not ct.get_trail_status(Name=target).get("IsLogging", False):
            stopped.append(name)
        # ReadWriteType is what decides whether the trail actually covers read AND write
        # management events, which is what the catalog entry for this check claims. Switching
        # a trail to WriteOnly to control CloudWatch Logs ingestion cost is a documented
        # cost-control pattern, so this is a configuration customers reach deliberately. A
        # ClientError here is left to propagate for the same reason as get_trail_status above.
        selectors = ct.get_event_selectors(TrailName=target)
        read_write = _management_read_write_types(selectors)
        if read_write and read_write != {"All"}:
            issues.append(f"management_events_{'_'.join(sorted(read_write))}_only")
        if issues:
            issues_per_trail.append({"name": name, "issues": issues})

    out: list[Finding] = []
    if stopped:
        out.append(
            _candidate(
                finding_id=f"sec-cloudtrail-not-logging-{region}",
                severity_str="high",
                title=f"{len(stopped)} multi-region CloudTrail trail(s) are configured but not logging",
                description=(
                    f"{len(stopped)} multi-region trail(s) exist and are configured, but "
                    "CloudTrail reports IsLogging=false, so no API activity is being recorded. "
                    "A stopped trail is harder to notice than a missing one: it satisfies every "
                    "check that reads only the trail's configuration."
                ),
                resource_type="aws:cloudtrail:trail",
                resource_ids=stopped,
                region=region,
                evidence_query="cloudtrail.get_trail_status filter IsLogging=false",
                evidence_raw={"stopped_trails": stopped},
                rec_summary=(
                    "Restart logging on each trail (start-logging --name <trail>) and confirm "
                    "IsLogging reads true afterwards."
                ),
                tags=["cloudtrail", "compliance", "detection"],
                metadata={"compliance_signal": True},
            )
        )
    if issues_per_trail:
        out.append(
            _candidate(
                finding_id=f"sec-cloudtrail-posture-{region}",
                severity_str="medium",
                title=f"{len(issues_per_trail)} CloudTrail trail(s) missing recommended controls",
                description=(
                    f"{len(issues_per_trail)} multi-region trail(s) lack one or more of: log "
                    "file validation, KMS encryption, CloudWatch Logs integration, or coverage "
                    "of both read and write management events. CIS AWS Foundations Benchmark "
                    "v3.0 expects log file validation (3.2) and KMS encryption (3.5); "
                    "CloudWatch Logs integration makes API activity queryable in near real "
                    "time; a trail narrowed to write-only events records no read activity at "
                    "all."
                ),
                resource_type="aws:cloudtrail:trail",
                resource_ids=[i["name"] for i in issues_per_trail],
                region=region,
                evidence_query=(
                    "cloudtrail.describe_trails + get_event_selectors filter on missing controls"
                ),
                evidence_raw=issues_per_trail,
                rec_summary=(
                    "Enable log file validation, point at a KMS CMK, and integrate with "
                    "CloudWatch Logs via update-trail; set the management event selector back "
                    "to All if it has been narrowed."
                ),
                tags=["cloudtrail", "compliance", "detection"],
                metadata={"compliance_signal": True},
            )
        )
    return out


def scan_guardduty_enabled(region: str, gd) -> list[Finding]:
    try:
        detector_ids = [
            d
            for page in gd.get_paginator("list_detectors").paginate()
            for d in page.get("DetectorIds", [])
        ]
    except ClientError as e:
        return [
            _candidate(
                finding_id=f"sec-guardduty-error-{region}",
                severity_str="high",
                title=f"GuardDuty list-detectors failed in {region}",
                description=f"Could not enumerate GuardDuty detectors in {region}: {e}",
                resource_type="aws:guardduty:detector",
                resource_ids=["?"],
                region=region,
                evidence_query="guardduty.list_detectors",
                evidence_raw={"error": str(e)},
                rec_summary="Investigate API permissions and re-run.",
                tags=["guardduty", "error"],
            )
        ]
    if not detector_ids:
        return [
            _candidate(
                finding_id=f"sec-guardduty-not-enabled-{region}",
                severity_str="high",
                title=f"GuardDuty not enabled in {region}",
                description=(
                    "No GuardDuty detector exists in this region. GuardDuty provides AWS-managed threat "
                    "detection (compromised IAM credentials, unusual API calls, EC2 reconnaissance); "
                    "missing in any in-scope region is a detection gap."
                ),
                resource_type="aws:guardduty:detector",
                resource_ids=["(none)"],
                region=region,
                evidence_query="guardduty.list_detectors",
                evidence_raw={"detector_count": 0},
                rec_summary="Enable GuardDuty in this region (create-detector --enable). Cost is usage-based; enabling GuardDuty for the first time also turns on its protection plans except Runtime Monitoring, so review them afterward.",
                tags=["guardduty", "compliance", "detection"],
                metadata={"compliance_signal": True},
            )
        ]
    return []


# The optional GuardDuty detection sources, mapped to human labels. This set exists because #378
# removed the `GuardDuty.*` Security Hub control family from threat-scanner (detector configuration
# is this agent's half of the security-pillar split), and reading the detector directly rather than
# the control means the check still works on an account with GuardDuty but no Security Hub.
#
# FLOW_LOGS, CLOUD_TRAIL and DNS_LOGS are absent because they are GuardDuty's foundational sources:
# they are not independently switchable, so reporting them would be reporting noise.
#
# AI_PROTECTION and AI_ANALYST are absent for a different reason, and it is one with an expiry date:
# no control in the family that was removed covers them, so flagging them would be this agent
# inventing posture policy rather than restoring coverage that was lost. Revisit when AWS ships
# controls for them.
_OPTIONAL_FEATURES: dict[str, str] = {
    "S3_DATA_EVENTS": "S3 data event monitoring",
    "EKS_AUDIT_LOGS": "EKS audit log monitoring",
    "EBS_MALWARE_PROTECTION": "EBS malware protection",
    "RDS_LOGIN_EVENTS": "RDS login event monitoring",
    "LAMBDA_NETWORK_LOGS": "Lambda network activity monitoring",
    "RUNTIME_MONITORING": "Runtime Monitoring",
    # Present here so `_SUPERSEDED_FEATURES` below is the mechanism that excludes it, not an
    # accident of this dict never mentioning it. Its label is never shown: this key is always
    # filtered out before the disabled-status check runs.
    "EKS_RUNTIME_MONITORING": "EKS Runtime Monitoring (superseded by Runtime Monitoring)",
}

# Runtime Monitoring's per-workload agents, readable only from its own AdditionalConfiguration.
# `EKS_ADDON_MANAGEMENT` here is what Security Hub's GuardDuty.7 actually reports.
_RUNTIME_SUBFEATURES: dict[str, str] = {
    "EKS_ADDON_MANAGEMENT": "EKS Runtime Monitoring",
    "ECS_FARGATE_AGENT_MANAGEMENT": "ECS Fargate Runtime Monitoring",
    "EC2_AGENT_MANAGEMENT": "EC2 Runtime Monitoring",
}

# Skipped, and skipping them is load-bearing: AWS replaced the standalone EKS_RUNTIME_MONITORING
# feature with RUNTIME_MONITORING + EKS_ADDON_MANAGEMENT, but still RETURNS the old one, disabled,
# on accounts that have migrated. Reporting it as a gap reports something that is not one. The live
# reference account is in exactly that state, so this is a real false positive rather than a
# theoretical one.
#
# These keys stay listed in `_OPTIONAL_FEATURES` above and are excluded HERE, rather than simply
# being left out of that dict. Leaving them out would suppress them too, but by absence, and an
# absence cannot be tested: the check would pass whether the reasoning survived or not, and the
# next person to notice the missing feature would add it back with no signal that it was a
# decision. Excluding them explicitly means a test can delete this line and watch the false
# positive reappear.
_SUPERSEDED_FEATURES = frozenset({"EKS_RUNTIME_MONITORING"})

# The exclusion above only does anything for keys the loop actually visits, and the loop visits
# `_OPTIONAL_FEATURES`. Drop a superseded key from that dict and this guard goes back to being
# unreachable, which is the state it was written in and shipped in until a mutation check caught
# it. The suppression would still work by absence, so no test would fail and no behaviour would
# change; the next edit is the one that breaks. The coupling is asserted in
# `tests/test_detection.py` rather than here: this module is imported at Lambda cold start, so a
# module-level assert would turn a defect that changes no behaviour into an import-time crash of
# the whole function, in every region, on the fleet's only daily agent.


def _has_manually_managed_eks_agent(gd, detector_id: str) -> bool:
    """True when at least one covered EKS cluster manages its GuardDuty agent itself.

    AWS documents manual agent management as a supported alternative to the add-on, not a
    degraded state, and ListCoverage reports such a cluster with ManagementType MANUAL while
    its runtime events still reach GuardDuty. EKS_ADDON_MANAGEMENT therefore reads DISABLED
    forever on a GitOps-managed account, and reporting that as a gap produced a finding no
    remediation could clear short of switching to AUTO_MANAGED, which the account may have
    deliberately avoided.

    Fails SOFT: any read failure answers False, which keeps the pre-fix behaviour of reporting
    the gap rather than losing the scanner. guardduty:ListCoverage is already covered by the
    existing guardduty:List* grant in both tracks, so this is a transient-failure guard rather
    than an upgrade-lag one.

    ACCOUNT-WIDE, and that is a deliberate trade worth knowing: one MANUAL cluster suppresses
    the EKS_ADDON_MANAGEMENT gap for the whole detector, so an account with one MANUAL cluster
    and ten AUTO_MANAGED ones that have the add-on off reads clean. The alternative, reporting
    per cluster, is not available: the finding is per detector and per region, and splitting it
    would need a new finding_id and a catalog entry, which is a feature rather than a bug fix.
    The direction is chosen to match the rest of this release: suppressing a real gap on a
    mixed account is a coverage gap, while reporting one no remediation can clear is a finding
    that never closes, and the second is what LD8 exists to remove.
    """
    try:
        for page in gd.get_paginator("list_coverage").paginate(
            DetectorId=detector_id,
            FilterCriteria={
                "FilterCriterion": [
                    {"CriterionKey": "RESOURCE_TYPE", "FilterCondition": {"Equals": ["EKS"]}}
                ]
            },
        ):
            for resource in page.get("Resources", []) or []:
                details = (resource.get("ResourceDetails") or {}).get("EksClusterDetails") or {}
                if details.get("ManagementType") == "MANUAL":
                    return True
    except ClientError:
        return False
    return False


def scan_guardduty_feature_coverage(region: str, gd) -> list[Finding]:
    """Optional GuardDuty detection sources that are switched off on an ENABLED detector."""
    try:
        detector_ids = [
            d
            for page in gd.get_paginator("list_detectors").paginate()
            for d in page.get("DetectorIds", [])
        ]
    except ClientError:
        # `scan_guardduty_enabled` runs against the same client and reports an API failure as its
        # own finding; a second copy of that error would just be noise in the digest.
        return []
    if not detector_ids:
        # "GuardDuty is off" belongs to scan_guardduty_enabled, and to it alone: a second finding
        # saying every feature is disabled is the double-report the pillar split exists to stop.
        #
        # Deleting this line changes nothing observable, and no test can prove otherwise: with no
        # ids the loop below never runs, `disabled` stays empty, and the function returns [] from
        # the check further down. It is kept as the statement of ownership, and because a future
        # edit that moves work above that check would need it. Do not read the tests around it as
        # a guard on it.
        return []

    disabled: list[str] = []
    for detector_id in detector_ids:
        detector = gd.get_detector(DetectorId=detector_id)
        features = {f.get("Name"): f for f in detector.get("Features", []) or []}
        for name, label in _OPTIONAL_FEATURES.items():
            feature = features.get(name)
            # Two separate skips. Absent means this region does not offer the feature, which is
            # not a gap. Superseded means AWS still reports it but has replaced it, so its status
            # says nothing about coverage (see _SUPERSEDED_FEATURES above).
            if feature is None or name in _SUPERSEDED_FEATURES:
                continue
            if feature.get("Status") != "ENABLED":
                disabled.append(label)
        runtime = features.get("RUNTIME_MONITORING")
        # Only descend when the parent is ON. With it off, the parent IS the gap and is already
        # reported above, so enumerating its per-workload agents would count one gap four times.
        if runtime and runtime.get("Status") == "ENABLED":
            # Resolved at most once per detector, and only on the branch that needs it, so a
            # healthy account pays nothing for this check.
            manual_eks: bool | None = None
            for sub in runtime.get("AdditionalConfiguration", []) or []:
                if sub.get("Status") == "ENABLED":
                    continue
                if sub.get("Name") == "EKS_ADDON_MANAGEMENT":
                    if manual_eks is None:
                        manual_eks = _has_manually_managed_eks_agent(gd, detector_id)
                    if manual_eks:
                        continue
                # A malformed sub-config (no Name) or one AWS has not yet added to the map
                # above must still read as a readable gap rather than crash or show a raw
                # SCREAMING_SNAKE token in customer-facing text. Falling back to `sub.get`
                # `("Name")` itself would append `None` for the missing-Name case, and
                # `sorted(set(disabled))` then raises TypeError comparing NoneType to str.
                disabled.append(
                    _RUNTIME_SUBFEATURES.get(sub.get("Name")) or "an unrecognized sub-feature"
                )

    disabled = sorted(set(disabled))
    if not disabled:
        return []
    return [
        _candidate(
            finding_id=f"sec-guardduty-features-{region}",
            severity_str="medium",
            title=f"{len(disabled)} GuardDuty detection feature(s) disabled in {region}",
            description=(
                f"GuardDuty is enabled in {region} but these optional detection sources are off: "
                f"{', '.join(disabled)}. Each one is a class of activity the detector cannot see."
            ),
            resource_type="aws:guardduty:detector",
            resource_ids=sorted(detector_ids),
            region=region,
            evidence_query="guardduty.list_detectors + get_detector",
            evidence_raw={"disabled": disabled, "detectors": len(detector_ids)},
            rec_summary=(
                "Enable the missing detection sources with update-detector. Cost is usage-based; "
                "review EKS audit logs and Runtime Monitoring first if you run containers."
            ),
            # Deliberately NOT `coverage`: that tag is in SEVERITY_PINNED_TAGS and would stop the
            # review adjusting this for org context, which is the one judgment worth having here.
            tags=["guardduty", "detection", "detection-features"],
            # Deliberately NO compliance_signal. `sec-guardduty-not-enabled` is `high` AND carries
            # it, so under SIGNAL_BUMPS that finding now reaches `critical`. A detector that is on
            # but missing optional sources must stay well under a detector that is off, or this
            # agent recreates the inversion #378 removed from threat-scanner.
        )
    ]


def scan_vpc_flow_logs_coverage(region: str, ec2) -> list[Finding]:
    vpcs = []
    for page in ec2.get_paginator("describe_vpcs").paginate():
        vpcs.extend(page.get("Vpcs", []))
    if not vpcs:
        return []
    uncovered: list[dict] = []
    for v in vpcs:
        vpc_id = v["VpcId"]
        try:
            logs = [
                lg
                for page in ec2.get_paginator("describe_flow_logs").paginate(
                    Filter=[{"Name": "resource-id", "Values": [vpc_id]}]
                )
                for lg in page.get("FlowLogs", [])
            ]
            active = [lg for lg in logs if lg.get("FlowLogStatus") == "ACTIVE"]
            if not active:
                vpc_name = next(
                    (t.get("Value") for t in v.get("Tags", []) if t.get("Key") == "Name"),
                    None,
                )
                uncovered.append(
                    {
                        "vpc_id": vpc_id,
                        "is_default": v.get("IsDefault", False),
                        "cidr": v.get("CidrBlock"),
                        "name": vpc_name,
                    }
                )
        except ClientError:
            continue
    if not uncovered:
        return []
    sev: Severity = "high"
    return [
        _candidate(
            finding_id=f"sec-vpc-no-flow-logs-{region}",
            severity_str=sev,
            title=f"{len(uncovered)} VPC(s) without active flow logs in {region}",
            description=(
                f"{len(uncovered)} VPC(s) in {region} have no ACTIVE VPC Flow Log. Without flow logs, network "
                "telemetry needed for breach investigation, lateral-movement detection, and exfiltration "
                "analysis is unavailable. CIS AWS Foundations Benchmark v3.0 control 3.7 expects VPC "
                "flow logging in every VPC."
            ),
            resource_type="aws:ec2:vpc",
            resource_ids=[u["vpc_id"] for u in uncovered],
            region=region,
            evidence_query="ec2.describe_vpcs + describe_flow_logs (filter active)",
            evidence_raw=uncovered,
            rec_summary="Enable flow logs on each uncovered VPC (create-flow-logs --resource-type VPC --resource-ids <vpc-id> --traffic-type ALL --log-destination-type s3 --log-destination arn:aws:s3:::<vpc-logs-bucket>, or deliver to CloudWatch Logs).",
            confidence="high",
            tags=["vpc", "flow-logs", "compliance", "detection"],
            metadata={"compliance_signal": True},
        )
    ]


def scan_config_recorder_status(region: str, cfg) -> list[Finding]:
    try:
        recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
        statuses = cfg.describe_configuration_recorder_status().get(
            "ConfigurationRecordersStatus", []
        )
    except ClientError:
        return []
    if not recorders:
        return [
            _candidate(
                finding_id=f"sec-config-not-enabled-{region}",
                severity_str="medium",
                title=f"AWS Config not enabled in {region}",
                description=(
                    "No Config recorder exists in this region. Config provides resource configuration history "
                    "and rule-based compliance evaluation; absence in any in-scope region weakens the audit trail."
                ),
                resource_type="aws:config:recorder",
                resource_ids=["(none)"],
                region=region,
                evidence_query="config.describe_configuration_recorders",
                evidence_raw={"recorder_count": 0},
                rec_summary="Enable Config: put-configuration-recorder --recording-group allSupported=true, put-delivery-channel to the central Config bucket, then start-configuration-recorder (a recorder cannot start without a delivery channel); record global resource types such as IAM in exactly one Region to avoid duplicate configuration items.",
                tags=["config", "compliance"],
                metadata={"compliance_signal": True},
            )
        ]
    issues: list[dict] = []
    for r in recorders:
        name = r.get("name")
        status = next((s for s in statuses if s.get("name") == name), {})
        rg = r.get("recordingGroup", {})
        problems = []
        if not status.get("recording"):
            problems.append("not_recording")
        if status.get("lastStatus") not in (None, "SUCCESS", "PENDING"):
            problems.append(f"last_status={status.get('lastStatus')}")
        if not rg.get("allSupported"):
            problems.append("not_all_supported")
        if problems:
            issues.append({"name": name, "problems": problems})
    if not issues:
        return []
    sev: Severity = "medium"
    return [
        _candidate(
            finding_id=f"sec-config-recorder-issues-{region}",
            severity_str=sev,
            title=f"AWS Config recorder issues in {region}",
            description=(
                f"Config recorder(s) in {region} have issues: {', '.join(p for i in issues for p in i['problems'])}. "
                "Without `allSupported=true` and active recording, Config rule evaluations and the resource "
                "history dashboard are incomplete."
            ),
            resource_type="aws:config:recorder",
            resource_ids=[i["name"] for i in issues],
            region=region,
            evidence_query="config.describe_configuration_recorders + describe_configuration_recorder_status",
            evidence_raw=issues,
            rec_summary="Update the recorder to record all supported resource types (put-configuration-recorder), with global resource types such as IAM recorded in exactly one Region, and ensure status remains SUCCESS.",
            tags=["config", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


def scan_access_analyzer_enabled(region: str, aa) -> list[Finding]:
    try:
        analyzers = [
            a
            for page in aa.get_paginator("list_analyzers").paginate()
            for a in page.get("analyzers", [])
        ]
    except ClientError:
        return []
    active = [
        a
        for a in analyzers
        if a.get("status") == "ACTIVE" and a.get("type") in EXTERNAL_ACCESS_ANALYZER_TYPES
    ]
    if active:
        return []
    return [
        _candidate(
            finding_id=f"sec-access-analyzer-not-enabled-{region}",
            severity_str="medium",
            title=f"IAM Access Analyzer not enabled in {region}",
            description=(
                "No active IAM Access Analyzer in this region. Access Analyzer surfaces unintended cross-account "
                "and public-access exposure for S3, IAM, KMS, Lambda, SQS, Secrets Manager, and more; running "
                "it in every in-scope region is the canonical authoritative source for external-access surface."
            ),
            resource_type="aws:access-analyzer:analyzer",
            resource_ids=["(none)"],
            region=region,
            evidence_query="accessanalyzer.list_analyzers",
            evidence_raw={"active_analyzer_count": 0},
            rec_summary="Create an account-scoped external access analyzer in this region (create-analyzer --type ACCOUNT). External access analyzers are free.",
            tags=["access-analyzer", "compliance", "detection"],
        )
    ]


# ============ Tier 3: detection coverage map (us-east-1 only) ============


def scan_detection_coverage_map(
    *,
    cloudtrail_by_region: dict[str, int],
    guardduty_by_region: dict[str, int],
    config_by_region: dict[str, str],
    flow_logs_by_region: dict[str, dict],
    access_analyzer_by_region: dict[str, int],
) -> list[Finding]:
    rows = []
    for r in sorted(
        set(cloudtrail_by_region)
        | set(guardduty_by_region)
        | set(config_by_region)
        | set(flow_logs_by_region)
        | set(access_analyzer_by_region)
    ):
        rows.append(
            {
                "region": r,
                "cloudtrail_trails": cloudtrail_by_region.get(r, 0),
                "guardduty_detectors": guardduty_by_region.get(r, 0),
                "config_recorder_status": config_by_region.get(r, "missing"),
                "flow_logs_coverage": flow_logs_by_region.get(r, {}),
                "access_analyzers_active": access_analyzer_by_region.get(r, 0),
            }
        )
    return [
        _candidate(
            finding_id="sec-detection-coverage-map",
            severity_str="info",
            title=f"Detection coverage map across {len(rows)} region(s)",
            description=(
                "Snapshot of which detection services are enabled in each in-scope region. Each row shows the "
                "count of CloudTrail trails visible from that region, GuardDuty detector presence, Config "
                "recorder status, VPC flow log coverage, and Access Analyzer count. No action; used as input "
                "for the next access review."
            ),
            resource_type="aws:meta:detection-coverage",
            resource_ids=[r["region"] for r in rows],
            region=None,
            evidence_query="cross-region aggregate from per-region scanners",
            evidence_raw=rows,
            rec_summary="No action, informational. Use as the per-quarter detection coverage attestation.",
            confidence="high",
            action_type="informational",
            tags=["info", "detection", "coverage", "inventory"],
        )
    ]
