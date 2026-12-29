# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from . import pricing
from opsybots_agents import compute_optimizer as compute_optimizer_module
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.severity import SEVERITY_CEILING_KEY
from opsybots_agents.suppressions import SAVINGS_BY_ID_KEY
from .severity import severity_from_active_waste

NON_PROD_PATTERNS = re.compile(
    r"\b(dev|staging|stg|test|qa|sandbox|preview|pentest)\b", re.IGNORECASE
)
NON_PROD_TAG_VALUES = {"dev", "development", "staging", "stg", "test", "qa", "sandbox", "preview"}
_ENV_TAG_KEYS = {"environment", "env", "stage"}


def _candidate(
    *,
    finding_id: str,
    severity_str,
    title: str,
    description: str,
    resource_type: str,
    resource_ids: list[str],
    region: str | None,
    evidence_query: str,
    evidence_raw,
    rec_summary: str,
    rec_warning: str | None = None,
    impact_usd_monthly: float,
    confidence: str = "high",
    action_type: str = "manual_review",
    tags: list[str] | None = None,
    metadata: dict | None = None,
    savings_by_id: dict[str, float] | None = None,
) -> Finding:
    """`savings_by_id`: what each resource saves in dollars a month, for a finding whose resources
    save different amounts. Accepting one then takes off its own saving, not an even share."""
    resource = Resource.capped(type=resource_type, ids=resource_ids, region=region)
    if savings_by_id is not None:
        # Only the listed ones: no other can be accepted by id, and the map has to stay bounded.
        listed = {i: round(savings_by_id[i], 6) for i in resource.ids}
        metadata = {**(metadata or {}), SAVINGS_BY_ID_KEY: listed}
    return Finding(
        finding_id=finding_id,
        severity=severity_str,
        title=title,
        description=description,
        resource=resource,
        evidence=Evidence(query=evidence_query, raw=evidence_raw),
        recommendation=Recommendation(
            summary=rec_summary,
            warning=rec_warning,
            estimated_impact_usd_monthly=impact_usd_monthly,
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )


# --------------------- EBS ---------------------


def scan_unattached_ebs_volumes(region: str, ec2) -> list[Finding]:
    paginator = ec2.get_paginator("describe_volumes")
    vols = []
    for page in paginator.paginate(Filters=[{"Name": "status", "Values": ["available"]}]):
        vols.extend(page["Volumes"])
    if not vols:
        return []
    total_gb = sum(v["Size"] for v in vols)
    savings = {
        v["VolumeId"]: pricing.ebs_volume_monthly(v["Size"], v["VolumeType"], region) for v in vols
    }
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    ids = [v["VolumeId"] for v in vols]
    return [
        _candidate(
            finding_id=f"cw-ebs-unattached-{region}",
            severity_str=sev,
            title=f"{len(vols)} unattached EBS volumes accruing charges",
            description=(
                f"Found {len(vols)} unattached EBS volumes in {region}, totaling {total_gb} GB. "
                f"At current pricing, ~${monthly:,.2f}/mo of waste. Volumes in 'available' state are billed "
                "but not serving any instance."
            ),
            resource_type="aws:ec2:volume",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_volumes(Filters=[status=available])",
            evidence_raw=[
                {
                    "VolumeId": v["VolumeId"],
                    "Size": v["Size"],
                    "VolumeType": v["VolumeType"],
                    "CreateTime": v["CreateTime"].isoformat(),
                }
                for v in vols
            ],
            rec_summary="Snapshot-and-delete (or just delete if no longer needed). Confirm ownership via tags before action.",
            rec_warning=(
                "A deleted volume cannot be recovered unless a Recycle Bin retention rule keeps it, "
                "and then for 7 days at most. Take a snapshot first of any volume whose data may "
                "still be needed."
            ),
            impact_usd_monthly=-round(monthly, 2),
            tags=["waste", "ebs", "quick-win"],
            savings_by_id=savings,
        )
    ]


def scan_gp2_volumes(region: str, ec2) -> list[Finding]:
    paginator = ec2.get_paginator("describe_volumes")
    vols = []
    for page in paginator.paginate(Filters=[{"Name": "volume-type", "Values": ["gp2"]}]):
        vols.extend(page["Volumes"])
    if not vols:
        return []
    total_gb = sum(v["Size"] for v in vols)
    savings = {v["VolumeId"]: pricing.gp2_to_gp3_savings_monthly(v["Size"], region) for v in vols}
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    ids = [v["VolumeId"] for v in vols]
    return [
        _candidate(
            finding_id=f"cw-ebs-gp2-{region}",
            severity_str=sev,
            title=f"{len(vols)} EBS gp2 volumes, gp3 migration available",
            description=(
                f"Found {len(vols)} gp2 volumes in {region} ({total_gb} GB). gp3 costs ~20% less per GB "
                "and includes 3,000 IOPS and 125 MiB/s. A large gp2 volume that delivers more than that "
                "keeps its performance on gp3 only with extra IOPS or throughput, which is billed "
                f"separately and not counted here. Estimated savings ${monthly:,.2f}/mo."
            ),
            resource_type="aws:ec2:volume",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_volumes(Filters=[volume-type=gp2])",
            evidence_raw=[{"VolumeId": v["VolumeId"], "Size": v["Size"]} for v in vols],
            rec_summary="Modify each volume from gp2 to gp3 (online operation, no instance restart). Use modify-volume.",
            impact_usd_monthly=-round(monthly, 2),
            tags=["waste", "ebs", "modernization"],
            savings_by_id=savings,
        )
    ]


def scan_orphan_snapshots(region: str, ec2, age_days: int = 365) -> list[Finding]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=age_days)
    paginator = ec2.get_paginator("describe_snapshots")
    snaps = []
    for page in paginator.paginate(OwnerIds=["self"]):
        snaps.extend(page["Snapshots"])
    old = [s for s in snaps if s["StartTime"] < cutoff]
    if not old:
        return []
    # AWS stores and bills an archived snapshot in full, so deleting it saves exactly that. A standard
    # one shares its unchanged blocks, even with snapshots of another volume, and AWS does not report
    # which are its own, so there the size is only a ceiling.
    savings = {s["SnapshotId"]: 0.0 for s in old}
    archived_gb: list[float] = []
    standard: list[tuple[float, str]] = []
    for s in old:
        full_gb = (s.get("FullSnapshotSizeInBytes") or 0) / 1024**3
        if full_gb and s.get("StorageTier") == "archive":
            archived_gb.append(full_gb)
            savings[s["SnapshotId"]] = pricing.ebs_snapshot_archive_monthly(full_gb, region)
        else:
            # Without its letter a zone is the Region, or a Local Zone, which has its own rate.
            zone = s.get("AvailabilityZone")
            standard.append((full_gb or s["VolumeSize"], zone[:-1] if zone else region))
    monthly = sum(savings.values())
    cost = ""
    if archived_gb:
        cost += (
            f" The archive tier holds {len(archived_gb)} of them. AWS bills an archived snapshot for its "
            f"full size, so deleting what is there would save ~${monthly:,.2f}/mo "
            f"({sum(archived_gb):,.1f} GB at list price). Deleting one less than 90 days after it was "
            "archived still costs the rest of the 90 days."
        )
    if standard:
        ceiling = sum(pricing.ebs_snapshot_monthly(gb, place) for gb, place in standard)
        cost += (
            f" {'The rest' if archived_gb else 'They'} hold up to {sum(gb for gb, _ in standard):,.1f} GB, "
            f"which costs at most ~${ceiling:,.2f}/mo at list price. The real charge can be much lower: "
            "snapshots share their unchanged blocks, so deleting one frees only what no other snapshot "
            "uses. AWS does not report how much that is, so no saving is counted for them."
        )
    return [
        _candidate(
            finding_id=f"cw-ebs-old-snapshots-{region}",
            severity_str=_severity_of_saving(monthly),
            title=f"{len(old)} EBS snapshots older than {age_days} days",
            description=(
                f"Found {len(old)} self-owned EBS snapshots in {region} older than {age_days} days.{cost}"
            ),
            resource_type="aws:ec2:snapshot",
            resource_ids=[s["SnapshotId"] for s in old],
            region=region,
            evidence_query=f"ec2.describe_snapshots(OwnerIds=[self]) filtered StartTime<{cutoff.date()}",
            evidence_raw=[
                {
                    "SnapshotId": s["SnapshotId"],
                    "VolumeSize": s["VolumeSize"],
                    "FullSnapshotSizeInBytes": s.get("FullSnapshotSizeInBytes"),
                    "StorageTier": s.get("StorageTier"),
                    "StartTime": s["StartTime"].isoformat(),
                }
                for s in old[:50]
            ],
            rec_summary="Review and delete snapshots no longer required by retention policy. Confirm AMIs do not reference them first.",
            rec_warning=(
                "A deleted snapshot cannot be recovered unless a Recycle Bin retention rule keeps it, "
                "and then only until the rule's retention period ends. An old snapshot can be the "
                "only copy of a volume that no longer exists, so check what it holds first."
            ),
            impact_usd_monthly=-round(monthly, 2) if monthly else 0,
            confidence="low",
            tags=["waste", "ebs-snapshot", "long-tail"],
            savings_by_id=savings if archived_gb else None,
        )
    ]


# --------------------- EIP ---------------------

# Both the EIP finding and the NAT gateway finding ask for an address to be released.
_RELEASED_ADDRESS_WARNING = (
    "A released Elastic IP address may not come back, so check that no DNS record or allowlist "
    "still uses it."
)


def scan_unassociated_eips(region: str, ec2) -> list[Finding]:
    addrs = ec2.describe_addresses()["Addresses"]
    idle = [a for a in addrs if not a.get("AssociationId")]
    if not idle:
        return []
    monthly = len(idle) * pricing.eip_idle_monthly(region)
    sev = severity_from_active_waste(monthly)
    ids = [a["AllocationId"] for a in idle]
    return [
        _candidate(
            finding_id=f"cw-eip-unassociated-{region}",
            severity_str=sev,
            title=f"{len(idle)} unassociated Elastic IPs",
            description=(
                f"Found {len(idle)} unassociated EIPs in {region} accruing ~${monthly:,.2f}/mo "
                "(public IPv4 pricing). AWS bills an Elastic IP every hour it stays allocated, "
                "associated or not, so releasing an unneeded one is what ends the charge."
            ),
            resource_type="aws:ec2:eip",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_addresses() filtered AssociationId is None",
            evidence_raw=[
                {
                    "AllocationId": a["AllocationId"],
                    "PublicIp": a["PublicIp"],
                    "Name": next(
                        (t["Value"] for t in a.get("Tags", []) if t["Key"] == "Name"), None
                    ),
                }
                for a in idle
            ],
            rec_summary="Release any EIPs no longer needed. If retained for future use, document the reason via tag.",
            rec_warning=_RELEASED_ADDRESS_WARNING,
            impact_usd_monthly=-round(monthly, 2),
            tags=["waste", "eip", "quick-win"],
        )
    ]


# --------------------- ELB (ALB / NLB) ---------------------


def scan_idle_load_balancers(region: str, elbv2) -> list[Finding]:
    lbs = []
    for page in elbv2.get_paginator("describe_load_balancers").paginate():
        lbs.extend(page["LoadBalancers"])
    if not lbs:
        return []
    idle: list[dict] = []
    for lb in lbs:
        tgs: list[dict] = []
        for tgpage in elbv2.get_paginator("describe_target_groups").paginate(
            LoadBalancerArn=lb["LoadBalancerArn"]
        ):
            tgs.extend(tgpage["TargetGroups"])
        unknown_health = False
        # Two shapes make `healthy == 0` meaningless rather than idle, and this finding
        # recommends DELETING the load balancer, which ELB will actually do.
        #
        # A lambda target group has health checks DISABLED by default, so its targets report
        # TargetHealth.State `unavailable` with ReasonCode Target.HealthCheckDisabled and never
        # `healthy`, however much live traffic the ALB serves. A listener that only redirects
        # or returns a fixed response has no target group at all, so the count never leaves 0.
        #
        # Skip rather than guess, which is the precedent the CLOUDFRONT branch of
        # scan_unassociated_waf_acls already sets in this file: reporting nothing is correct
        # when we do not know the answer; reporting "delete this" is how live infrastructure
        # gets deleted.
        #
        # BOTH shapes are ALB-only, so the skip is scoped to `application` and NOTHING else.
        # Redirect and fixed-response listener actions do not exist on a Network or Gateway
        # Load Balancer, and a lambda TargetType is ALB-only too: an NLB or GWLB listener
        # forwards to a target group or it serves nothing. So an NLB or GWLB with zero target
        # groups is not unreadable, it is plainly idle, and skipping it would trade a visible
        # false positive for an INVISIBLE false negative. A noisy finding gets reported; a
        # missing one is never noticed.
        if lb["Type"] == "application" and (
            not tgs or any(tg.get("TargetType") == "lambda" for tg in tgs)
        ):
            continue
        healthy = 0
        for tg in tgs:
            try:
                hdesc = elbv2.describe_target_health(TargetGroupArn=tg["TargetGroupArn"])
                healthy += sum(
                    1
                    for t in hdesc["TargetHealthDescriptions"]
                    if t["TargetHealth"]["State"] == "healthy"
                )
            except ClientError as e:
                # NOT a bare `pass`, which is what this loop used to do. A swallowed error
                # leaves `healthy` undercounted, and an undercount pushes the load balancer
                # toward `healthy == 0`, which is the "delete this" finding: the swallow biases
                # in exactly the destructive direction this task exists to remove. A denied
                # target group is skipped, since one unreadable group should not cost the whole
                # scanner, but the load balancer is then UNKNOWN rather than idle and is not
                # reported. Anything else propagates, the same skip-or-raise shape Task 8
                # applies to three sibling scanners.
                if not skip_if_refused(e, "elasticloadbalancing:DescribeTargetHealth"):
                    raise
                unknown_health = True
        if unknown_health:
            continue
        if healthy == 0:
            idle.append(
                {
                    "Name": lb["LoadBalancerName"],
                    "Arn": lb["LoadBalancerArn"],
                    "Type": lb["Type"],
                    "TargetGroups": len(tgs),
                }
            )
    if not idle:
        return []
    savings = {}
    for lb in idle:
        if lb["Type"] == "application":
            savings[lb["Arn"]] = pricing.alb_base_monthly(region)
        else:
            # DescribeLoadBalancers returns three types: application, network and gateway. A
            # Gateway Load Balancer is a separately-priced product line (AWS bills it under its
            # own region-LoadBalancerUsage and region-LCUUsage codes), so pricing it at the NLB
            # rate is wrong. The correct hourly rate is DEFERRED rather than guessed: it could
            # not be isolated from the Pricing API, and inventing one would be worse than a
            # known-stale figure. See triage-cost-watchdog.md, ld3.
            savings[lb["Arn"]] = pricing.nlb_base_monthly(region)
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    ids = [lb["Arn"] for lb in idle]
    return [
        _candidate(
            finding_id=f"cw-elb-idle-{region}",
            severity_str=sev,
            title=f"{len(idle)} load balancers with zero healthy targets",
            description=(
                f"Found {len(idle)} ALB/NLB/GWLB in {region} with no healthy backend targets. "
                f"Base hourly charges total ~${monthly:,.2f}/mo (excluding LCU/data charges). "
                "Zero healthy targets typically means either decommissioned, mid-deploy, or pre-prod left running."
            ),
            resource_type="aws:elasticloadbalancingv2:loadbalancer",
            resource_ids=ids,
            region=region,
            evidence_query=(
                "elbv2.describe_load_balancers + describe_target_groups + "
                "describe_target_health (filter healthy==0, excluding application load "
                "balancers with a lambda target group or no target group)"
            ),
            evidence_raw=idle,
            rec_summary=(
                "Confirm each LB is unused (check DNS records / app ownership) and delete it, "
                "turning off deletion protection first if it is on. A load balancer cannot be "
                "stopped; it bills every hour it exists."
            ),
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "elb", "quick-win"],
            savings_by_id=savings,
        )
    ]


# --------------------- NAT Gateway ---------------------


def scan_idle_nat_gateways(region: str, ec2, cloudwatch, lookback_days: int = 7) -> list[Finding]:
    ngws = []
    for page in ec2.get_paginator("describe_nat_gateways").paginate(
        Filter=[{"Name": "state", "Values": ["available"]}]
    ):
        ngws.extend(page["NatGateways"])
    if not ngws:
        return []
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    idle: list[dict] = []
    for ng in ngws:
        try:
            resp = cloudwatch.get_metric_statistics(
                Namespace="AWS/NATGateway",
                MetricName="BytesOutToDestination",
                Dimensions=[{"Name": "NatGatewayId", "Value": ng["NatGatewayId"]}],
                StartTime=start,
                EndTime=end,
                Period=86400,
                Statistics=["Sum"],
            )
            total_bytes = sum(p["Sum"] for p in resp["Datapoints"])
        except ClientError as e:
            if not skip_if_refused(e, "cloudwatch:GetMetricStatistics"):
                raise
            total_bytes = -1
        if total_bytes == 0:
            idle.append(
                {
                    "NatGatewayId": ng["NatGatewayId"],
                    "VpcId": ng["VpcId"],
                    "SubnetId": ng["SubnetId"],
                }
            )
    if not idle:
        return []
    monthly = len(idle) * pricing.nat_gateway_base_monthly(region)
    sev = severity_from_active_waste(monthly)
    ids = [n["NatGatewayId"] for n in idle]
    return [
        _candidate(
            finding_id=f"cw-natgw-idle-{region}",
            severity_str=sev,
            title=f"{len(idle)} NAT Gateways with zero outbound traffic in last {lookback_days}d",
            description=(
                f"{len(idle)} NAT Gateways in {region} processed 0 bytes outbound in the last {lookback_days} days. "
                f"Base hourly charges alone total ~${monthly:,.2f}/mo. Likely orphaned from a decommissioned VPC or subnet."
            ),
            resource_type="aws:ec2:nat-gateway",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_nat_gateways + cloudwatch BytesOutToDestination Sum over 7d",
            evidence_raw=idle,
            rec_summary=(
                "Confirm no resources rely on the route table entry, then delete the NAT gateway "
                "and release its Elastic IP if nothing else needs it, since deleting the gateway "
                "does not release the address."
            ),
            rec_warning=_RELEASED_ADDRESS_WARNING,
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "nat-gateway"],
        )
    ]


# --------------------- CloudWatch Logs ---------------------


# Setting or shortening a retention period is what both log findings ask for.
_LOG_RETENTION_WARNING = (
    "A new retention period deletes the existing events that are older than it."
)


def _own_log_groups_finding(region: str, groups: list[dict]) -> list[Finding]:
    """The log groups an earlier version of OpsyBots left behind."""
    if not groups:
        return []
    n = len(groups)
    kilobytes = sum(g["storedBytes"] for g in groups) / 1024
    return [
        _candidate(
            finding_id=f"cw-logs-no-retention-opsybots-{region}",
            severity_str="info",
            title=f"{n} log group(s) left by an earlier version of OpsyBots in {region}",
            description=(
                f"OpsyBots does not write to {'this log group' if n == 1 else 'these log groups'} "
                f"any more. An earlier version did, with no retention setting, so the "
                f"{kilobytes:,.1f} KB of logs left there will not expire."
            ),
            resource_type="aws:logs:log-group",
            resource_ids=[g["logGroupName"] for g in groups],
            region=region,
            evidence_query=(
                "logs.describe_log_groups() filtered retentionInDays is None and storedBytes>0, "
                "OpsyBots' own unused log groups"
            ),
            evidence_raw=[{"name": g["logGroupName"], "bytes": g["storedBytes"]} for g in groups],
            rec_summary="No change needed. OpsyBots works the same if you delete them.",
            rec_warning="Deleting a log group deletes the logs in it for good.",
            impact_usd_monthly=0,
            action_type="informational",
            tags=["cloudwatch-logs", "opsybots", "info"],
            metadata={SEVERITY_CEILING_KEY: "info"},
        )
    ]


def scan_log_groups_no_retention(
    region: str, logs, own: OwnResources = OwnResources()
) -> list[Finding]:
    groups: list[dict] = []
    for page in logs.get_paginator("describe_log_groups").paginate():
        groups.extend(page["logGroups"])
    no_retention = [
        g for g in groups if not g.get("retentionInDays") and g.get("storedBytes", 0) > 0
    ]
    # Only the ones nothing writes to. OpsyBots sets a retention on every log group it uses, so one
    # without it was changed by somebody and is a gap like any other.
    unused = [g for g in no_retention if own.unused_log_group(g["logGroupName"])]
    ours = _own_log_groups_finding(region, unused)
    no_retention = [g for g in no_retention if g not in unused]
    if not no_retention:
        return ours
    total_bytes = sum(g["storedBytes"] for g in no_retention)
    monthly = pricing.cw_log_storage_monthly(total_bytes, region)
    # The draft is the BASE severity. The compliance bump is applied once, centrally, by
    # output_contract (#380): bumping here as well as in the prompt meant the model was handed
    # an already-bumped draft and told to bump it, and `cw-logs-no-retention` flapped between
    # `low` and `medium` depending on whether it re-derived the base or read the draft.
    sev = severity_from_active_waste(monthly)
    ids = [g["logGroupName"] for g in no_retention]
    top10 = sorted(no_retention, key=lambda g: -g["storedBytes"])[:10]
    return [
        _candidate(
            finding_id=f"cw-logs-no-retention-{region}",
            severity_str=sev,
            title=f"{len(no_retention)} CloudWatch log groups with NEVER_EXPIRES retention",
            description=(
                f"{len(no_retention)} log groups in {region} have no retention policy, holding "
                f"{total_bytes / (1024**3):,.1f} GB of stored logs (~${monthly:,.2f}/mo). "
                "Indefinite retention is also an audit smell: most compliance frameworks expect a documented "
                "log lifecycle."
            ),
            resource_type="aws:logs:log-group",
            resource_ids=ids,
            region=region,
            evidence_query="logs.describe_log_groups() filtered retentionInDays is None and storedBytes>0",
            evidence_raw={
                "total_groups": len(no_retention),
                "total_gb": round(total_bytes / (1024**3), 2),
                "top_10_by_size": [
                    {"name": g["logGroupName"], "gb": round(g["storedBytes"] / (1024**3), 2)}
                    for g in top10
                ],
            },
            rec_summary="Export any logs you must keep (create-export-task to S3) before applying a retention policy; then apply a default (e.g., 90 days for app logs, 365 for audit) and tag groups by purpose to drive policy.",
            rec_warning=_LOG_RETENTION_WARNING,
            impact_usd_monthly=-round(monthly, 2),
            tags=["waste", "cloudwatch-logs", "compliance", "quick-win"],
            metadata={"compliance_signal": True},
            savings_by_id={
                g["logGroupName"]: pricing.cw_log_storage_monthly(g["storedBytes"], region)
                for g in no_retention
            },
        ),
        *ours,
    ]


def scan_log_groups_long_retention(region: str, logs, threshold_days: int = 365) -> list[Finding]:
    groups: list[dict] = []
    for page in logs.get_paginator("describe_log_groups").paginate():
        groups.extend(page["logGroups"])
    long_ret = [
        g
        for g in groups
        if g.get("retentionInDays")
        and g["retentionInDays"] > threshold_days
        and g.get("storedBytes", 0) > 0
    ]
    if not long_ret:
        return []
    total_bytes = sum(g["storedBytes"] for g in long_ret)
    monthly = pricing.cw_log_storage_monthly(total_bytes, region)
    if monthly < 1.0:
        return []
    sev = severity_from_active_waste(monthly)
    ids = [g["logGroupName"] for g in long_ret]
    return [
        _candidate(
            finding_id=f"cw-logs-long-retention-{region}",
            severity_str=sev,
            title=f"{len(long_ret)} log groups with retention > {threshold_days} days",
            description=(
                f"{len(long_ret)} log groups in {region} retain logs longer than {threshold_days} days, "
                f"holding {total_bytes / (1024**3):,.1f} GB (~${monthly:,.2f}/mo). "
                "Long retention may be intentional for audit logs but is often excessive for app logs."
            ),
            resource_type="aws:logs:log-group",
            resource_ids=ids,
            region=region,
            evidence_query=f"logs.describe_log_groups() filtered retentionInDays > {threshold_days}",
            evidence_raw={"count": len(long_ret), "gb": round(total_bytes / (1024**3), 2)},
            rec_summary=(
                "Review per group; reduce retention where audit policy doesn't require multi-year "
                "retention. For logs you must keep, export them to S3 before reducing retention and "
                "move them to a Glacier storage class with an S3 lifecycle rule."
            ),
            rec_warning=_LOG_RETENTION_WARNING,
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "cloudwatch-logs"],
            savings_by_id={
                g["logGroupName"]: pricing.cw_log_storage_monthly(g["storedBytes"], region)
                for g in long_ret
            },
        )
    ]


# --------------------- RDS ---------------------


def _is_non_prod(name: str, tags: list[dict]) -> bool:
    if NON_PROD_PATTERNS.search(name):
        return True
    for t in tags or []:
        if (
            t.get("Key", "").lower() in _ENV_TAG_KEYS
            and t.get("Value", "").lower() in NON_PROD_TAG_VALUES
        ):
            return True
    return False


def _severity_of_saving(monthly: float):
    """The waste band, except that a finding with no saving to claim stays low: an info finding
    reads as a passed check."""
    return severity_from_active_waste(monthly) if monthly > 0 else "low"


def _rds_price_notes(region: str, engines: list[str], monthly: float, unpriced: int) -> str:
    """What the amount in an RDS instance finding is, and what it leaves out."""
    notes = ""
    if monthly > 0:
        notes += (
            f" Amounts are AWS's us-east-1 on-demand list prices ({pricing.RDS_RATES_AS_OF}), "
            "before any reservation or discount."
        )
        if region != "us-east-1":
            notes += " Most other regions cost more."
    licensed = sum(any(e in engine for e in ("oracle", "sqlserver", "db2")) for engine in engines)
    if monthly > 0 and licensed:
        notes += f" License cost is not counted ({licensed} on Oracle, SQL Server or Db2)."
    if unpriced:
        notes += f" There is no recorded price for {unpriced} of them, so nothing is counted there."
    return notes


def scan_rds_multiaz_nonprod(region: str, rds) -> list[Finding]:
    instances = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page["DBInstances"])
    candidates = []
    for db in instances:
        if not db.get("MultiAZ"):
            continue
        name = db["DBInstanceIdentifier"]
        try:
            tags = rds.list_tags_for_resource(ResourceName=db["DBInstanceArn"])["TagList"]
        except ClientError as e:
            if not skip_if_refused(e, "rds:ListTagsForResource"):
                raise
            # A name match decides non-prod before tags are consulted, so the name alone is
            # still judged when the tags were refused.
            tags = []
        if _is_non_prod(name, tags):
            env_tag = next(
                (t.get("Value") for t in tags or [] if t.get("Key", "").lower() in _ENV_TAG_KEYS),
                None,
            )
            candidates.append(
                {
                    "id": name,
                    "class": db["DBInstanceClass"],
                    "engine": db["Engine"],
                    "env_tag": env_tag,
                }
            )
    if not candidates:
        return []
    # A Multi-AZ instance costs twice the Single-AZ rate, so turning it off saves that rate once.
    prices = {c["id"]: pricing.rds_instance_monthly(c["class"], c["engine"]) for c in candidates}
    unpriced = [i for i, price in prices.items() if price is None]
    savings = {i: price or 0.0 for i, price in prices.items()}
    monthly = sum(savings.values())
    sev = _severity_of_saving(monthly)
    saving = (
        f", so turning it off would save ~${monthly:,.2f}/mo in instance charges. The second copy "
        "of the storage is not counted."
        if monthly > 0
        else "."
    )
    return [
        _candidate(
            finding_id=f"cw-rds-multiaz-nonprod-{region}",
            severity_str=sev,
            title=f"{len(candidates)} non-prod RDS instances running Multi-AZ",
            description=(
                f"{len(candidates)} RDS instances in {region} appear to be non-prod (name or env tag matches "
                "dev/staging/qa/test/sandbox/preview/pentest) but are configured Multi-AZ. Multi-AZ doubles "
                f"the per-instance hourly cost{saving}"
                + _rds_price_notes(
                    region, [c["engine"] for c in candidates], monthly, len(unpriced)
                )
            ),
            resource_type="aws:rds:db",
            resource_ids=[c["id"] for c in candidates],
            region=region,
            evidence_query="rds.describe_db_instances + name/tag heuristic for non-prod + MultiAZ=true",
            evidence_raw=candidates,
            rec_summary="Verify env classification per instance; disable Multi-AZ on confirmed non-prod (modify-db-instance --no-multi-az). Keep Multi-AZ for any DB that handles real customer load even in staging.",
            impact_usd_monthly=-round(monthly, 2) if monthly else 0,
            confidence="low",
            tags=["waste", "rds", "multi-az", "heuristic"],
            savings_by_id=savings,
        )
    ]


def scan_rds_oversized_storage(
    region: str, rds, cloudwatch, free_pct_threshold: float = 0.5, lookback_days: int = 14
) -> list[Finding]:
    instances = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page["DBInstances"])
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    candidates = []
    for db in instances:
        allocated_gb = db.get("AllocatedStorage", 0)
        if allocated_gb < 50:
            continue
        try:
            resp = cloudwatch.get_metric_statistics(
                Namespace="AWS/RDS",
                MetricName="FreeStorageSpace",
                Dimensions=[{"Name": "DBInstanceIdentifier", "Value": db["DBInstanceIdentifier"]}],
                StartTime=start,
                EndTime=end,
                Period=86400,
                Statistics=["Average"],
            )
            if not resp["Datapoints"]:
                continue
            avg_free_bytes = sum(p["Average"] for p in resp["Datapoints"]) / len(resp["Datapoints"])
            free_gb = avg_free_bytes / (1024**3)
            free_pct = free_gb / allocated_gb
        except ClientError as e:
            if not skip_if_refused(e, "cloudwatch:GetMetricStatistics"):
                raise
            continue
        if free_pct >= free_pct_threshold:
            candidates.append(
                {
                    "id": db["DBInstanceIdentifier"],
                    "class": db["DBInstanceClass"],
                    "allocated_gb": allocated_gb,
                    "avg_free_gb": round(free_gb, 1),
                    "free_pct": round(free_pct, 2),
                    "multi_az": bool(db.get("MultiAZ")),
                    "cluster_member": bool(db.get("DBClusterIdentifier")),
                }
            )
    if not candidates:
        return []
    # Per instance, because the rate depends on the deployment. RDS storage is not EC2 EBS
    # storage: it is billed under its own SKUs and replicated with the deployment, so the old
    # single ebs_volume_monthly rate understated the recoverable waste by 1.44x to 4.3x and
    # could leave a genuinely high-band finding reading medium or low.
    savings = {
        c["id"]: pricing.rds_storage_monthly(
            c["allocated_gb"] * (c["free_pct"] - 0.3),
            region,
            multi_az=c["multi_az"],
            cluster_member=c["cluster_member"],
        )
        for c in candidates
    }
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    return [
        _candidate(
            finding_id=f"cw-rds-oversized-storage-{region}",
            severity_str=sev,
            title=f"{len(candidates)} RDS instances with >50% free storage",
            description=(
                f"{len(candidates)} RDS instances in {region} are running with >50% free storage on average over "
                f"{lookback_days}d. RDS storage is allocated and billed even if unused. Reducing it to 30% "
                f"headroom would save ~${monthly:,.2f}/mo at RDS gp3 storage rates, which are higher than the "
                "equivalent EC2 EBS rates and are charged per copy on a Multi-AZ deployment. Storage autoscaling "
                "cannot shrink storage already allocated, so reclaiming it takes a Blue/Green switchover or a "
                "migration."
            ),
            resource_type="aws:rds:db",
            resource_ids=[c["id"] for c in candidates],
            region=region,
            evidence_query="rds.describe_db_instances + cloudwatch FreeStorageSpace 14d avg",
            evidence_raw=candidates,
            rec_summary="Enable storage autoscaling (modify-db-instance --max-allocated-storage) to stop further over-allocation; it cannot shrink storage already allocated. To reclaim it, use an RDS Blue/Green deployment with a smaller target, or migrate to a new, smaller instance.",
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "rds", "storage"],
            savings_by_id=savings,
        )
    ]


def _rds_next_size_down(rds, engine: str, instance_class: str) -> str | None:
    """The next smaller size of the same family that AWS sells for this engine in this region.

    Asked rather than tabled, because engines differ: SQL Server Enterprise starts at xlarge where
    PostgreSQL starts at large, and Aurora sells no burstable class below medium.
    """
    paginator = rds.get_paginator("describe_orderable_db_instance_options")
    for smaller in pricing.rds_smaller_classes(instance_class):
        pages = paginator.paginate(Engine=engine, DBInstanceClass=smaller)
        if any(page["OrderableDBInstanceOptions"] for page in pages):
            return smaller
    return None


def scan_rds_idle_cpu(
    region: str, rds, cloudwatch, cpu_threshold: float = 10.0, lookback_days: int = 14
) -> list[Finding]:
    instances = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page["DBInstances"])
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    candidates = []
    next_sizes: dict[tuple[str, str], str | None] = {}
    for db in instances:
        instance_class = db["DBInstanceClass"]
        if instance_class == "db.serverless":
            continue  # It has no size to step down.
        try:
            resp = cloudwatch.get_metric_statistics(
                Namespace="AWS/RDS",
                MetricName="CPUUtilization",
                Dimensions=[{"Name": "DBInstanceIdentifier", "Value": db["DBInstanceIdentifier"]}],
                StartTime=start,
                EndTime=end,
                Period=86400,
                Statistics=["Maximum", "Average"],
            )
            if not resp["Datapoints"]:
                continue
            max_cpu = max(p["Maximum"] for p in resp["Datapoints"])
            avg_cpu = sum(p["Average"] for p in resp["Datapoints"]) / len(resp["Datapoints"])
        except ClientError as e:
            if not skip_if_refused(e, "cloudwatch:GetMetricStatistics"):
                raise
            continue
        if max_cpu < cpu_threshold:
            engine = db.get("Engine", "")
            key = (engine, instance_class)
            if key not in next_sizes:
                next_sizes[key] = _rds_next_size_down(rds, engine, instance_class)
            if next_sizes[key] is None and instance_class.startswith("db.t"):
                continue  # The burstable families are the bottom of the range.
            candidates.append(
                {
                    "id": db["DBInstanceIdentifier"],
                    "class": instance_class,
                    "engine": engine,
                    "multi_az": bool(db.get("MultiAZ")),
                    "non_prod": _is_non_prod(db["DBInstanceIdentifier"], db.get("TagList") or []),
                    "next_size_down": next_sizes[key],
                    "max_cpu_pct_14d": round(max_cpu, 2),
                    "avg_cpu_pct_14d": round(avg_cpu, 2),
                }
            )
    if not candidates:
        return []
    savings = {c["id"]: 0.0 for c in candidates}
    unpriced, smallest, in_multiaz_finding = [], [], []
    for c in candidates:
        price = pricing.rds_instance_monthly(c["class"], c["engine"])
        if price is None:
            unpriced.append(c["id"])
        elif c["next_size_down"] is None:
            smallest.append(c["id"])
        else:
            step = price - pricing.rds_instance_monthly(c["next_size_down"], c["engine"])
            if c["multi_az"] and c["non_prod"]:
                # scan_rds_multiaz_nonprod already claims the second copy at today's size.
                in_multiaz_finding.append(c["id"])
            elif c["multi_az"]:
                step *= 2
            savings[c["id"]] = step
    monthly = sum(savings.values())
    sev = _severity_of_saving(monthly)
    saving = f", and dropping one size would save ~${monthly:,.2f}/mo" if monthly > 0 else ""
    notes = _rds_price_notes(region, [c["engine"] for c in candidates], monthly, len(unpriced))
    if smallest:
        notes += (
            f" The smallest size of the family is already in use on {len(smallest)} of them, so going "
            "smaller there means changing family, and nothing is counted for that."
        )
    if in_multiaz_finding:
        notes += (
            f" The non-prod Multi-AZ finding also covers {len(in_multiaz_finding)} of them, so only "
            "the Single-AZ cost is counted here."
        )
    return [
        _candidate(
            finding_id=f"cw-rds-idle-cpu-{region}",
            severity_str=sev,
            title=f"{len(candidates)} RDS instances with low CPU (<{cpu_threshold}% max over {lookback_days}d)",
            description=(
                f"{len(candidates)} RDS instances in {region} never exceeded {cpu_threshold}% CPU over the last "
                f"{lookback_days}d. Strong candidate for a smaller instance class{saving}.{notes}"
            ),
            resource_type="aws:rds:db",
            resource_ids=[c["id"] for c in candidates],
            region=region,
            evidence_query="rds.describe_db_instances + cloudwatch CPUUtilization 14d max < threshold",
            evidence_raw=candidates,
            rec_summary=(
                "Move to a smaller instance class (modify-db-instance --db-instance-class) during a "
                "maintenance window."
            ),
            rec_warning=compute_optimizer_module.RESIZE_WARNINGS["rds"],
            impact_usd_monthly=-round(monthly, 2) if monthly else 0,
            confidence="medium",
            tags=["waste", "rds", "right-sizing"],
            # Read by reconcile.py, so that a price Compute Optimizer has for one of these survives.
            metadata={"no_saving_ids": unpriced + smallest} if unpriced or smallest else None,
            savings_by_id=savings,
        )
    ]


def _rds_snapshot_size_gb(snapshot: dict) -> float | None:
    """What the snapshot holds in full, or None when AWS does not say.

    AWS reports that for an instance snapshot. Otherwise the size of the disk is the most it can
    hold, except that Aurora, DocumentDB and Neptune have no fixed disk and answer 0 or 1.
    """
    full = snapshot.get("FullSnapshotSizeInBytes")
    if full:
        return round(full / 1024**3, 2)
    allocated = snapshot.get("AllocatedStorage") or 0
    return allocated if allocated > 1 else None


def scan_rds_old_manual_snapshots(region: str, rds, age_days: int = 90) -> list[Finding]:
    cutoff = datetime.now(timezone.utc) - timedelta(days=age_days)
    old: list[dict] = []
    for page in rds.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual"):
        for s in page["DBSnapshots"]:
            if s.get("SnapshotCreateTime") and s["SnapshotCreateTime"] < cutoff:
                old.append(
                    {
                        "id": s["DBSnapshotIdentifier"],
                        "kind": "db-snapshot",
                        "engine": s.get("Engine", ""),
                        "size_gb": _rds_snapshot_size_gb(s),
                        "created": s["SnapshotCreateTime"].isoformat(),
                    }
                )
    # Aurora storage and snapshots are CLUSTER-level constructs with their own operation, and
    # describe_db_snapshots does not return them at all, so an Aurora-only estate read as a
    # clean pass here with real snapshot spend unexamined. rds:Describe* already covers this
    # call in the onboarding template, and security-scanner's public-snapshot check already pages both
    # operations for the same reason.
    for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(SnapshotType="manual"):
        for s in page["DBClusterSnapshots"]:
            if s.get("SnapshotCreateTime") and s["SnapshotCreateTime"] < cutoff:
                old.append(
                    {
                        "id": s["DBClusterSnapshotIdentifier"],
                        "kind": "db-cluster-snapshot",
                        "engine": s.get("Engine", ""),
                        "size_gb": _rds_snapshot_size_gb(s),
                        "created": s["SnapshotCreateTime"].isoformat(),
                    }
                )
    if not old:
        return []
    sized = [s for s in old if s["size_gb"] is not None]
    total_gb = sum(s["size_gb"] for s in sized)
    ceiling = sum(pricing.rds_backup_monthly(s["size_gb"], s["engine"], region) for s in sized)
    cost = ""
    if sized:
        cost = (
            f" They hold up to {total_gb:,.1f} GB, which costs at most ~${ceiling:,.2f}/mo at "
            "AWS's list price for backup storage. The real charge can be much lower, or nothing: "
            "RDS snapshots of one database share their unchanged blocks, and RDS backup storage is "
            "free up to the total size of the databases in the region."
        )
    if len(sized) < len(old):
        cost += f" AWS reports no size for {len(old) - len(sized)} of them"
        cost += ", so that figure leaves them out." if sized else "."
    ids = [s["id"] for s in old]
    return [
        _candidate(
            finding_id=f"cw-rds-old-snapshots-{region}",
            # Low by hand, since there is no amount to band: an info finding reads as a passed check.
            severity_str="low",
            title=f"{len(old)} RDS manual snapshots older than {age_days} days",
            description=(
                f"{len(old)} manual RDS DB instance and Aurora DB cluster snapshots in {region} are older "
                f"than {age_days} days. Manual snapshots persist forever unless explicitly deleted.{cost} "
                "AWS does not report how much deleting one would free, so no saving is counted."
            ),
            resource_type="aws:rds:snapshot",
            resource_ids=ids,
            region=region,
            evidence_query=(
                "rds.describe_db_snapshots + describe_db_cluster_snapshots "
                f"(SnapshotType=manual) filtered SnapshotCreateTime<{cutoff.date()}"
            ),
            evidence_raw=old[:50],
            rec_summary=(
                "Review manual snapshots; delete those superseded by automated retention. Keep any "
                "snapshot you may need to restore from: an export to S3 is Parquet for analysis and "
                "cannot be restored to a DB instance."
            ),
            rec_warning=(
                "A deleted RDS snapshot cannot be recovered, because Recycle Bin does not cover RDS. "
                "An old manual snapshot can be the only copy of a deleted database, or of data from "
                "before the automated backups start, so check what it holds first."
            ),
            # Zero: what deleting them saves depends on shared blocks and the free allowance, and
            # neither can be read.
            impact_usd_monthly=0,
            confidence="low",
            tags=["waste", "rds-snapshot", "long-tail"],
        )
    ]


# --------------------- DMS ---------------------


def scan_dms_idle_replication_instances(region: str, dms) -> list[Finding]:
    try:
        instances = []
        for page in dms.get_paginator("describe_replication_instances").paginate():
            instances.extend(page["ReplicationInstances"])
    except ClientError as e:
        # Not opted in to DMS is an answer no permission can change. A refusal is recorded.
        if e.response.get("Error", {}).get("Code") == "OptInRequired":
            return []
        if skip_if_refused(e, "dms:DescribeReplicationInstances"):
            return []
        raise
    if not instances:
        return []
    try:
        tasks = []
        for page in dms.get_paginator("describe_replication_tasks").paginate():
            tasks.extend(page["ReplicationTasks"])
    except ClientError as e:
        # Without the task list every instance would read idle, a delete recommendation made
        # on a read that never happened. Record the refusal and report nothing.
        if skip_if_refused(e, "dms:DescribeReplicationTasks"):
            return []
        raise
    busy_instance_arns = {
        t["ReplicationInstanceArn"]
        for t in tasks
        if t.get("Status") in {"running", "starting", "stopping", "moving", "modifying"}
    }
    idle = [r for r in instances if r["ReplicationInstanceArn"] not in busy_instance_arns]
    if not idle:
        return []
    savings = {
        r["ReplicationInstanceIdentifier"]: pricing.dms_replication_instance_monthly(
            r["ReplicationInstanceClass"], region
        )
        for r in idle
    }
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    ids = [r["ReplicationInstanceIdentifier"] for r in idle]
    return [
        _candidate(
            finding_id=f"cw-dms-idle-{region}",
            severity_str=sev,
            title=f"{len(idle)} DMS replication instances with no active tasks",
            description=(
                f"{len(idle)} DMS replication instances in {region} have no running/starting/modifying tasks. "
                f"Estimated ~${monthly:,.2f}/mo (instance hours, est. as t3.medium-equivalent). "
                "Idle replication instances are a classic post-migration leftover."
            ),
            resource_type="aws:dms:replication-instance",
            resource_ids=ids,
            region=region,
            evidence_query="dms.describe_replication_instances + describe_replication_tasks (no busy tasks)",
            evidence_raw=[
                {
                    "id": r["ReplicationInstanceIdentifier"],
                    "class": r["ReplicationInstanceClass"],
                    "status": r["ReplicationInstanceStatus"],
                }
                for r in idle
            ],
            rec_summary=(
                "If migration is complete, delete the migration tasks that reference the "
                "replication instance (AWS requires this first), then delete the instance. A "
                "replication instance cannot be stopped, so for occasional migrations delete it "
                "between runs and recreate it when needed."
            ),
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "dms"],
            savings_by_id=savings,
        )
    ]


# --------------------- Transfer Family ---------------------


def scan_transfer_family_idle(
    region: str, transfer, cloudwatch, lookback_days: int = 14
) -> list[Finding]:
    servers = []
    for page in transfer.get_paginator("list_servers").paginate():
        servers.extend(page["Servers"])
    if not servers:
        return []
    end = datetime.now(timezone.utc)
    start = end - timedelta(days=lookback_days)
    idle = []
    for s in servers:
        # Both directions. BytesIn and BytesOut are independent metrics, so a server used only
        # for outbound distribution (partners pulling files) has BytesIn 0 while being fully in
        # use, and this finding's recommendation is to delete it.
        # None means UNKNOWN, and is deliberately not a magic number. A sentinel like -1.0
        # would happen to work against `all(t == 0 ...)`, but only implicitly: it survives
        # because an unknown compares unequal to zero, so the guard reads as "both zero" while
        # actually meaning "no unknowns AND both zero". Since the finding this guards
        # recommends DELETING the server, that reasoning should be stated, not inferred. None
        # plus an explicit unknown check cannot be quietly broken by a later edit to the
        # comparison.
        totals: list[float | None] = []
        for metric in ("BytesIn", "BytesOut"):
            try:
                resp = cloudwatch.get_metric_statistics(
                    Namespace="AWS/Transfer",
                    MetricName=metric,
                    Dimensions=[{"Name": "ServerId", "Value": s["ServerId"]}],
                    StartTime=start,
                    EndTime=end,
                    Period=86400,
                    Statistics=["Sum"],
                )
            except ClientError as e:
                if not skip_if_refused(e, "cloudwatch:GetMetricStatistics"):
                    raise
                totals.append(None)
                continue
            points = resp["Datapoints"]
            # No datapoints is UNKNOWN, not zero: CloudWatch having nothing to say is not
            # evidence the server moved no bytes.
            totals.append(sum(p["Sum"] for p in points) if points else None)
        if any(t is None for t in totals):
            continue
        if all(t == 0 for t in totals):
            idle.append(
                {
                    "ServerId": s["ServerId"],
                    "Protocols": s.get("Protocols", []),
                    "State": s.get("State"),
                }
            )
    if not idle:
        return []
    savings = {
        s["ServerId"]: pricing.transfer_family_monthly(max(1, len(s.get("Protocols", []))), region)
        for s in idle
    }
    monthly = sum(savings.values())
    sev = severity_from_active_waste(monthly)
    ids = [s["ServerId"] for s in idle]
    return [
        _candidate(
            finding_id=f"cw-transfer-idle-{region}",
            severity_str=sev,
            title=f"{len(idle)} Transfer Family servers with zero transfer in {lookback_days}d",
            description=(
                f"{len(idle)} Transfer Family servers in {region} moved 0 bytes in and 0 bytes "
                f"out over the last {lookback_days}d. Hourly billing per protocol per server "
                f"totals ~${monthly:,.2f}/mo."
            ),
            resource_type="aws:transfer:server",
            resource_ids=ids,
            region=region,
            evidence_query=(
                f"transfer.list_servers + cloudwatch BytesIn and BytesOut sum over {lookback_days}d"
            ),
            evidence_raw=idle,
            rec_summary="If no longer in use, delete the server. Stopping a server does not stop its hourly billing, so deletion is the only way to end the charge.",
            rec_warning=(
                "A partner that sends files only now and then can look idle here. Deleting the "
                "server also deletes its users, and a replacement gets a different endpoint address."
            ),
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "transfer-family"],
            savings_by_id=savings,
        )
    ]


# --------------------- ACM Private CA ---------------------


def scan_unused_private_cas(region: str, acm_pca) -> list[Finding]:
    """Inventory of billing ACM Private CAs, priced by UsageMode.

    This check used to call `acm_pca.list_certificates`, which the ACM PCA API does not
    define. boto3 raises AttributeError for an undefined method name, which the `except
    ClientError` guard did not catch, so every account holding an ACTIVE or DISABLED CA turned
    this check into a scanner error and a partial run, and the finding was never emitted.

    There is no synchronous, read-only way to enumerate what a Private CA has issued. The only
    AWS-native route is CreateCertificateAuthorityAuditReport, which is asynchronous,
    rate-limited to once per 30 minutes per CA, and writes a report into a customer-supplied S3
    bucket this read-only agent has no way to provision. So the check no longer claims a CA is
    unused. It reports which CAs exist and what they cost, at info with no recoverable-waste
    figure, and leaves the usage judgment to the operator: the same correction
    scan_directory_service_inventory already carries for the same reason.

    The finding_id is deliberately unchanged. It is the suppression key, so renaming it would
    orphan every suppression written against it and bring the finding back.
    """
    cas = []
    for page in acm_pca.get_paginator("list_certificate_authorities").paginate():
        cas.extend(page["CertificateAuthorities"])
    items: list[dict] = []
    total_monthly = 0.0
    for ca in cas:
        # Only these two states bill. A CA still being created, already expired, failed or
        # deleted costs nothing and is not inventory worth reporting.
        if ca.get("Status") not in {"ACTIVE", "DISABLED"}:
            continue
        usage_mode = ca.get("UsageMode") or "GENERAL_PURPOSE"
        cost = pricing.private_ca_monthly(usage_mode)
        total_monthly += cost
        items.append(
            {
                "arn": ca["Arn"],
                "status": ca["Status"],
                "type": ca.get("Type"),
                "usage_mode": usage_mode,
                "monthly_usd_estimate": round(cost, 2),
                "created": ca.get("CreatedAt").isoformat() if ca.get("CreatedAt") else None,
            }
        )
    if not items:
        return []
    ids = [i["arn"] for i in items]
    return [
        _candidate(
            finding_id=f"cw-pca-unused-{region}",
            severity_str="info",
            title=f"{len(items)} ACM Private CA(s) in {region} (~${total_monthly:,.0f}/mo)",
            description=(
                f"{len(items)} ACM Private CA(s) in {region} are ACTIVE or DISABLED and "
                f"billing, totaling ~${total_monthly:,.0f}/mo at list rates. A general-purpose "
                "CA bills $400/mo and a short-lived-certificate CA $50/mo, in both cases "
                "regardless of how many certificates they have issued, and disabling a CA does "
                "not stop the charge. This is an inventory rather than a waste finding: AWS "
                "exposes no synchronous read-only way to list what a CA has issued, so no part "
                "of this total is known to be recoverable."
            ),
            resource_type="aws:acm-pca:certificate-authority",
            resource_ids=ids,
            region=region,
            evidence_query="acm-pca.list_certificate_authorities (Status in ACTIVE, DISABLED)",
            evidence_raw=items,
            rec_summary=(
                "Confirm each CA is genuinely unused before acting: check whether any "
                "automation still issues certificates from it, since this scan cannot. To stop "
                "the charge you must delete the CA (disabling it does not), and a deleted CA "
                "has a 7 to 30 day restore window."
            ),
            impact_usd_monthly=0,
            confidence="high",
            action_type="informational",
            tags=["info", "acm-pca", "high-fixed-cost", "review-needed"],
        )
    ]


# --------------------- Global Accelerator ---------------------


def scan_global_accelerator_no_endpoints(region: str, ga) -> list[Finding]:
    accels = []
    for page in ga.get_paginator("list_accelerators").paginate():
        accels.extend(page["Accelerators"])
    empty = []
    for a in accels:
        if a.get("Status") != "DEPLOYED":
            continue
        try:
            listeners = []
            for page in ga.get_paginator("list_listeners").paginate(
                AcceleratorArn=a["AcceleratorArn"]
            ):
                listeners.extend(page["Listeners"])
        except ClientError as e:
            # Unknown, not empty: an accelerator whose listeners were never read must not be
            # reported as having no endpoints.
            if not skip_if_refused(e, "globalaccelerator:ListListeners"):
                raise
            continue
        endpoint_count = 0
        unknown_endpoints = False
        for lst in listeners:
            try:
                eg = []
                for page in ga.get_paginator("list_endpoint_groups").paginate(
                    ListenerArn=lst["ListenerArn"]
                ):
                    eg.extend(page["EndpointGroups"])
            except ClientError as e:
                if not skip_if_refused(e, "globalaccelerator:ListEndpointGroups"):
                    raise
                unknown_endpoints = True
                continue
            endpoint_count += sum(len(g.get("EndpointDescriptions", [])) for g in eg)
        if endpoint_count == 0 and not unknown_endpoints:
            empty.append(
                {
                    "arn": a["AcceleratorArn"],
                    "name": a.get("Name"),
                    "ip_set_count": len(a.get("IpSets", [])),
                }
            )
    if not empty:
        return []
    monthly = len(empty) * pricing.global_accelerator_monthly()
    sev = severity_from_active_waste(monthly)
    ids = [e["arn"] for e in empty]
    return [
        _candidate(
            finding_id=f"cw-ga-no-endpoints-{region}",
            severity_str=sev,
            title=f"{len(empty)} Global Accelerator(s) with no endpoints",
            description=(
                f"{len(empty)} Global Accelerator(s) deployed but with no endpoints attached. "
                f"Fixed hourly charge ~${monthly:,.2f}/mo even with zero traffic."
            ),
            resource_type="aws:globalaccelerator:accelerator",
            resource_ids=ids,
            region=region,
            evidence_query="globalaccelerator.list_accelerators + list_listeners + list_endpoint_groups (zero endpoints)",
            evidence_raw=empty,
            rec_summary="Disable the unused accelerator, then delete it; an accelerator must be disabled before it can be deleted.",
            rec_warning=(
                "Deleting an accelerator gives up the static IP addresses AWS assigned to it, so "
                "check that nothing still uses them first."
            ),
            impact_usd_monthly=-round(monthly, 2),
            confidence="high",
            tags=["waste", "global-accelerator"],
        )
    ]


# --------------------- WAF ---------------------


def _all_web_acls(wafv2, scope: str) -> list[dict]:
    """Every Web ACL in `scope`, following `NextMarker` by hand.

    WAFv2 pages with NextMarker, but botocore ships no paginator for ListWebACLs, so
    `check-agents` Check 9 was structurally blind to this call and it read only the first
    page (#299). Terminates on a missing marker, an empty page, or a marker that stops
    advancing. That last guard is against spinning forever, and is deliberately NOT a page
    cap: a cap would reintroduce the silent truncation being fixed here.
    """
    acls: list[dict] = []
    marker: str | None = None
    seen: set[str] = set()
    while True:
        kwargs: dict = {"Scope": scope}
        if marker is not None:
            kwargs["NextMarker"] = marker
        resp = wafv2.list_web_acls(**kwargs)
        page = resp.get("WebACLs") or []
        acls.extend(page)
        marker = resp.get("NextMarker")
        if not marker or not page or marker in seen:
            return acls
        seen.add(marker)


# ListResourcesForWebACL checks a permission of the protected resource's own service as well as
# wafv2's, a different one per resource type ("Permissions for ListResourcesForWebACL", WAF
# Developer Guide). The role grants wafv2:List*, so a refusal names the service action an operator
# has to add, and Check 26 holds every value here to the role. Before #903 these refusals were
# swallowed; on v1.1.0 they all recorded wafv2:ListResourcesForWebACL, which the role has.
_WAF_ASSOCIATION_READS: dict[str, str] = {
    "APPLICATION_LOAD_BALANCER": "elasticloadbalancing:DescribeWebACLAssociation",
    "API_GATEWAY": "wafv2:ListResourcesForWebACL",
    "APPSYNC": "appsync:ListResourcesForWebACL",
    "COGNITO_USER_POOL": "cognito-idp:ListResourcesForWebACL",
    "APP_RUNNER_SERVICE": "apprunner:ListAssociatedServicesForWebAcl",
    "VERIFIED_ACCESS_INSTANCE": "ec2:DescribeVerifiedAccessInstanceWebAclAssociations",
    "AGENTCORE_GATEWAY": "bedrock-agentcore:GatewayListResourcesForWebACL",
    "ELB_PROXY": "elasticloadbalancing:ListProxyWafAssociations",
    "AMPLIFY": "amplify:ListResourcesForWebACL",
    "AMPLIFY_GEN_3": "amplifygen3:ListResourcesForWebACL",
}
# The two scopes take disjoint types: an Amplify app's ACL must be CLOUDFRONT-scoped (Amplify Gen 3's
# too: WAF refuses it on a REGIONAL ACL with "The WebACL must be in global scope").
_WAF_CLOUDFRONT_TYPES = ("AMPLIFY", "AMPLIFY_GEN_3")
_WAF_REGIONAL_TYPES = tuple(t for t in _WAF_ASSOCIATION_READS if t not in _WAF_CLOUDFRONT_TYPES)


def _type_not_offered_in_region(err: ClientError) -> bool:
    """WAF's answer for a resource type the region does not offer (App Runner in sa-east-1). No
    resource of that type can be attached there, so it is an answer of none, not a refusal. Read
    from the message because the response carries no Field; any other invalid parameter raises."""
    error = err.response.get("Error", {})
    return error.get("Code") == "WAFInvalidParameterException" and (
        "not supported in current region" in (error.get("Message") or "")
    )


def _acl_associations(wafv2, acl_arn: str, resource_types: tuple[str, ...]) -> int | None:
    """How many resources of `resource_types` an ACL protects, or None when a type was refused."""
    total = 0
    unknown = False
    for rt in resource_types:
        try:
            resp = wafv2.list_resources_for_web_acl(WebACLArn=acl_arn, ResourceType=rt)
        except ClientError as e:
            if _type_not_offered_in_region(e):
                continue
            if not skip_if_refused(e, _WAF_ASSOCIATION_READS[rt]):
                raise
            unknown = True
            continue
        total += len(resp.get("ResourceArns", []))
    return None if unknown else total


def scan_unassociated_waf_acls(
    region: str, wafv2, scope: str = "REGIONAL", cloudfront=None
) -> list[Finding]:
    acls = _all_web_acls(wafv2, scope)
    if not acls:
        return []

    if scope == "CLOUDFRONT":
        # wafv2.list_resources_for_web_acl NEVER returns CloudFront distributions. AWS's docs
        # are explicit that the CloudFront API must be used instead, so association for a
        # CLOUDFRONT-scoped ACL is resolved via cloudfront.list_distributions rather than the
        # REGIONAL resource-type loop below. CloudFront returns the Web ACL ARN (for WAFv2
        # ACLs) in each distribution's WebACLId field.
        #
        # If we cannot read CloudFront (for example no cloudfront:ListDistributions
        # permission), we cannot determine association, so fail safe and emit NOTHING.
        # Reporting nothing is correct when we do not know the answer. Reporting "delete this"
        # when we do not know the answer is how an actively-protecting WAF gets deleted.
        #
        # This association set covers DISTRIBUTIONS only, not distribution TENANTS
        # (cloudfront.list_distribution_tenants, whose entries carry Customizations.WebAcl.Arn).
        # An ACL attached only to a tenant is not in associated_arns below and would still be
        # misreported as unassociated waste. We deliberately do not add the extra API call here
        # (new IAM permission, wider scope); if you hit this, that is the gap.
        if cloudfront is None:
            return []
        associated_arns: set[str] = set()
        for page in cloudfront.get_paginator("list_distributions").paginate():
            for item in page.get("DistributionList", {}).get("Items", []):
                web_acl_id = item.get("WebACLId")
                if web_acl_id:
                    associated_arns.add(web_acl_id)
        unassociated = []
        for acl in acls:
            if acl["ARN"] in associated_arns:
                continue
            # AWS requires an Amplify app's Web ACL to be created in the Global (CloudFront)
            # Region, and Amplify manages its CloudFront distribution internally, so the
            # distribution never appears in the customer's own list_distributions and an
            # Amplify-protecting ACL always read as unassociated waste. None is unknown, not
            # unassociated: the same rule as the CloudFront read above.
            if _acl_associations(wafv2, acl["ARN"], _WAF_CLOUDFRONT_TYPES) != 0:
                continue
            unassociated.append({"name": acl["Name"], "arn": acl["ARN"], "scope": scope})
        evidence_query = (
            "wafv2.list_web_acls(Scope=CLOUDFRONT) + cloudfront.list_distributions "
            "(WebACLId not present) + list_resources_for_web_acl(ResourceType=AMPLIFY, AMPLIFY_GEN_3)"
        )
    else:
        # Every REGIONAL ResourceType (_WAF_REGIONAL_TYPES). Each one that was missing
        # (Verified Access, AgentCore Gateway, then Envoy proxy) let an ACL attached to it read as
        # unassociated waste every run, and DeleteWebACL would have refused with
        # WAFAssociatedItemException.
        unassociated = []
        for acl in acls:
            # None (a refused type) silences THIS ACL only, never the whole check. Reporting
            # "delete this" when we do not know the answer is how an actively protecting WAF gets
            # deleted, and the refusal is recorded, so the check reads "not verified" rather than
            # passing. An ACL whose other types showed an association is excluded either way.
            if _acl_associations(wafv2, acl["ARN"], _WAF_REGIONAL_TYPES) != 0:
                continue
            unassociated.append({"name": acl["Name"], "arn": acl["ARN"], "scope": scope})
        evidence_query = f"wafv2.list_web_acls(Scope={scope}) + list_resources_for_web_acl (zero)"

    if not unassociated:
        return []
    monthly = len(unassociated) * pricing.waf_webacl_monthly()
    sev = severity_from_active_waste(monthly)
    ids = [u["arn"] for u in unassociated]
    return [
        _candidate(
            finding_id=f"cw-waf-unassociated-{scope.lower()}-{region}",
            severity_str=sev,
            title=f"{len(unassociated)} {scope} WAF Web ACLs with no associated resources",
            description=(
                f"{len(unassociated)} {scope} Web ACLs in {region} have no associated resources. "
                f"Each Web ACL costs ~$5/mo + per-rule charges. Estimated ~${monthly:,.2f}/mo (excluding rule charges)."
            ),
            resource_type="aws:wafv2:webacl",
            resource_ids=ids,
            region=region,
            evidence_query=evidence_query,
            evidence_raw=unassociated,
            rec_summary="Confirm no on-deck attach plan; delete unused ACLs. (Rule charges keep accruing while the ACL exists, even unattached.)",
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "waf"],
        )
    ]


# --------------------- ECS ---------------------


def scan_ecs_empty_clusters(region: str, ecs) -> list[Finding]:
    cluster_arns: list[str] = []
    for page in ecs.get_paginator("list_clusters").paginate():
        cluster_arns.extend(page["clusterArns"])
    if not cluster_arns:
        return []
    clusters: list[dict] = []
    for i in range(0, len(cluster_arns), 100):
        batch = cluster_arns[i : i + 100]
        clusters.extend(ecs.describe_clusters(clusters=batch)["clusters"])
    empty = [
        c
        for c in clusters
        if c.get("status") == "ACTIVE"
        and c.get("registeredContainerInstancesCount", 0) == 0
        and c.get("runningTasksCount", 0) == 0
        and c.get("pendingTasksCount", 0) == 0
        and c.get("activeServicesCount", 0) == 0
    ]
    if not empty:
        return []
    ids = [c["clusterName"] for c in empty]
    return [
        _candidate(
            finding_id=f"cw-ecs-empty-clusters-{region}",
            severity_str="low",
            title=f"{len(empty)} ECS clusters with no tasks, services, or container instances",
            description=(
                f"{len(empty)} ECS clusters in {region} have zero registered container instances, zero services, "
                "and zero tasks. Empty ECS clusters carry no direct hourly cost but indicate orphaned infrastructure "
                "(Capacity Providers, autoscaling, log groups) that may still be billing."
            ),
            resource_type="aws:ecs:cluster",
            resource_ids=ids,
            region=region,
            evidence_query="ecs.list_clusters + describe_clusters (filter zero services/tasks/instances)",
            evidence_raw=[{"name": c["clusterName"], "tags": c.get("tags", [])} for c in empty],
            rec_summary="Audit each empty cluster for residual capacity providers, autoscaling groups, or log subscriptions, then delete via delete-cluster.",
            # Zero: AWS does not bill for an empty cluster, and what may still bill beside it is not
            # measured here.
            impact_usd_monthly=0,
            confidence="medium",
            tags=["waste", "ecs", "hygiene"],
        )
    ]


def scan_ecs_idle_services(region: str, ecs, idle_days: int = 30) -> list[Finding]:
    cluster_arns: list[str] = []
    for page in ecs.get_paginator("list_clusters").paginate():
        cluster_arns.extend(page["clusterArns"])
    cutoff = datetime.now(timezone.utc) - timedelta(days=idle_days)
    idle: list[dict] = []
    for ca in cluster_arns:
        svc_arns: list[str] = []
        try:
            for page in ecs.get_paginator("list_services").paginate(cluster=ca):
                svc_arns.extend(page["serviceArns"])
        except ClientError as e:
            if not skip_if_refused(e, "ecs:ListServices"):
                raise
            continue
        for i in range(0, len(svc_arns), 10):
            batch = svc_arns[i : i + 10]
            try:
                resp = ecs.describe_services(cluster=ca, services=batch)
            except ClientError as e:
                if not skip_if_refused(e, "ecs:DescribeServices"):
                    raise
                continue
            for s in resp.get("services", []):
                if s.get("status") != "ACTIVE":
                    continue
                if s.get("desiredCount", 0) != 0 or s.get("runningCount", 0) != 0:
                    continue
                created = s.get("createdAt")
                if created and created > cutoff:
                    continue
                idle.append(
                    {
                        "cluster": ca.split("/")[-1],
                        "service": s["serviceName"],
                        "created": created.isoformat() if created else None,
                    }
                )
    if not idle:
        return []
    ids = [f"{i['cluster']}/{i['service']}" for i in idle]
    return [
        _candidate(
            finding_id=f"cw-ecs-idle-services-{region}",
            severity_str="low",
            title=f"{len(idle)} ECS services at desired=running=0, created >{idle_days} days ago",
            description=(
                f"{len(idle)} ECS services in {region} are at zero desired and running tasks and were "
                f"created more than {idle_days} days ago (the scan cannot see how long each has been at "
                "zero). "
                "Services at zero count carry no compute charges but their definitions, task-definition revisions, "
                "and any attached log groups remain. Strong candidates for deletion."
            ),
            resource_type="aws:ecs:service",
            resource_ids=ids,
            region=region,
            evidence_query="ecs.list_services + describe_services (filter desired==running==0, age >30d)",
            evidence_raw=idle,
            rec_summary="Confirm each service is genuinely retired (no upcoming re-deploy plan), then delete via delete-service.",
            # Zero: a service at zero tasks has no charge of its own, so deleting it saves nothing.
            impact_usd_monthly=0,
            confidence="medium",
            tags=["waste", "ecs", "hygiene"],
        )
    ]


# --------------------- Amplify ---------------------


def scan_amplify_stale_apps(region: str, amplify, stale_days: int = 90) -> list[Finding]:
    apps: list[dict] = []
    for page in amplify.get_paginator("list_apps").paginate():
        apps.extend(page["apps"])
    if not apps:
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(days=stale_days)
    stale: list[dict] = []
    for app in apps:
        most_recent = None
        try:
            branches: list[dict] = []
            for page in amplify.get_paginator("list_branches").paginate(appId=app["appId"]):
                branches.extend(page["branches"])
            for b in branches:
                deploy_t = b.get("updateTime") or b.get("createTime")
                if deploy_t and (most_recent is None or deploy_t > most_recent):
                    most_recent = deploy_t
        except ClientError as e:
            if not skip_if_refused(e, "amplify:ListBranches"):
                raise
            # The branches are the evidence of recent deploys, so an app whose branches could
            # not be read is unknown, never stale ("delete this").
            continue
        if most_recent is None or most_recent < cutoff:
            stale.append(
                {
                    "appId": app["appId"],
                    "name": app.get("name"),
                    "last_activity": most_recent.isoformat() if most_recent else None,
                    "default_domain": app.get("defaultDomain"),
                }
            )
    if not stale:
        return []
    ids = [s["appId"] for s in stale]
    return [
        _candidate(
            finding_id=f"cw-amplify-stale-apps-{region}",
            severity_str="low",
            title=f"{len(stale)} Amplify apps with no branch activity in >{stale_days} days",
            description=(
                f"{len(stale)} Amplify apps in {region} have had no branch updates in over {stale_days} days. "
                "Idle apps don't accrue large hourly charges but retain build artifacts, log groups, and any "
                "attached domain DNS, and webhook-triggered builds on stale branches still bill build minutes."
            ),
            resource_type="aws:amplify:app",
            resource_ids=ids,
            region=region,
            evidence_query="amplify.list_apps + list_branches (filter most-recent-branch-update > stale_days)",
            evidence_raw=stale,
            rec_summary="Confirm each app is genuinely retired, then delete via delete-app to clean up build artifacts and DNS.",
            # Zero: Amplify does not charge for an app as such. It bills builds, storage, traffic and
            # add-ons, which this scan does not read, so it has no saving to claim.
            impact_usd_monthly=0,
            confidence="low",
            tags=["waste", "amplify", "hygiene"],
        )
    ]


# --------------------- Directory Service ---------------------


def scan_directory_service_inventory(region: str, ds) -> list[Finding]:
    directories: list[dict] = []
    for page in ds.get_paginator("describe_directories").paginate():
        directories.extend(page["DirectoryDescriptions"])
    if not directories:
        return []
    items: list[dict] = []
    total_monthly = 0.0
    for d in directories:
        if d.get("Stage") != "Active":
            continue
        dtype = d.get("Type") or "MicrosoftAD"
        size = d.get("Edition") or d.get("Size") or "Standard"
        cost = pricing.directory_service_monthly(dtype, size, region)
        total_monthly += cost
        items.append(
            {
                "id": d.get("DirectoryId"),
                "name": d.get("Name"),
                "type": dtype,
                "edition_or_size": size,
                "stage": d.get("Stage"),
                "monthly_usd_estimate": round(cost, 2),
                "launched": d.get("LaunchTime").isoformat() if d.get("LaunchTime") else None,
                "vpc_id": (d.get("VpcSettings") or {}).get("VpcId"),
                "shared": d.get("ShareStatus"),
            }
        )
    if not items:
        return []
    ids = [i["id"] for i in items]
    return [
        _candidate(
            finding_id=f"cw-ds-inventory-{region}",
            # Flat info, like the other listings. This used to be graded by the estate's whole
            # spend, so a set of directories that were all in use escalated purely for being
            # expensive, which is grading an inventory by its size.
            severity_str="info",
            title=f"{len(items)} Directory Service directories in {region} (~${total_monthly:,.0f}/mo)",
            description=(
                f"{len(items)} active directories in {region} totaling ~${total_monthly:,.0f}/mo at list rates. "
                "Directories bill hourly regardless of join activity, so a genuinely unused one is pure cost. "
                "This is an inventory rather than a waste finding: the scan does not check whether any directory "
                "has domain-joined resources, so no part of this total is known to be recoverable. Each entry "
                "lists type, edition/size, VPC, and estimated monthly cost so you can decide whether all are "
                "still needed. Multi-region Microsoft AD is intentionally listed in each replica region (each "
                "replica bills separately)."
            ),
            resource_type="aws:ds:directory",
            resource_ids=ids,
            region=region,
            evidence_query="ds.describe_directories (Stage=Active)",
            evidence_raw=items,
            rec_summary=(
                "Treat this as an inventory: the scan does not check whether a directory has "
                "domain-joined resources, so confirm one is genuinely unused before removing it. "
                "For Multi-Region Microsoft AD, a secondary replica is removed with "
                "remove-region (Delete Region in the console) rather than delete-directory."
            ),
            # Zero, not `total_monthly * 0.3`. The 30% was an unexplained constant applied to a
            # listing that has no usage signal behind it, and the first estate anyone checked
            # was fully in use, so it invented $212/mo of waste. Claiming a share of an
            # inventory is recoverable needs a check for domain-joined resources, which this
            # scanner does not do.
            impact_usd_monthly=0,
            confidence="high",
            action_type="informational",
            tags=["info", "directory-service", "review-needed"],
        )
    ]


# --------------------- QuickSight ---------------------


def scan_quicksight_stale_dashboards(account_id: str, qs, stale_days: int = 180) -> list[Finding]:
    dashboards: list[dict] = []
    try:
        for page in qs.get_paginator("list_dashboards").paginate(AwsAccountId=account_id):
            dashboards.extend(page["DashboardSummaryList"])
    except ClientError as e:
        # An account with no QuickSight subscription is an answer no permission can change.
        if e.response.get("Error", {}).get("Code") == "UnsupportedUserEditionException":
            return []
        raise
    if not dashboards:
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(days=stale_days)
    stale = [
        {
            "id": d["DashboardId"],
            "name": d.get("Name"),
            "last_updated": d["LastUpdatedTime"].isoformat() if d.get("LastUpdatedTime") else None,
            "last_published": d["LastPublishedTime"].isoformat()
            if d.get("LastPublishedTime")
            else None,
        }
        for d in dashboards
        if d.get("LastUpdatedTime") and d["LastUpdatedTime"] < cutoff
    ]
    if not stale:
        return []
    ids = [s["id"] for s in stale]
    return [
        _candidate(
            finding_id="cw-quicksight-stale-dashboards",
            severity_str="low",
            title=f"{len(stale)} QuickSight dashboards untouched for >{stale_days} days",
            description=(
                f"{len(stale)} of {len(dashboards)} dashboards have not been updated in over {stale_days} days. "
                "Dashboards themselves don't bill, but each typically references a dataset (which holds SPICE capacity) "
                "and may be tied to a paid reader subscription. Stale dashboards are a strong signal of over-provisioned "
                "SPICE and reader licenses."
            ),
            resource_type="aws:quicksight:dashboard",
            resource_ids=ids,
            region="us-east-1",
            evidence_query=f"quicksight.list_dashboards filtered LastUpdatedTime < {cutoff.date()}",
            evidence_raw=stale[:50],
            rec_summary="Audit stale dashboards with their owners; archive (delete) those no longer used. Then re-evaluate SPICE capacity and reader licenses against what's actually viewed.",
            impact_usd_monthly=0,
            confidence="medium",
            action_type="manual_review",
            tags=["waste", "quicksight", "review-needed"],
        )
    ]


def scan_quicksight_stale_datasets(account_id: str, qs, stale_days: int = 90) -> list[Finding]:
    datasets: list[dict] = []
    try:
        for page in qs.get_paginator("list_data_sets").paginate(AwsAccountId=account_id):
            datasets.extend(page["DataSetSummaries"])
    except ClientError as e:
        # An account with no QuickSight subscription is an answer no permission can change.
        if e.response.get("Error", {}).get("Code") == "UnsupportedUserEditionException":
            return []
        raise
    if not datasets:
        return []
    cutoff = datetime.now(timezone.utc) - timedelta(days=stale_days)
    stale = [
        {
            "id": d["DataSetId"],
            "name": d.get("Name"),
            "last_updated": d["LastUpdatedTime"].isoformat() if d.get("LastUpdatedTime") else None,
            "import_mode": d.get("ImportMode"),
        }
        for d in datasets
        if d.get("LastUpdatedTime") and d["LastUpdatedTime"] < cutoff
    ]
    if not stale:
        return []
    spice_count = sum(
        1
        for d in stale
        if any(d2.get("ImportMode") == "SPICE" for d2 in datasets if d2["DataSetId"] == d["id"])
    )
    ids = [s["id"] for s in stale]
    return [
        _candidate(
            finding_id="cw-quicksight-stale-datasets",
            severity_str="low",
            title=f"{len(stale)} QuickSight datasets not updated in >{stale_days} days",
            description=(
                f"{len(stale)} of {len(datasets)} datasets have not been updated in over {stale_days} days "
                f"({spice_count} use SPICE storage). SPICE-mode datasets keep consuming SPICE capacity "
                "until deleted; DIRECT_QUERY datasets hold no SPICE capacity, so deleting one mainly "
                "reduces clutter."
            ),
            resource_type="aws:quicksight:dataset",
            resource_ids=ids,
            region="us-east-1",
            evidence_query=f"quicksight.list_data_sets filtered LastUpdatedTime < {cutoff.date()}",
            evidence_raw=stale[:50],
            rec_summary=(
                "Confirm each stale dataset is no longer referenced by an active dashboard or "
                "analysis, then delete to reclaim SPICE capacity (for SPICE-mode) and reduce "
                "inventory clutter; the bill drops only if you then release unused purchased "
                "SPICE capacity."
            ),
            impact_usd_monthly=0,
            confidence="medium",
            action_type="manual_review",
            tags=["waste", "quicksight", "spice", "review-needed"],
        )
    ]


def scan_quicksight_user_inventory(
    account_id: str, qs, namespace: str = "default"
) -> list[Finding]:
    users: list[dict] = []
    try:
        for page in qs.get_paginator("list_users").paginate(
            AwsAccountId=account_id, Namespace=namespace
        ):
            users.extend(page["UserList"])
    except ClientError as e:
        # No QuickSight subscription means no namespace to list: an answer, not a refusal.
        if e.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
            return []
        raise
    if not users:
        return []
    by_role: dict[str, int] = {}
    inactive_authors = []
    for u in users:
        role = u.get("Role", "UNKNOWN")
        by_role[role] = by_role.get(role, 0) + 1
        if not u.get("Active") and role in {"AUTHOR", "AUTHOR_PRO", "ADMIN", "ADMIN_PRO"}:
            inactive_authors.append(
                {
                    "username": u.get("UserName"),
                    "role": role,
                }
            )
    summary = ", ".join(f"{r}: {c}" for r, c in sorted(by_role.items()))
    return [
        _candidate(
            finding_id="cw-quicksight-users",
            severity_str="info",
            title=f"{len(users)} QuickSight users ({summary})",
            description=(
                f"QuickSight Enterprise user inventory in namespace '{namespace}'. Authors and Admins each carry "
                "monthly subscription cost regardless of usage; Readers are billed per user per month unless "
                "the account uses session capacity pricing. Use this list with usage "
                "data (Slack/manager confirmation) to identify users who can be downgraded to Reader or removed. "
                f"Inactive authors/admins flagged: {len(inactive_authors)} (for a user invited by email, "
                "inactive means not yet signed in)."
            ),
            resource_type="aws:quicksight:user",
            resource_ids=[u.get("UserName", "?") for u in users],
            region="us-east-1",
            evidence_query=f"quicksight.list_users(Namespace={namespace})",
            evidence_raw={
                "count_by_role": by_role,
                "inactive_authors_admins": inactive_authors,
                "sample_users": [
                    {
                        "username": u.get("UserName"),
                        "role": u.get("Role"),
                        "active": u.get("Active"),
                    }
                    for u in users[:25]
                ],
            },
            rec_summary="Cross-reference active authors against actual dashboard authoring activity; downgrade or remove users who haven't authored in 90+ days.",
            impact_usd_monthly=0,
            confidence="high",
            action_type="informational",
            tags=["info", "quicksight", "users"],
        )
    ]


# --------------------- Tier 3: cross-region drift + top spenders ---------------------

NON_REGIONAL_KEYS = {"global", "NoRegion"}


def scan_cross_region_drift(
    ce_region: str, ce, lookback_start: str, lookback_end: str, scoped_regions
) -> list[Finding]:
    """Spend in regions this deployment does not scan.

    `scoped_regions` is the deployment's own scanned set, passed in by the runner.
    It used to be a module constant naming one deployment's three regions, which told every
    customer their spend fell outside a scope they had never configured.
    """
    scoped = set(scoped_regions)
    resp = ce.get_cost_and_usage(
        TimePeriod={"Start": lookback_start, "End": lookback_end},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "REGION"}],
    )
    drift = []
    for tp in resp.get("ResultsByTime", []):
        for g in tp.get("Groups", []):
            r = g["Keys"][0]
            amt = float(g["Metrics"]["UnblendedCost"]["Amount"])
            if r in scoped or r in NON_REGIONAL_KEYS:
                continue
            if amt < 0.01:
                continue
            drift.append({"region": r, "monthly_usd": round(amt, 2)})
    if not drift:
        return []
    return [
        _candidate(
            finding_id="cw-cross-region-drift",
            severity_str="info",
            title=(
                f"{len(drift)} region(s) with spend are outside the {len(scoped)} scanned region(s)"
            ),
            description=(
                f"Cost Explorer shows billed usage in {len(drift)} region(s) outside the scanned "
                f"scope ({', '.join(sorted(scoped))}). This is a coverage gap, not a waste "
                "finding: nothing in these regions has been assessed, so none of it is known to "
                "be recoverable. Common causes are a region you use and have not added to the "
                "scan, region-scoped services (Config, GuardDuty, Security Hub) recording where "
                "you did not intend, or leftovers from a migration. Per-region amounts are in "
                "the evidence below."
            ),
            resource_type="aws:meta:region",
            resource_ids=[d["region"] for d in drift],
            region=None,
            evidence_query=f"ce.get_cost_and_usage(GROUP_BY=REGION, {lookback_start}..{lookback_end})",
            evidence_raw=drift,
            rec_summary=(
                "If these regions are yours and you want them covered, add them to REGIONS and "
                "re-run. If they are out of scope for you, suppress this finding by region id: "
                "a region that appears later is not covered by that suppression and surfaces on "
                "its own, which is the signal worth watching for."
            ),
            # Zero on purpose. This is the total spend of regions nobody scanned, so the product
            # has no basis for calling any of it recoverable, and #457 is what happens when it
            # does: a customer's own production bill sold back to them as savings. The other
            # three informational findings in this module have always been 0; this was the
            # outlier. `coverage` is in SEVERITY_PINNED_TAGS, which stops the LLM promoting an
            # info pointer to a medium "quick-win" and recommending the region be emptied.
            impact_usd_monthly=0,
            confidence="high",
            action_type="informational",
            tags=["info", "cross-region", "compliance-adjacent", "coverage"],
        )
    ]


def scan_top_spenders(
    ce_region: str, ce, lookback_start: str, lookback_end: str, top_n: int = 10
) -> list[Finding]:
    resp = ce.get_cost_and_usage(
        TimePeriod={"Start": lookback_start, "End": lookback_end},
        Granularity="MONTHLY",
        Metrics=["UnblendedCost"],
        GroupBy=[{"Type": "DIMENSION", "Key": "SERVICE"}],
    )
    rows = []
    for tp in resp.get("ResultsByTime", []):
        for g in tp.get("Groups", []):
            rows.append((g["Keys"][0], float(g["Metrics"]["UnblendedCost"]["Amount"])))
    rows.sort(key=lambda x: -x[1])
    top = rows[:top_n]
    total = sum(r[1] for r in rows)
    return [
        _candidate(
            finding_id="cw-top-spenders",
            severity_str="info",
            title=f"Top {top_n} services by spend (last full month), ${total:,.0f}/mo total",
            description=(
                "Snapshot of where the AWS bill is going. Used as context for the LLM and dashboard; "
                "does not represent waste."
            ),
            resource_type="aws:meta:cost-explorer",
            resource_ids=[s for s, _ in top],
            region=None,
            evidence_query=f"ce.get_cost_and_usage(GROUP_BY=SERVICE, {lookback_start}..{lookback_end})",
            evidence_raw=[{"service": s, "monthly_usd": round(a, 2)} for s, a in top],
            rec_summary=(
                "No action; informational. Use it to see which services drive the bill when "
                "prioritizing cost work."
            ),
            impact_usd_monthly=0,
            confidence="high",
            action_type="informational",
            tags=["info", "context"],
        )
    ]


def scan_alarms_insufficient_data(region: str, cloudwatch, days: int = 30) -> list[Finding]:
    alarms: list[dict] = []
    for page in cloudwatch.get_paginator("describe_alarms").paginate(
        StateValue="INSUFFICIENT_DATA"
    ):
        alarms.extend(page.get("MetricAlarms", []))
    cutoff = datetime.now(timezone.utc) - timedelta(days=days)
    stale = [
        a for a in alarms if a.get("StateUpdatedTimestamp") and a["StateUpdatedTimestamp"] < cutoff
    ]
    if not stale:
        return []
    monthly = len(stale) * pricing.cw_alarm_monthly(region)
    sev = severity_from_active_waste(monthly)
    ids = [a["AlarmName"] for a in stale]
    return [
        _candidate(
            finding_id=f"cw-alarms-stale-{region}",
            severity_str=sev,
            title=f"{len(stale)} CloudWatch alarms in INSUFFICIENT_DATA > {days} days",
            description=(
                f"{len(stale)} alarms in {region} have been INSUFFICIENT_DATA for >{days} days. "
                f"Costs ~${monthly:,.2f}/mo. Most are broken or orphaned (resource deleted, metric retired, "
                "namespace typo, etc.) and are not protecting anything, though an alarm on a metric that "
                "reports only rarely can also sit in this state."
            ),
            resource_type="aws:cloudwatch:alarm",
            resource_ids=ids,
            region=region,
            evidence_query="cloudwatch.describe_alarms(StateValue=INSUFFICIENT_DATA) filtered StateUpdatedTimestamp old",
            evidence_raw=[
                {
                    "name": a["AlarmName"],
                    "metric": a.get("MetricName"),
                    "since": a["StateUpdatedTimestamp"].isoformat(),
                }
                for a in stale[:50]
            ],
            rec_summary="Review alarm definitions; delete those for retired resources, fix or re-target the rest.",
            impact_usd_monthly=-round(monthly, 2),
            confidence="medium",
            tags=["waste", "cloudwatch-alarms", "noise"],
        )
    ]


# --------------------- Compute Optimizer ---------------------

_CO_TYPE_LABEL = {
    "ec2": "EC2 instance",
    "asg": "Auto Scaling group",
    "ebs": "EBS volume",
    "lambda": "Lambda function",
    "ecs": "ECS service",
    "rds": "RDS database",
}


def _co_nudge(region: str) -> Finding:
    return _candidate(
        finding_id="cw-compute-optimizer-not-enrolled",
        severity_str="info",
        title="AWS Compute Optimizer is not enabled",
        description=(
            "Compute Optimizer is a free AWS service that recommends right-sized instance "
            "classes, EBS volumes, Lambda memory, and more from real utilization. It is not "
            "enrolled in this account, so rightsizing recommendations are unavailable. Enable it "
            "in the Compute Optimizer console; the first analysis can take up to 24 hours."
        ),
        resource_type="aws:compute-optimizer:enrollment",
        resource_ids=["compute-optimizer"],
        region=region,
        evidence_query="compute-optimizer:GetEnrollmentStatus != Active",
        evidence_raw={"enrollment_status": "not Active"},
        rec_summary="Enable AWS Compute Optimizer (free) to unlock rightsizing recommendations.",
        impact_usd_monthly=0.0,
        confidence="high",
        action_type="informational",
        tags=["source:compute-optimizer", "enablement"],
    )


def _own_functions_finding(
    region: str, recs: list[compute_optimizer_module.RightsizingRec]
) -> list[Finding]:
    """OpsyBots' own functions, whose memory the customer can't set. It has no Compute Optimizer tag,
    because that tag has the reconcile step recompute a finding's saving and severity."""
    if not recs:
        return []
    saving = sum(r.estimated_monthly_savings for r in recs)
    return [
        _candidate(
            finding_id=f"cw-co-rightsizing-lambda-opsybots-{region}",
            severity_str="info",
            title=(
                f"{len(recs)} of OpsyBots' own Lambda functions could run with less memory in "
                f"{region}"
            ),
            description=(
                "OpsyBots created these functions and its releases set their memory. Compute "
                "Optimizer says they could run with less"
                + (f", which would save about ${saving:,.2f} a month." if saving >= 0.01 else ".")
            ),
            resource_type="aws:lambda:function",
            resource_ids=[r.resource_arn for r in recs],
            region=region,
            evidence_query=(
                "compute-optimizer over-provisioned lambda recommendations, OpsyBots' own functions"
            ),
            evidence_raw=[
                {
                    "resource": r.resource_arn,
                    "current": r.current_config,
                    "recommended": r.recommended_config,
                    "monthly_savings": r.estimated_monthly_savings,
                }
                for r in recs
            ],
            rec_summary="No change needed.",
            impact_usd_monthly=0,
            action_type="informational",
            tags=["right-sizing", "opsybots", "info"],
            metadata={SEVERITY_CEILING_KEY: "info"},
        )
    ]


def scan_compute_optimizer_rightsizing(
    region: str, compute_optimizer, own: OwnResources = OwnResources()
) -> list[Finding]:
    """Over-provisioned Compute Optimizer recommendations -> grouped cost findings.
    When not enrolled, emit one info nudge (us-east-1 pass only; enrollment is account-level)."""
    if compute_optimizer_module.enrollment_status(compute_optimizer) != "Active":
        return [_co_nudge(region)] if region == "us-east-1" else []

    recs = compute_optimizer_module.fetch_recommendations(compute_optimizer, region)
    over, _under = compute_optimizer_module.partition_by_direction(recs)
    if not over:
        return []

    ours = [r for r in over if own.resource(r.resource_arn)]
    over = [r for r in over if r not in ours]
    findings: list[Finding] = _own_functions_finding(region, ours)
    for rtype, label in _CO_TYPE_LABEL.items():
        group = [r for r in over if r.resource_type == rtype]
        if not group:
            continue
        total = sum(r.estimated_monthly_savings for r in group)
        findings.append(
            _candidate(
                finding_id=f"cw-co-rightsizing-{rtype}-{region}",
                severity_str=severity_from_active_waste(total),
                title=f"{len(group)} over-provisioned {label}(s) in {region} (Compute Optimizer)",
                description=(
                    f"Compute Optimizer flagged {len(group)} {label}(s) in {region} as "
                    f"over-provisioned, with ~${total:,.0f}/mo of rightsizing savings at current "
                    "rates. Each can run a smaller size without hitting its measured load."
                ),
                resource_type=f"aws:compute-optimizer:{rtype}",
                resource_ids=[r.resource_arn for r in group],
                region=region,
                evidence_query=f"compute-optimizer over-provisioned {rtype} recommendations",
                evidence_raw=[
                    {
                        "resource": r.resource_arn,
                        "current": r.current_config,
                        "recommended": r.recommended_config,
                        "monthly_savings": r.estimated_monthly_savings,
                        "reason": r.finding_reason,
                    }
                    for r in group
                ],
                rec_summary=(
                    "Resize each resource to the Compute Optimizer recommended option during a "
                    "maintenance window; confirm the workload is steady-state first."
                ),
                rec_warning=compute_optimizer_module.RESIZE_WARNINGS.get(rtype),
                impact_usd_monthly=-round(total, 2),
                confidence="high",
                tags=[
                    "waste",
                    "right-sizing",
                    "source:compute-optimizer",
                    f"resource-type:{rtype}",
                    "direction:over",
                ],
                savings_by_id={r.resource_arn: r.estimated_monthly_savings for r in group},
            )
        )
    return findings
