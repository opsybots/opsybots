# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import (
    ASG_SINGLE_POINT,
    ELASTICACHE_NO_FAILOVER,
    ELB_SINGLE_AZ,
    RDS_SINGLE_AZ,
)
from ._common import _candidate, signals_for


def scan_rds_multi_az(region: str, rds) -> list[Finding]:
    """Non-Aurora RDS instances without Multi-AZ (single point of failure on an AZ outage)."""
    instances: list[dict] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page.get("DBInstances", []))
    single: list[str] = []
    for db in instances:
        # Skip any instance whose availability posture lives on a CLUSTER rather than on the
        # instance. DescribeDBInstances also returns Neptune and DocumentDB instances, which
        # AWS documents on the operation itself, and a non-Aurora Multi-AZ DB cluster's member
        # instances look like ordinary RDS instances too. For all three, MultiAZ is not the
        # instance's own property, modify-db-instance is not a valid operation, and a Multi-AZ
        # DB cluster is 3-AZ by construction, so flagging its members says the opposite of the
        # truth. DBClusterIdentifier alone would subsume the aurora-prefix and neptune/docdb
        # tests on real AWS data, since every instance of either engine is always a cluster
        # member, but the explicit engine check is kept so a Neptune/DocumentDB instance is
        # still skipped even if a caller's DBClusterIdentifier happens to be absent.
        engine = str(db.get("Engine", ""))
        if (
            engine.startswith("aurora")
            or engine in ("neptune", "docdb")
            or db.get("DBClusterIdentifier")
        ):
            continue
        if not db.get("MultiAZ", False):
            single.append(db["DBInstanceIdentifier"])
    if not single:
        return []
    return [
        _candidate(
            finding_id=f"rel-rds-single-az-{region}",
            severity_str=RDS_SINGLE_AZ.severity(len(single)),
            title=f"{len(single)} RDS instance(s) without Multi-AZ in {region}",
            description=(
                f"{len(single)} RDS instance(s) in {region} run in a single AZ with no standby to fail "
                "over to, so an AZ outage or instance failure takes the database offline until it is "
                "recovered, which can take minutes to hours and may need a manual point-in-time restore."
            ),
            resource_type="aws:rds:db",
            resource_ids=single,
            region=region,
            evidence_query=(
                "rds.describe_db_instances filter Engine!=aurora*, no DBClusterIdentifier, "
                "MultiAZ==false"
            ),
            evidence_raw=single,
            rec_summary=(
                "Enable Multi-AZ (modify-db-instance --multi-az) for automatic failover to a "
                "standby; for a production instance, AWS's best practice is instead to convert "
                "a read replica to Multi-AZ and promote it, because converting in place can "
                "raise I/O latency."
            ),
            rec_warning=(
                "If you promote a read replica instead of converting in place, it becomes a separate "
                "DB instance that gets no later writes from the old primary, so stop writes before "
                "you promote it and point the application at it afterwards."
            ),
            tags=["rds", "multi-az", "availability"],
            metadata=RDS_SINGLE_AZ.with_ceiling(signals_for(single)),
        )
    ]


def scan_elasticache_failover(region: str, elasticache) -> list[Finding]:
    """ElastiCache replication groups without automatic failover."""
    groups: list[dict] = []
    try:
        for page in elasticache.get_paginator("describe_replication_groups").paginate():
            groups.extend(page.get("ReplicationGroups", []))
    except ClientError as e:
        if skip_if_refused(e, "elasticache:DescribeReplicationGroups"):
            return []
        raise
    no_failover = [
        g["ReplicationGroupId"]
        for g in groups
        if g.get("AutomaticFailover") not in ("enabled", "enabling")
    ]
    if not no_failover:
        return []
    return [
        _candidate(
            finding_id=f"rel-elasticache-no-failover-{region}",
            severity_str=ELASTICACHE_NO_FAILOVER.severity(len(no_failover)),
            title=f"{len(no_failover)} ElastiCache group(s) without automatic failover in {region}",
            description=(
                f"{len(no_failover)} ElastiCache replication group(s) in {region} have automatic failover off "
                "(often single-node), so a failed primary is not failed over to a replica; ElastiCache "
                "recreates the node instead, which is much slower, and a group with no replica loses "
                "its data."
            ),
            resource_type="aws:elasticache:replication-group",
            resource_ids=no_failover,
            region=region,
            evidence_query="elasticache.describe_replication_groups filter AutomaticFailover not in (enabled, enabling)",
            evidence_raw=no_failover,
            rec_summary=(
                "If a group has no replica, add one (increase-replica-count --apply-immediately) in "
                "a different Availability Zone from the primary and wait for it to become available, "
                "then enable Multi-AZ with automatic failover (modify-replication-group "
                "--automatic-failover-enabled --multi-az-enabled)."
            ),
            tags=["elasticache", "failover", "availability"],
            metadata=ELASTICACHE_NO_FAILOVER.with_ceiling(signals_for(no_failover)),
        )
    ]


def scan_asg_resilience(region: str, autoscaling) -> list[Finding]:
    """Auto Scaling groups with MinSize<2 or spanning a single AZ (no capacity to absorb a loss)."""
    groups: list[dict] = []
    for page in autoscaling.get_paginator("describe_auto_scaling_groups").paginate():
        groups.extend(page.get("AutoScalingGroups", []))
    weak: list[dict] = []
    for g in groups:
        min_size = g.get("MinSize", 0)
        azs = g.get("AvailabilityZones", []) or []
        if min_size < 2 or len(azs) < 2:
            weak.append({"name": g["AutoScalingGroupName"], "min_size": min_size, "azs": azs})
    if not weak:
        return []
    ids = [w["name"] for w in weak]
    # A group that is BOTH under-sized and single-AZ has no redundancy on either axis: losing
    # one instance and losing the AZ are the same event. That is a worse state than either
    # alone, and it is the only thing the scanner knows here beyond the count.
    both_axes = any(w["min_size"] < 2 and len(w["azs"]) < 2 for w in weak)
    return [
        _candidate(
            finding_id=f"rel-asg-single-point-{region}",
            severity_str=ASG_SINGLE_POINT.severity(len(weak), acute=both_axes),
            title=f"{len(weak)} Auto Scaling group(s) with a single point of failure in {region}",
            description=(
                f"{len(weak)} Auto Scaling group(s) in {region} have MinSize<2 or span a single AZ. There is no "
                "spare capacity or AZ redundancy to absorb an instance/AZ loss without downtime."
            ),
            resource_type="aws:autoscaling:auto-scaling-group",
            resource_ids=ids,
            region=region,
            evidence_query="autoscaling.describe_auto_scaling_groups filter MinSize<2 or len(AvailabilityZones)<2",
            evidence_raw=weak,
            rec_summary="Set MinSize>=2 and attach subnets in at least two AZs so the group survives an instance or AZ failure.",
            tags=["autoscaling", "spof", "availability"],
            metadata=ASG_SINGLE_POINT.with_ceiling(signals_for(ids)),
        )
    ]


def scan_elb_single_az(region: str, elbv2) -> list[Finding]:
    """ALB/NLB enabled in only one AZ."""
    lbs: list[dict] = []
    try:
        for page in elbv2.get_paginator("describe_load_balancers").paginate():
            lbs.extend(page.get("LoadBalancers", []))
    except ClientError as e:
        if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancers"):
            return []
        raise
    single: list[str] = []
    raw: list[dict] = []
    for lb in lbs:
        azs = lb.get("AvailabilityZones", []) or []
        if len(azs) < 2:
            single.append(lb["LoadBalancerArn"])
            raw.append(
                {
                    "name": lb.get("LoadBalancerName"),
                    "arn": lb["LoadBalancerArn"],
                    "azs": [z.get("ZoneName") for z in azs],
                }
            )
    if not single:
        return []
    return [
        _candidate(
            finding_id=f"rel-elb-single-az-{region}",
            severity_str=ELB_SINGLE_AZ.severity(len(single)),
            title=f"{len(single)} load balancer(s) in a single AZ in {region}",
            description=(
                f"{len(single)} load balancer(s) in {region} are enabled in only one Availability Zone, so the load "
                "balancer itself is a single point of failure."
            ),
            resource_type="aws:elasticloadbalancingv2:loadbalancer",
            resource_ids=single,
            region=region,
            evidence_query="elbv2.describe_load_balancers filter len(AvailabilityZones)<2",
            evidence_raw=raw,
            rec_summary="Enable the load balancer in at least two AZs (set-subnets) so it tolerates an AZ outage.",
            tags=["elb", "spof", "availability"],
            metadata=ELB_SINGLE_AZ.with_ceiling(signals_for([r["name"] for r in raw])),
        )
    ]
