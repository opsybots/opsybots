# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import ASG_NO_HEADROOM, DYNAMODB_NO_AUTOSCALING, ECS_NO_AUTOSCALING
from ._common import _candidate, prod_signal_for

# The EKS Cluster Autoscaler controls an Auto Scaling group's DesiredCapacity directly rather
# than through a scaling policy, so a node group it manages has no ScalingPolicies at all and
# read as having no headroom. The tag is already in the describe_auto_scaling_groups response.
_CLUSTER_AUTOSCALER_TAG = "k8s.io/cluster-autoscaler/enabled"


def scan_asg_no_headroom(region: str, autoscaling) -> list[Finding]:
    """Auto Scaling groups that cannot scale out: fixed size, or no scaling policy attached.

    Distinct from reliability-scanner's scan_asg_resilience (which flags MinSize<2 / single-AZ as a
    SPOF). Same resource, the performance lens: no headroom to add capacity under load.
    """
    groups: list[dict] = []
    for page in autoscaling.get_paginator("describe_auto_scaling_groups").paginate():
        groups.extend(page.get("AutoScalingGroups", []))
    stuck: list[dict] = []
    for g in groups:
        name = g["AutoScalingGroupName"]
        min_s, max_s = g.get("MinSize", 0), g.get("MaxSize", 0)
        fixed_size = min_s == max_s
        cluster_autoscaled = any(
            t.get("Key") == _CLUSTER_AUTOSCALER_TAG and str(t.get("Value", "")).lower() == "true"
            for t in g.get("Tags", []) or []
        )
        try:
            pols = [
                p
                for page in autoscaling.get_paginator("describe_policies").paginate(
                    AutoScalingGroupName=name
                )
                for p in page.get("ScalingPolicies", [])
            ]
        except ClientError as e:
            if not skip_if_refused(e, "autoscaling:DescribePolicies"):
                raise  # throttling / genuine API failure: per-scanner error (partial run)
            # Not readable by this role. This used to fall through with `pols = []`, which the
            # test below is named for: an unreadable policy list is UNKNOWN, but an empty one
            # reads as "no scaling policy", so a permissions gap was reported to the customer
            # as a scaling defect. Only what describe_auto_scaling_groups already proved counts
            # now: a fixed-size group cannot scale out whatever policies it has (#298).
            if fixed_size:
                stuck.append({"name": name, "min": min_s, "max": max_s, "policies": None})
            continue
        # Scheduled scaling adds capacity with no scaling policy at all, so a schedule-only
        # group is scaled and read as unscaled. Fails SOFT: autoscaling:DescribeScheduledActions
        # is new in this release, so a not-yet-upgraded account reads zero schedules and keeps
        # the pre-fix behaviour.
        scheduled: list[dict] = []
        try:
            scheduled = [
                a
                for page in autoscaling.get_paginator("describe_scheduled_actions").paginate(
                    AutoScalingGroupName=name
                )
                for a in page.get("ScheduledUpdateGroupActions", [])
            ]
        except ClientError as e:
            if not skip_if_refused(e, "autoscaling:DescribeScheduledActions"):
                raise  # throttling / genuine API failure: per-scanner error (partial run)
            scheduled = []
        if fixed_size:
            # Provable from describe_auto_scaling_groups alone: a group whose Min equals its
            # Max cannot add capacity whatever manages it.
            stuck.append({"name": name, "min": min_s, "max": max_s, "policies": len(pols)})
            continue
        if not pols and not scheduled and not cluster_autoscaled:
            stuck.append({"name": name, "min": min_s, "max": max_s, "policies": len(pols)})
    if not stuck:
        return []
    ids = [s["name"] for s in stuck]
    return [
        _candidate(
            finding_id=f"perf-asg-no-headroom-{region}",
            # Fixed-size is the harder failure of the two this check merges: a group with
            # MinSize==MaxSize cannot add capacity whatever policies it has, whereas one merely
            # missing a policy can be scaled by hand or by attaching one.
            severity_str=ASG_NO_HEADROOM.severity(
                len(stuck), acute=any(s["min"] == s["max"] for s in stuck)
            ),
            title=f"{len(stuck)} Auto Scaling group(s) with no scaling headroom in {region}",
            description=(
                f"{len(stuck)} ASG(s) in {region} are fixed-size (MinSize==MaxSize) or have no "
                "scaling policy, scheduled action or Cluster Autoscaler tag, so they cannot add "
                "capacity when load rises."
            ),
            resource_type="aws:autoscaling:auto-scaling-group",
            resource_ids=ids,
            region=region,
            evidence_query=(
                "autoscaling.describe_auto_scaling_groups + describe_policies + "
                "describe_scheduled_actions: MinSize==MaxSize, or no policy, schedule or "
                f"{_CLUSTER_AUTOSCALER_TAG} tag"
            ),
            evidence_raw=stuck,
            rec_summary=(
                "Set MaxSize above MinSize and attach a target-tracking scaling policy so the group "
                "scales out under load."
            ),
            tags=["autoscaling", "scaling", "headroom"],
            metadata=ASG_NO_HEADROOM.with_ceiling(prod_signal_for(ids)),
        )
    ]


def scan_ecs_no_autoscaling(region: str, ecs, appscaling) -> list[Finding]:
    """ECS services with no Application Auto Scaling target (fixed task count)."""
    cluster_arns: list[str] = []
    for page in ecs.get_paginator("list_clusters").paginate():
        cluster_arns.extend(page.get("clusterArns", []))
    targets: set[str] = set()
    for page in appscaling.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace="ecs"
    ):
        for t in page.get("ScalableTargets", []):
            targets.add(t["ResourceId"])  # form: "service/<cluster>/<service>"
    unscaled: list[str] = []
    for c in cluster_arns:
        cluster_name = c.rsplit("/", 1)[-1]
        svc_arns: list[str] = []
        for page in ecs.get_paginator("list_services").paginate(cluster=c):
            svc_arns.extend(page.get("serviceArns", []))
        # DescribeServices is capped at 10 services per call.
        daemon: set[str] = set()
        for i in range(0, len(svc_arns), 10):
            try:
                described = ecs.describe_services(cluster=c, services=svc_arns[i : i + 10]).get(
                    "services", []
                )
            except ClientError as e:
                if not skip_if_refused(e, "ecs:DescribeServices", count=len(svc_arns[i : i + 10])):
                    raise  # throttling / genuine API failure: per-scanner error (partial run)
                # Fails SOFT: ecs:DescribeServices is new in this release, so an account that
                # has not upgraded its stack cannot read schedulingStrategy and keeps the
                # pre-fix behaviour of reporting every unscaled service.
                described = []
            daemon.update(
                s.get("serviceName") for s in described if s.get("schedulingStrategy") == "DAEMON"
            )
        for s in svc_arns:
            svc_name = s.rsplit("/", 1)[-1]
            # A DAEMON service runs exactly one task per container instance. AWS states it
            # needs no desired count, no placement strategy and no Service Auto Scaling policy,
            # so flagging a per-instance sidecar for missing auto scaling reported a gap that
            # cannot exist, every run, for as long as the service does.
            if svc_name in daemon:
                continue
            rid = f"service/{cluster_name}/{svc_name}"
            if rid not in targets:
                unscaled.append(rid)
    if not unscaled:
        return []
    return [
        _candidate(
            finding_id=f"perf-ecs-no-autoscaling-{region}",
            severity_str=ECS_NO_AUTOSCALING.severity(len(unscaled)),
            title=f"{len(unscaled)} ECS service(s) without auto scaling in {region}",
            description=(
                f"{len(unscaled)} ECS service(s) in {region} have no Application Auto Scaling target, "
                "so the task count is fixed and cannot grow with demand."
            ),
            resource_type="aws:ecs:service",
            resource_ids=unscaled,
            region=region,
            evidence_query=(
                "ecs.list_services + describe_services (excluding DAEMON) minus "
                "application-autoscaling.describe_scalable_targets(ecs)"
            ),
            evidence_raw=unscaled,
            rec_summary=(
                "Register an Application Auto Scaling target on each service and attach a "
                "target-tracking policy (CPU or ALB request count)."
            ),
            tags=["ecs", "scaling", "autoscaling"],
            metadata=ECS_NO_AUTOSCALING.with_ceiling(prod_signal_for(unscaled)),
        )
    ]


# DynamoDB's ScalableDimension enum has FOUR values, and the two table-level ones share a
# single ResourceId (`table/<name>`), so a scaled set keyed on ResourceId alone cannot tell a
# table with only write capacity scaled from one with both. GSI targets register under a
# distinct ResourceId shape, `table/<name>/index/<index>`, which this scanner never built.
_TABLE_SCALABLE_DIMENSIONS = (
    "dynamodb:table:ReadCapacityUnits",
    "dynamodb:table:WriteCapacityUnits",
)
_INDEX_SCALABLE_DIMENSIONS = (
    "dynamodb:index:ReadCapacityUnits",
    "dynamodb:index:WriteCapacityUnits",
)


def scan_dynamodb_provisioned_no_autoscaling(region: str, dynamodb, appscaling) -> list[Finding]:
    """Provisioned-capacity DynamoDB tables/GSIs with no auto scaling (spike -> throttle)."""
    tables: list[str] = []
    for page in dynamodb.get_paginator("list_tables").paginate():
        tables.extend(page.get("TableNames", []))
    scaled: set[tuple[str, str]] = set()
    for page in appscaling.get_paginator("describe_scalable_targets").paginate(
        ServiceNamespace="dynamodb"
    ):
        for t in page.get("ScalableTargets", []):
            scaled.add((t["ResourceId"], t.get("ScalableDimension", "")))
    flagged: list[str] = []
    for name in tables:
        try:
            desc = dynamodb.describe_table(TableName=name).get("Table", {})
        except ClientError as e:
            if skip_if_refused(e, "dynamodb:DescribeTable"):
                continue  # not readable by this role: recorded, keep scanning the rest
            raise  # throttling / genuine API failure: per-scanner error (partial run)
        mode = (desc.get("BillingModeSummary") or {}).get("BillingMode", "PROVISIONED")
        if mode == "PAY_PER_REQUEST":
            continue
        table_rid = f"table/{name}"
        if any((table_rid, dim) not in scaled for dim in _TABLE_SCALABLE_DIMENSIONS):
            flagged.append(table_rid)
        for gsi in desc.get("GlobalSecondaryIndexes") or []:
            index_name = gsi.get("IndexName")
            if not index_name:
                continue
            index_rid = f"{table_rid}/index/{index_name}"
            if any((index_rid, dim) not in scaled for dim in _INDEX_SCALABLE_DIMENSIONS):
                flagged.append(index_rid)
    if not flagged:
        return []
    return [
        _candidate(
            finding_id=f"perf-dynamodb-no-autoscaling-{region}",
            severity_str=DYNAMODB_NO_AUTOSCALING.severity(len(flagged)),
            title=(
                f"{len(flagged)} provisioned DynamoDB table(s) or index(es) without auto "
                f"scaling in {region}"
            ),
            description=(
                f"{len(flagged)} provisioned DynamoDB table(s) or global secondary index(es) in "
                f"{region} are missing auto scaling on at least one of their read and write "
                "capacity dimensions, so a traffic spike throttles once it exceeds the fixed "
                "capacity. An index is provisioned and scaled separately from its base table."
            ),
            resource_type="aws:dynamodb:table",
            resource_ids=flagged,
            region=region,
            evidence_query=(
                "dynamodb provisioned tables and their GSIs minus "
                "application-autoscaling.describe_scalable_targets(dynamodb) by "
                "(ResourceId, ScalableDimension)"
            ),
            evidence_raw=flagged,
            rec_summary=(
                "Enable auto scaling on read/write capacity, or switch the table to on-demand "
                "(PAY_PER_REQUEST)."
            ),
            tags=["dynamodb", "scaling", "autoscaling"],
            metadata=DYNAMODB_NO_AUTOSCALING.with_ceiling(prod_signal_for(flagged)),
        )
    ]
