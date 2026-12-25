# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import (
    CFN_NO_TERMINATION_PROTECTION,
    DYNAMODB_NO_DELETION_PROTECTION,
    ELB_NO_DELETION_PROTECTION,
    OPSYBOTS_OWN,
    RDS_NO_DELETION_PROTECTION,
)
from ._common import _candidate, signals_for


def scan_rds_deletion_protection(region: str, rds) -> list[Finding]:
    """RDS instances and Aurora clusters without deletion protection."""
    unprotected: list[str] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            # Skip any instance whose deletion-protection posture lives on a CLUSTER rather
            # than on the instance. DescribeDBInstances also returns Neptune and DocumentDB
            # instances, which AWS documents on the operation itself, and a non-Aurora Multi-AZ
            # DB cluster's member instances look like ordinary RDS instances too. For all
            # three, DeletionProtection is not the instance's own property,
            # modify-db-instance is not a valid operation, and the cluster row already carries
            # the real answer. DBClusterIdentifier alone would subsume the aurora-prefix and
            # neptune/docdb tests on real AWS data, since every instance of either engine is
            # always a cluster member, but the explicit engine check is kept so a
            # Neptune/DocumentDB instance is still skipped even if a caller's
            # DBClusterIdentifier happens to be absent.
            engine = str(db.get("Engine", ""))
            if (
                engine.startswith("aurora")
                or engine in ("neptune", "docdb")
                or db.get("DBClusterIdentifier")
            ):
                continue
            if not db.get("DeletionProtection", False):
                unprotected.append(db["DBInstanceIdentifier"])
    for page in rds.get_paginator("describe_db_clusters").paginate():
        for cl in page.get("DBClusters", []):
            # Neptune and DocumentDB clusters come back from DescribeDBClusters too. Their
            # deletion-protection posture is real, but this finding's recommendation names
            # `aws rds` commands, and those engines have their own (`aws neptune` /
            # `aws docdb`).
            if str(cl.get("Engine", "")) in ("neptune", "docdb"):
                continue
            if not cl.get("DeletionProtection", False):
                unprotected.append(cl["DBClusterIdentifier"])
    if not unprotected:
        return []
    return [
        _candidate(
            finding_id=f"rel-rds-no-deletion-protection-{region}",
            severity_str=RDS_NO_DELETION_PROTECTION.severity(len(unprotected)),
            title=f"{len(unprotected)} RDS database(s) without deletion protection in {region}",
            description=(
                f"{len(unprotected)} RDS instance(s)/cluster(s) in {region} have deletion protection off, so a "
                "single delete call can destroy the database, permanently unless a final snapshot or "
                "retained automated backups are kept."
            ),
            resource_type="aws:rds:db",
            resource_ids=unprotected,
            region=region,
            evidence_query=(
                "rds.describe_db_instances/describe_db_clusters filter "
                "DeletionProtection==false, excluding cluster-managed instances and "
                "neptune/docdb"
            ),
            evidence_raw=unprotected,
            rec_summary="Enable deletion protection on production databases (modify-db-instance/modify-db-cluster --deletion-protection).",
            tags=["rds", "deletion-protection", "change-safety"],
            metadata=RDS_NO_DELETION_PROTECTION.with_ceiling(signals_for(unprotected)),
        )
    ]


def scan_elb_deletion_protection(region: str, elbv2) -> list[Finding]:
    """ALB/NLB without deletion protection."""
    lbs: list[dict] = []
    try:
        for page in elbv2.get_paginator("describe_load_balancers").paginate():
            lbs.extend(page.get("LoadBalancers", []))
    except ClientError as e:
        if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancers"):
            return []
        raise
    unprotected: list[str] = []
    for lb in lbs:
        arn = lb["LoadBalancerArn"]
        try:
            attrs = elbv2.describe_load_balancer_attributes(LoadBalancerArn=arn).get(
                "Attributes", []
            )
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "LoadBalancerNotFound":
                continue  # deleted between the list and this read
            if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancerAttributes"):
                continue
            raise
        enabled = next(
            (a.get("Value") for a in attrs if a.get("Key") == "deletion_protection.enabled"),
            "false",
        )
        if enabled != "true":
            unprotected.append(arn)
    if not unprotected:
        return []
    return [
        _candidate(
            finding_id=f"rel-elb-no-deletion-protection-{region}",
            severity_str=ELB_NO_DELETION_PROTECTION.severity(len(unprotected)),
            title=f"{len(unprotected)} load balancer(s) without deletion protection in {region}",
            description=(
                f"{len(unprotected)} ALB/NLB(s) in {region} have deletion protection off; an accidental delete "
                "drops the endpoint and its listener config."
            ),
            resource_type="aws:elasticloadbalancingv2:loadbalancer",
            resource_ids=unprotected,
            region=region,
            evidence_query="elbv2.describe_load_balancer_attributes filter deletion_protection.enabled!=true",
            evidence_raw=unprotected,
            rec_summary="Enable deletion protection (modify-load-balancer-attributes deletion_protection.enabled=true) on production load balancers.",
            tags=["elb", "deletion-protection", "change-safety"],
            metadata=ELB_NO_DELETION_PROTECTION.with_ceiling(signals_for(unprotected)),
        )
    ]


def scan_dynamodb_deletion_protection(region: str, dynamodb) -> list[Finding]:
    """DynamoDB tables without deletion protection."""
    names: list[str] = []
    for page in dynamodb.get_paginator("list_tables").paginate():
        names.extend(page.get("TableNames", []))
    unprotected: list[str] = []
    for name in names:
        try:
            desc = dynamodb.describe_table(TableName=name)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "ResourceNotFoundException":
                continue  # deleted between the list and this read
            if skip_if_refused(e, "dynamodb:DescribeTable"):
                continue
            raise
        if not desc.get("Table", {}).get("DeletionProtectionEnabled", False):
            unprotected.append(name)
    if not unprotected:
        return []
    return [
        _candidate(
            finding_id=f"rel-dynamodb-no-deletion-protection-{region}",
            severity_str=DYNAMODB_NO_DELETION_PROTECTION.severity(len(unprotected)),
            title=f"{len(unprotected)} DynamoDB table(s) without deletion protection in {region}",
            description=(
                f"{len(unprotected)} DynamoDB table(s) in {region} have deletion protection off, so a single "
                "delete-table call removes the table, recoverable only from a backup (with PITR on, "
                "DynamoDB keeps a system backup of a deleted table for 35 days)."
            ),
            resource_type="aws:dynamodb:table",
            resource_ids=unprotected,
            region=region,
            evidence_query="dynamodb.describe_table filter DeletionProtectionEnabled==false",
            evidence_raw=unprotected,
            rec_summary="Enable deletion protection on production tables (update-table --deletion-protection-enabled).",
            tags=["dynamodb", "deletion-protection", "change-safety"],
            metadata=DYNAMODB_NO_DELETION_PROTECTION.with_ceiling(signals_for(unprotected)),
        )
    ]


def _own_stacks_finding(region: str, names: list[str]) -> list[Finding]:
    if not names:
        return []
    one = len(names) == 1
    return [
        _candidate(
            finding_id=f"rel-cfn-no-termination-protection-opsybots-{region}",
            severity_str=OPSYBOTS_OWN.severity(len(names)),
            title=(
                f"OpsyBots' own {'stack has' if one else 'stacks have'} no termination "
                f"protection in {region}"
            ),
            description=(
                "CloudFormation does not let a template turn termination protection on, so "
                "OpsyBots cannot do it for you. Without it, someone could delete the stack, and "
                "OpsyBots with it, by mistake."
            ),
            resource_type="aws:cloudformation:stack",
            resource_ids=names,
            region=region,
            evidence_query="cloudformation.describe_stacks, OpsyBots' own root stacks",
            evidence_raw=names,
            rec_summary=(
                "If you want it, turn on termination protection for the stack in the "
                "CloudFormation console. Updates still work. Turn it off before you uninstall."
            ),
            action_type="informational",
            tags=["cloudformation", "opsybots", "info"],
            metadata=OPSYBOTS_OWN.with_ceiling({}),
        )
    ]


def scan_cfn_termination_protection(
    region: str, cfn, own: OwnResources = OwnResources()
) -> list[Finding]:
    """CloudFormation stacks without termination protection."""
    stacks: list[dict] = []
    for page in cfn.get_paginator("describe_stacks").paginate():
        stacks.extend(page.get("Stacks", []))
    unprotected: list[str] = []
    own_unprotected: list[str] = []
    for st in stacks:
        # Nested stacks inherit protection from the root; skip them.
        if st.get("ParentId"):
            continue
        name = st["StackName"]
        prot = st.get("EnableTerminationProtection")
        if prot is None:
            # describe_stacks list form may omit it; fetch the single-stack detail
            try:
                detail = [
                    s
                    for page in cfn.get_paginator("describe_stacks").paginate(StackName=name)
                    for s in page.get("Stacks", [])
                ]
            except ClientError as e:
                err = e.response.get("Error", {})
                if err.get("Code") == "ValidationError" and "does not exist" in err.get(
                    "Message", ""
                ):
                    continue  # the stack was deleted between the list and this read
                if skip_if_refused(e, "cloudformation:DescribeStacks"):
                    continue
                raise
            prot = detail[0].get("EnableTerminationProtection", False) if detail else False
        if not prot:
            (own_unprotected if own.stack(st) else unprotected).append(name)
    own_findings = _own_stacks_finding(region, own_unprotected)
    if not unprotected:
        return own_findings
    return [
        _candidate(
            finding_id=f"rel-cfn-no-termination-protection-{region}",
            severity_str=CFN_NO_TERMINATION_PROTECTION.severity(len(unprotected)),
            title=f"{len(unprotected)} CloudFormation stack(s) without termination protection in {region}",
            description=(
                f"{len(unprotected)} CloudFormation stack(s) in {region} have termination protection off; a "
                "delete-stack removes every resource the stack manages at once, except any with a "
                "Retain deletion policy."
            ),
            resource_type="aws:cloudformation:stack",
            resource_ids=unprotected,
            region=region,
            evidence_query="cloudformation.describe_stacks filter EnableTerminationProtection==false (root stacks only)",
            evidence_raw=unprotected,
            rec_summary="Enable termination protection on production stacks (update-termination-protection --enable-termination-protection).",
            tags=["cloudformation", "termination-protection", "change-safety"],
            metadata=CFN_NO_TERMINATION_PROTECTION.with_ceiling(signals_for(unprotected)),
        ),
        *own_findings,
    ]
