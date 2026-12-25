# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding, Severity

from ..severity import looks_phi_adjacent
from ._common import EXTERNAL_ACCESS_ANALYZER_TYPES, _candidate, _tags_or_name_phi

# Every finding here drafts its rubric BASE and records a sensitive name or tag as `phi_signal`,
# which output_contract adds once, on a reviewed run and a fallback run alike. These scanners used
# to raise their own draft for the name and record no signal, so a fallback run showed the raised
# draft and a reviewed run showed the model's base with nothing added. Never `compliance_signal`
# as well: it would count the same name a second time.


def scan_public_ebs_snapshots(region: str, ec2: Any) -> list[Finding]:
    public: list[dict] = []
    try:
        for page in ec2.get_paginator("describe_snapshots").paginate(
            OwnerIds=["self"], RestorableByUserIds=["all"]
        ):
            public.extend(page.get("Snapshots", []))
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeSnapshots"):
            return []
        raise
    if not public:
        return []
    ids = [s["SnapshotId"] for s in public]
    # Per item rather than only the aggregate, matching the `phi_adjacent` convention
    # `encryption.py` already uses in this agent. The aggregate is what moves the severity;
    # the per-item verdict is what lets someone reading a STORED finding see which resource
    # moved it. No run records a draft severity, so evidence is the only place this can live.
    phi_by_id = {
        s["SnapshotId"]: _tags_or_name_phi(s.get("Tags"), s.get("Description", "") or "")
        for s in public
    }
    on_phi = any(phi_by_id.values())
    return [
        _candidate(
            finding_id=f"public-ebs-snapshot-{region}",
            severity_str="critical",
            title=f"{len(ids)} EBS snapshot(s) are publicly restorable in {region}",
            description=(
                "These EBS snapshots are shared with 'all', so any AWS account can create a volume from "
                "them and read the raw block-storage contents. This is a direct data-leak path."
            ),
            resource_type="aws:ec2:snapshot",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_snapshots(OwnerIds=['self'], RestorableByUserIds=['all'])",
            evidence_raw=[
                {
                    "SnapshotId": s["SnapshotId"],
                    "VolumeId": s.get("VolumeId"),
                    "phi_adjacent": phi_by_id[s["SnapshotId"]],
                }
                for s in public
            ][:50],
            rec_summary="Remove the 'all' create-volume permission; share only with specific trusted account IDs if needed.",
            tags=["data-exposure", "public", "ebs"],
            metadata={"phi_signal": on_phi},
        )
    ]


def scan_public_rds_snapshots(region: str, rds: Any) -> list[Finding]:
    public_ids: list[str] = []
    details: list[dict] = []

    def _restore_all(attrs: list[dict]) -> bool:
        return any(
            a.get("AttributeName") == "restore" and "all" in a.get("AttributeValues", [])
            for a in attrs
        )

    # RDS DB instance snapshots
    try:
        for page in rds.get_paginator("describe_db_snapshots").paginate(SnapshotType="manual"):
            for snap in page.get("DBSnapshots", []):
                sid = snap["DBSnapshotIdentifier"]
                try:
                    result = rds.describe_db_snapshot_attributes(DBSnapshotIdentifier=sid)
                except ClientError as e:
                    if skip_if_refused(e, "rds:DescribeDBSnapshotAttributes"):
                        continue
                    raise
                attrs = result.get("DBSnapshotAttributesResult", {}).get("DBSnapshotAttributes", [])
                if _restore_all(attrs):
                    public_ids.append(sid)
                    details.append(
                        {
                            "DBSnapshotIdentifier": sid,
                            "DBInstanceIdentifier": snap.get("DBInstanceIdentifier"),
                        }
                    )
    except ClientError as e:
        if not skip_if_refused(e, "rds:DescribeDBSnapshots"):
            raise

    # Aurora DB cluster snapshots
    try:
        for page in rds.get_paginator("describe_db_cluster_snapshots").paginate(
            SnapshotType="manual"
        ):
            for snap in page.get("DBClusterSnapshots", []):
                sid = snap["DBClusterSnapshotIdentifier"]
                try:
                    result = rds.describe_db_cluster_snapshot_attributes(
                        DBClusterSnapshotIdentifier=sid
                    )
                except ClientError as e:
                    if skip_if_refused(e, "rds:DescribeDBClusterSnapshotAttributes"):
                        continue
                    raise
                attrs = result.get("DBClusterSnapshotAttributesResult", {}).get(
                    "DBClusterSnapshotAttributes", []
                )
                if _restore_all(attrs):
                    public_ids.append(sid)
                    details.append(
                        {
                            "DBClusterSnapshotIdentifier": sid,
                            "DBClusterIdentifier": snap.get("DBClusterIdentifier"),
                        }
                    )
    except ClientError as e:
        if not skip_if_refused(e, "rds:DescribeDBClusterSnapshots"):
            raise

    if not public_ids:
        return []
    # The detail dicts are recorded, but capped at 50 below, so a match past the cap decided the
    # severity and left nothing behind. Stamping the verdict on each entry survives the cap.
    for d in details:
        d["phi_adjacent"] = any(looks_phi_adjacent(str(v)) for v in d.values())
    on_phi = any(d["phi_adjacent"] for d in details)
    return [
        _candidate(
            finding_id=f"public-rds-snapshot-{region}",
            severity_str="critical",
            title=f"{len(public_ids)} RDS snapshot(s) (DB instance or Aurora cluster) are shared publicly in {region}",
            description=(
                "These manual RDS DB instance or Aurora cluster snapshots have their 'restore' attribute "
                "set to 'all', letting any AWS account restore a full copy of the database. Direct "
                "data-leak path."
            ),
            resource_type="aws:rds:snapshot",
            resource_ids=public_ids,
            region=region,
            evidence_query=(
                "rds.describe_db_snapshots + describe_db_cluster_snapshots (SnapshotType='manual') "
                "restore attribute contains 'all'"
            ),
            evidence_raw=details[:50],
            rec_summary="Remove 'all' from the snapshot restore attribute; share only with specific account IDs if required.",
            tags=["data-exposure", "public", "rds"],
            metadata={"phi_signal": on_phi},
        )
    ]


def scan_public_amis(region: str, ec2: Any) -> list[Finding]:
    try:
        images = [
            i
            for page in ec2.get_paginator("describe_images").paginate(Owners=["self"])
            for i in page.get("Images", [])
        ]
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeImages"):
            return []
        raise
    public = [i for i in images if i.get("Public") is True]
    if not public:
        return []
    ids = [i["ImageId"] for i in public]
    # Per item rather than only the aggregate, matching the `phi_adjacent` convention
    # `encryption.py` already uses in this agent. The aggregate is what moves the severity;
    # the per-item verdict is what lets someone reading a STORED finding see which resource
    # moved it. No run records a draft severity, so evidence is the only place this can live.
    phi_by_id = {
        i["ImageId"]: _tags_or_name_phi(i.get("Tags"), i.get("Name", "") or "") for i in public
    }
    on_phi = any(phi_by_id.values())
    return [
        _candidate(
            finding_id=f"public-ami-{region}",
            severity_str="high",
            title=f"{len(ids)} AMI(s) are public in {region}",
            description=(
                "These AMIs are shared publicly. A public image can bake in credentials, private code, or "
                "configuration and is launchable by any AWS account."
            ),
            resource_type="aws:ec2:image",
            resource_ids=ids,
            region=region,
            evidence_query="ec2.describe_images(Owners=['self']) filter Public==true",
            evidence_raw=[
                {
                    "ImageId": i["ImageId"],
                    "Name": i.get("Name"),
                    "phi_adjacent": phi_by_id[i["ImageId"]],
                }
                for i in public
            ][:50],
            rec_summary="Reset launch permissions to make the AMI private; share only with specific account IDs if needed.",
            tags=["data-exposure", "public", "ami"],
            metadata={"phi_signal": on_phi},
        )
    ]


DATA_EXPOSURE_RESOURCE_TYPES: dict[str, str] = {
    "AWS::SNS::Topic": "SNS topic",
    "AWS::SQS::Queue": "SQS queue",
    "AWS::SecretsManager::Secret": "Secrets Manager secret",
    "AWS::Lambda::Function": "Lambda function",
    "AWS::Lambda::LayerVersion": "Lambda layer",
    "AWS::ECR::Repository": "ECR repository",
    "AWS::EFS::FileSystem": "EFS file system",
}
_DATA_BEARING = {
    "AWS::SecretsManager::Secret",
    "AWS::EFS::FileSystem",
    "AWS::SQS::Queue",
    "AWS::SNS::Topic",
}


def scan_resource_policy_exposure(region: str, accessanalyzer: Any) -> list[Finding]:
    active: list[dict] = []
    try:
        analyzers = [
            a
            for page in accessanalyzer.get_paginator("list_analyzers").paginate()
            for a in page.get("analyzers", [])
        ]
    except ClientError as e:
        if skip_if_refused(e, "access-analyzer:ListAnalyzers"):
            return []
        raise
    for a in analyzers:
        if a.get("status") != "ACTIVE":
            continue
        if a.get("type") not in EXTERNAL_ACCESS_ANALYZER_TYPES:
            # ListFindings is unsupported for the unused-access and internal-access types, and
            # their findings are a disjoint set this lens does not report anyway.
            continue
        try:
            for page in accessanalyzer.get_paginator("list_findings").paginate(
                analyzerArn=a["arn"]
            ):
                active.extend(page.get("findings", []))
        except ClientError as e:
            # Per ANALYZER, not per loop. The try used to wrap every analyzer together, so one
            # analyzer's failure returned [] and discarded every finding already collected from
            # the analyzers before it, including public and critical ones, cleanly enough that
            # the runner recorded no error. Skipping just the refused analyzer keeps the rest;
            # the refusal is recorded so the check cannot read as verified. Anything else
            # (throttling, a genuine failure) is a scanner error.
            if skip_if_refused(e, "access-analyzer:ListFindings"):
                continue
            raise
    findings: list[Finding] = []
    for f in active:
        if f.get("status") != "ACTIVE":
            continue
        fid = f.get("id")
        if not fid:
            # No stable AA finding id → can't form a durable finding_id; skip rather than
            # emit a colliding "resource-policy-exposure-None". (AA findings always carry an id.)
            continue
        rtype = f.get("resourceType")
        label = DATA_EXPOSURE_RESOURCE_TYPES.get(rtype)
        if label is None:
            continue
        is_public = bool(f.get("isPublic"))
        resource = f.get("resource", "")
        if is_public:
            base: Severity = "critical" if rtype in _DATA_BEARING else "high"
        else:
            base = "medium"
        # Recorded rather than left derivable from `resource` below. Derivable is weaker than it
        # sounds: an evidence cap, a redaction pass, or a change to what `looks_phi_adjacent`
        # matches all break the reconstruction while a stored verdict survives all three.
        phi_adjacent = looks_phi_adjacent(resource)
        exposure = "publicly (internet-anonymous)" if is_public else "cross-account"
        findings.append(
            _candidate(
                finding_id=f"resource-policy-exposure-{fid}",
                severity_str=base,
                title=f"{label} is accessible {exposure}",
                description=(
                    f"IAM Access Analyzer reports this {label} grants {exposure} access via its resource "
                    f"policy. Principal: {f.get('principal')}. Actions: {f.get('action')}."
                ),
                resource_type=f"aws:accessanalyzer:{rtype}",
                resource_ids=[resource],
                region=region,
                evidence_query=f"accessanalyzer.list_findings status=ACTIVE resourceType={rtype}",
                evidence_raw={
                    "id": fid,
                    "resource": resource,
                    "resourceType": rtype,
                    "isPublic": is_public,
                    "phi_adjacent": phi_adjacent,
                    "principal": f.get("principal"),
                    "action": f.get("action"),
                    "condition": f.get("condition"),
                },
                rec_summary=(
                    "Restrict the resource policy: remove public/cross-account principals or scope "
                    "them with aws:PrincipalOrgID / aws:SourceAccount conditions. Archive in Access "
                    "Analyzer if intentional."
                ),
                tags=[
                    "data-exposure",
                    "access-analyzer",
                    "external-access",
                    "public" if is_public else "cross-account",
                ],
                metadata={"phi_signal": phi_adjacent},
            )
        )
    return findings
