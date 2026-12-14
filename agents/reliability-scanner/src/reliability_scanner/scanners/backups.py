# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import (
    DYNAMODB_PITR_DISABLED,
    EBS_NO_SNAPSHOT,
    EFS_BACKUP_DISABLED,
    RDS_BACKUPS_DISABLED,
    RDS_BACKUPS_SHORT,
    S3_VERSIONING_DISABLED,
)
from ._common import _candidate, signals_for


def scan_rds_backups(region: str, rds) -> list[Finding]:
    """RDS instances / Aurora clusters with automated backups off (retention 0) or short (<7d)."""
    instances: list[dict] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page.get("DBInstances", []))
    clusters: list[dict] = []
    for page in rds.get_paginator("describe_db_clusters").paginate():
        clusters.extend(page.get("DBClusters", []))

    disabled: list[dict] = []
    short: list[dict] = []
    for db in instances:
        # Skip any instance whose backup posture lives on a CLUSTER rather than on the
        # instance. DescribeDBInstances also returns Neptune and DocumentDB instances, which
        # AWS documents on the operation itself, and a non-Aurora Multi-AZ DB cluster's member
        # instances look like ordinary RDS instances too. For all three, BackupRetentionPeriod
        # is not the instance's own property, modify-db-instance is not a valid operation, and
        # the cluster row already carries the real answer. DBClusterIdentifier alone would
        # subsume the aurora-prefix and neptune/docdb tests on real AWS data, since every
        # instance of either engine is always a cluster member, but the explicit engine check
        # is kept so a Neptune/DocumentDB instance is still skipped even if a caller's
        # DBClusterIdentifier happens to be absent.
        engine = str(db.get("Engine", ""))
        if (
            engine.startswith("aurora")
            or engine in ("neptune", "docdb")
            or db.get("DBClusterIdentifier")
        ):
            continue
        ret = db.get("BackupRetentionPeriod", 0) or 0
        entry = {"id": db["DBInstanceIdentifier"], "retention_days": ret, "kind": "db-instance"}
        if ret == 0:
            disabled.append(entry)
        elif ret < 7:
            short.append(entry)
    for cl in clusters:
        # Neptune and DocumentDB clusters come back from DescribeDBClusters too. Their backup
        # posture is real, but this finding's remediation is written in Amazon RDS console and
        # `aws rds` CLI terms, and neither exists for those engines: they have their own
        # consoles and their own `aws neptune` / `aws docdb` namespaces.
        if str(cl.get("Engine", "")) in ("neptune", "docdb"):
            continue
        ret = cl.get("BackupRetentionPeriod", 0) or 0
        entry = {"id": cl["DBClusterIdentifier"], "retention_days": ret, "kind": "db-cluster"}
        if ret == 0:
            disabled.append(entry)
        elif ret < 7:
            short.append(entry)

    out: list[Finding] = []
    if disabled:
        ids = [e["id"] for e in disabled]
        out.append(
            _candidate(
                finding_id=f"rel-rds-backups-disabled-{region}",
                severity_str=RDS_BACKUPS_DISABLED.severity(len(disabled)),
                title=f"{len(disabled)} RDS database(s) with automated backups disabled in {region}",
                description=(
                    f"{len(disabled)} RDS instance(s)/cluster(s) in {region} have BackupRetentionPeriod=0 "
                    "(automated backups OFF). A failure or accidental delete is unrecoverable without a backup."
                ),
                resource_type="aws:rds:db",
                resource_ids=ids,
                region=region,
                evidence_query=(
                    "rds.describe_db_instances/describe_db_clusters filter "
                    "BackupRetentionPeriod==0, excluding cluster-managed instances and "
                    "neptune/docdb"
                ),
                evidence_raw=disabled,
                rec_summary=(
                    "Set a BackupRetentionPeriod of at least 7 days (modify-db-instance / "
                    "modify-db-cluster) in a maintenance window, since turning automated backups on "
                    "from 0 briefly takes the instance offline; enable Multi-AZ and deletion "
                    "protection on production stores too."
                ),
                tags=["rds", "backups", "recoverability"],
                metadata=RDS_BACKUPS_DISABLED.with_ceiling(signals_for(ids)),
            )
        )
    if short:
        ids = [e["id"] for e in short]
        # A one- or two-day window is a different exposure from a six-day one: it is short
        # enough that a failure discovered over a weekend is already past recovery.
        barely_covered = any(e["retention_days"] <= 2 for e in short)
        out.append(
            _candidate(
                finding_id=f"rel-rds-backups-short-{region}",
                severity_str=RDS_BACKUPS_SHORT.severity(len(short), acute=barely_covered),
                title=f"{len(short)} RDS database(s) with short backup retention (<7d) in {region}",
                description=(
                    f"{len(short)} RDS instance(s)/cluster(s) in {region} retain automated backups for fewer than 7 days, "
                    "limiting the recovery window."
                ),
                resource_type="aws:rds:db",
                resource_ids=ids,
                region=region,
                evidence_query=(
                    "rds.describe_db_instances/describe_db_clusters filter "
                    "0<BackupRetentionPeriod<7, excluding cluster-managed instances and "
                    "neptune/docdb"
                ),
                evidence_raw=short,
                rec_summary="Raise BackupRetentionPeriod to 7-35 days to widen the point-in-time recovery window.",
                tags=["rds", "backups", "recoverability"],
                metadata=RDS_BACKUPS_SHORT.with_ceiling(signals_for(ids)),
            )
        )
    return out


def scan_dynamodb_pitr(region: str, dynamodb) -> list[Finding]:
    """DynamoDB tables without point-in-time recovery (continuous backups)."""
    names: list[str] = []
    for page in dynamodb.get_paginator("list_tables").paginate():
        names.extend(page.get("TableNames", []))
    disabled: list[str] = []
    for name in names:
        try:
            desc = dynamodb.describe_continuous_backups(TableName=name)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            # Same shape as scan_s3_versioning below, closed in the same pass. A deleted table
            # and a table this role may not read are both "skip one resource, keep scanning";
            # anything else is a genuine API failure and must surface as a scanner error rather
            # than silently shrinking the table set the finding is computed from.
            if code == "ResourceNotFoundException":
                continue
            if skip_if_refused(e, "dynamodb:DescribeContinuousBackups"):
                continue
            raise
        status = (
            desc.get("ContinuousBackupsDescription", {})
            .get("PointInTimeRecoveryDescription", {})
            .get("PointInTimeRecoveryStatus")
        )
        if status != "ENABLED":
            disabled.append(name)
    if not disabled:
        return []
    return [
        _candidate(
            finding_id=f"rel-dynamodb-pitr-disabled-{region}",
            severity_str=DYNAMODB_PITR_DISABLED.severity(len(disabled)),
            title=f"{len(disabled)} DynamoDB table(s) without point-in-time recovery in {region}",
            description=(
                f"{len(disabled)} DynamoDB table(s) in {region} have PITR disabled. Without it there is no "
                "continuous recovery to a second-level timestamp after a bad write or delete."
            ),
            resource_type="aws:dynamodb:table",
            resource_ids=disabled,
            region=region,
            evidence_query="dynamodb.describe_continuous_backups filter PITR!=ENABLED",
            evidence_raw=disabled,
            rec_summary="Enable point-in-time recovery on each table (update-continuous-backups --point-in-time-recovery-specification PointInTimeRecoveryEnabled=true).",
            tags=["dynamodb", "backups", "recoverability"],
            metadata=DYNAMODB_PITR_DISABLED.with_ceiling(signals_for(disabled)),
        )
    ]


def scan_efs_backup(region: str, efs) -> list[Finding]:
    """EFS file systems with the AWS Backup automatic backup policy disabled."""
    systems: list[dict] = []
    for page in efs.get_paginator("describe_file_systems").paginate():
        systems.extend(page.get("FileSystems", []))
    disabled: list[str] = []
    for fs in systems:
        fsid = fs["FileSystemId"]
        try:
            pol = efs.describe_backup_policy(FileSystemId=fsid)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            # PolicyNotFound is the ONE code that means "no backup policy is set"; the EFS
            # service model declares it explicitly. Catching every ClientError meant an
            # AccessDenied or a Throttling response produced an identical "backups disabled"
            # finding about a file system whose configuration was never read.
            if code == "PolicyNotFound":
                disabled.append(fsid)
                continue
            if skip_if_refused(e, "elasticfilesystem:DescribeBackupPolicy"):
                continue  # cannot confirm; unknown is not "disabled"
            raise  # throttling / genuine API failure: per-scanner error (partial run)
        if pol.get("BackupPolicy", {}).get("Status") != "ENABLED":
            disabled.append(fsid)
    if not disabled:
        return []
    return [
        _candidate(
            finding_id=f"rel-efs-backup-disabled-{region}",
            severity_str=EFS_BACKUP_DISABLED.severity(len(disabled)),
            title=f"{len(disabled)} EFS file system(s) without automatic backup in {region}",
            description=(
                f"{len(disabled)} EFS file system(s) in {region} have the automatic backup policy disabled, "
                "so they are not in the default AWS Backup plan; unless another AWS Backup plan covers "
                "them, there is no managed recovery point."
            ),
            resource_type="aws:elasticfilesystem:file-system",
            resource_ids=disabled,
            region=region,
            evidence_query="efs.describe_backup_policy filter Status!=ENABLED",
            evidence_raw=disabled,
            rec_summary="Enable EFS automatic backups (put-backup-policy --backup-policy Status=ENABLED) or add the file system to an AWS Backup plan.",
            tags=["efs", "backups", "recoverability"],
            metadata=EFS_BACKUP_DISABLED.with_ceiling(signals_for(disabled)),
        )
    ]


def scan_ebs_snapshot_coverage(region: str, ec2) -> list[Finding]:
    """Attached (in-use) EBS volumes that have no snapshot at all (best-effort recovery gap)."""
    volumes: list[dict] = []
    for page in ec2.get_paginator("describe_volumes").paginate():
        volumes.extend(page.get("Volumes", []))
    snapped: set[str] = set()
    for page in ec2.get_paginator("describe_snapshots").paginate(OwnerIds=["self"]):
        for s in page.get("Snapshots", []):
            if s.get("VolumeId"):
                snapped.add(s["VolumeId"])
    uncovered = [
        v["VolumeId"]
        for v in volumes
        if v.get("State") == "in-use" and v["VolumeId"] not in snapped
    ]
    if not uncovered:
        return []
    return [
        _candidate(
            finding_id=f"rel-ebs-no-snapshot-{region}",
            severity_str=EBS_NO_SNAPSHOT.severity(len(uncovered)),
            title=f"{len(uncovered)} in-use EBS volume(s) with no snapshot in {region}",
            description=(
                f"{len(uncovered)} attached EBS volume(s) in {region} have no snapshot. If the volume is lost "
                "there is no restore point. (Not every volume needs backup; triage by data value.)"
            ),
            resource_type="aws:ec2:volume",
            resource_ids=uncovered,
            region=region,
            evidence_query="ec2.describe_volumes(State=in-use) minus ec2.describe_snapshots(OwnerIds=self).VolumeId",
            evidence_raw=uncovered,
            rec_summary="Add data-bearing volumes to a Data Lifecycle Manager policy or AWS Backup plan for scheduled snapshots.",
            tags=["ebs", "backups", "recoverability"],
            metadata=EBS_NO_SNAPSHOT.with_ceiling(signals_for(uncovered)),
        )
    ]


def scan_s3_versioning(s3) -> list[Finding]:
    """S3 buckets without versioning (account-global; run only in the us-east-1 pass)."""
    buckets = [
        b["Name"]
        for page in s3.get_paginator("list_buckets").paginate()
        for b in page.get("Buckets", [])
    ]
    unversioned: list[str] = []
    for name in buckets:
        try:
            v = s3.get_bucket_versioning(Bucket=name)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            # A bucket deleted between list_buckets and this call, or one this role may not
            # read, is skipped the way the rest of this agent skips a single denied resource.
            # Everything else is re-raised: swallowing it made the bucket vanish from the
            # check, and from every future run's count, with no trace anywhere in the output.
            # That is an undercount on the check whose own rubric justifies its ceiling with
            # "buckets are also where data actually lives".
            if code == "NoSuchBucket":
                continue
            if skip_if_refused(e, "s3:GetBucketVersioning"):
                continue
            raise
        if v.get("Status") != "Enabled":
            unversioned.append(name)
    if not unversioned:
        return []
    return [
        _candidate(
            finding_id="rel-s3-versioning-disabled",
            severity_str=S3_VERSIONING_DISABLED.severity(len(unversioned)),
            title=f"{len(unversioned)} S3 bucket(s) without versioning",
            description=(
                f"{len(unversioned)} S3 bucket(s) do not have versioning enabled. Without it, an overwrite or "
                "delete is unrecoverable, and MFA-delete / object-lock protections are unavailable."
            ),
            resource_type="aws:s3:bucket",
            resource_ids=unversioned,
            region=None,
            evidence_query="s3.get_bucket_versioning filter Status!=Enabled",
            evidence_raw=unversioned,
            rec_summary="Enable versioning on data-bearing buckets (put-bucket-versioning). Consider lifecycle rules to expire noncurrent versions and control cost.",
            tags=["s3", "versioning", "recoverability"],
            metadata=S3_VERSIONING_DISABLED.with_ceiling(signals_for(unversioned)),
        )
    ]
