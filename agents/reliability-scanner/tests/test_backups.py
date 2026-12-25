# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, instances=None, clusters=None):
        self._i = instances or []
        self._c = clusters or []

    def get_paginator(self, name):
        if name == "describe_db_instances":
            return _FakePaginator([{"DBInstances": self._i}])
        if name == "describe_db_clusters":
            return _FakePaginator([{"DBClusters": self._c}])
        raise AssertionError(name)


def test_rds_backups_disabled_is_high():
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "prod-db", "Engine": "postgres", "BackupRetentionPeriod": 0}
        ]
    )
    findings = scan_rds_backups("us-east-1", rds)
    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].resource.ids == ["prod-db"]
    assert findings[0].metadata["prod_signal"] is True


def test_rds_short_retention_is_medium():
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[{"DBInstanceIdentifier": "db2", "Engine": "mysql", "BackupRetentionPeriod": 3}]
    )
    findings = scan_rds_backups("us-east-1", rds)
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_rds_aurora_instance_skipped_cluster_checked():
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[
            {
                "DBInstanceIdentifier": "aur-inst",
                "Engine": "aurora-postgresql",
                "BackupRetentionPeriod": 0,
            }
        ],
        clusters=[{"DBClusterIdentifier": "aur-cl", "BackupRetentionPeriod": 0}],
    )
    findings = scan_rds_backups("us-east-1", rds)
    ids = [i for f in findings for i in f.resource.ids]
    assert "aur-inst" not in ids and "aur-cl" in ids


def test_rds_healthy_backups_is_empty():
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "db3", "Engine": "postgres", "BackupRetentionPeriod": 14}
        ]
    )
    assert scan_rds_backups("us-east-1", rds) == []


def test_rds_backups_skips_neptune_and_docdb_instances_and_clusters():
    """Both engines share the RDS control plane, so they come back from describe_db_instances
    AND describe_db_clusters. The instance rows are judged on a field that is cluster-level for
    them, and the cluster rows would ship a recommendation naming `aws rds` commands, when
    those engines have their own."""
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "graph", "Engine": "neptune", "BackupRetentionPeriod": 0},
            {"DBInstanceIdentifier": "docs", "Engine": "docdb", "BackupRetentionPeriod": 0},
        ],
        clusters=[
            {"DBClusterIdentifier": "graph-cl", "Engine": "neptune", "BackupRetentionPeriod": 0},
            {"DBClusterIdentifier": "docs-cl", "Engine": "docdb", "BackupRetentionPeriod": 0},
        ],
    )
    assert scan_rds_backups("us-east-1", rds) == []


def test_rds_backups_skips_multi_az_cluster_members_and_keeps_the_cluster():
    """The cluster row is the correct place for this finding and already existed; the fix only
    removes the duplicate, unusable instance-level one."""
    from reliability_scanner.scanners import scan_rds_backups

    rds = _FakeRDS(
        instances=[
            {
                "DBInstanceIdentifier": "maz-writer",
                "Engine": "postgres",
                "BackupRetentionPeriod": 0,
                "DBClusterIdentifier": "maz",
            }
        ],
        clusters=[{"DBClusterIdentifier": "maz", "Engine": "postgres", "BackupRetentionPeriod": 0}],
    )
    findings = scan_rds_backups("us-east-1", rds)
    ids = [i for f in findings for i in f.resource.ids]
    assert ids == ["maz"]


class _FakeDynamo:
    def __init__(self, tables, pitr, errors=None):
        self._tables = tables
        self._pitr = pitr
        self._errors = errors or {}  # dict table -> ClientError

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._tables}])

    def describe_continuous_backups(self, TableName):
        err = self._errors.get(TableName)
        if err:
            raise err
        return {
            "ContinuousBackupsDescription": {
                "PointInTimeRecoveryDescription": {
                    "PointInTimeRecoveryStatus": self._pitr[TableName]
                }
            }
        }


def test_dynamodb_pitr_disabled_is_medium():
    from reliability_scanner.scanners import scan_dynamodb_pitr

    dynamo = _FakeDynamo(["t1"], {"t1": "DISABLED"})
    findings = scan_dynamodb_pitr("us-east-1", dynamo)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["t1"]


def test_dynamodb_pitr_enabled_is_empty():
    from reliability_scanner.scanners import scan_dynamodb_pitr

    dynamo = _FakeDynamo(["t1"], {"t1": "ENABLED"})
    assert scan_dynamodb_pitr("us-east-1", dynamo) == []


class _FakeEFS:
    def __init__(self, systems, policies, errors=None):
        self._systems = systems
        self._policies = policies  # dict fsid -> status
        self._errors = errors or {}  # dict fsid -> ClientError

    def get_paginator(self, name):
        assert name == "describe_file_systems"
        return _FakePaginator([{"FileSystems": self._systems}])

    def describe_backup_policy(self, FileSystemId):
        err = self._errors.get(FileSystemId)
        if err:
            raise err
        return {"BackupPolicy": {"Status": self._policies[FileSystemId]}}


def test_efs_backup_disabled_is_medium():
    from reliability_scanner.scanners import scan_efs_backup

    efs = _FakeEFS([{"FileSystemId": "fs-1", "Name": "data"}], {"fs-1": "DISABLED"})
    findings = scan_efs_backup("us-east-1", efs)
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_efs_backup_enabled_is_empty():
    from reliability_scanner.scanners import scan_efs_backup

    efs = _FakeEFS([{"FileSystemId": "fs-1", "Name": "data"}], {"fs-1": "ENABLED"})
    assert scan_efs_backup("us-east-1", efs) == []


class _FakeEC2Vols:
    def __init__(self, volumes, snapshots):
        self._volumes = volumes
        self._snapshots = snapshots  # list of {"VolumeId":...}

    def get_paginator(self, name):
        if name == "describe_volumes":
            return _FakePaginator([{"Volumes": self._volumes}])
        if name == "describe_snapshots":
            return _FakePaginator([{"Snapshots": self._snapshots}])
        raise AssertionError(name)


def test_ebs_volume_without_snapshot_is_low():
    from reliability_scanner.scanners import scan_ebs_snapshot_coverage

    ec2 = _FakeEC2Vols(
        volumes=[{"VolumeId": "vol-1", "State": "in-use"}],
        snapshots=[],
    )
    findings = scan_ebs_snapshot_coverage("us-east-1", ec2)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["vol-1"]


def test_ebs_volume_with_snapshot_is_empty():
    from reliability_scanner.scanners import scan_ebs_snapshot_coverage

    ec2 = _FakeEC2Vols(
        volumes=[{"VolumeId": "vol-1", "State": "in-use"}],
        snapshots=[{"VolumeId": "vol-1", "SnapshotId": "snap-1"}],
    )
    assert scan_ebs_snapshot_coverage("us-east-1", ec2) == []


class _FakeS3:
    def __init__(self, buckets, versioning, errors=None):
        # buckets: either a flat list of names (one page) or a list of pages of names
        if buckets and isinstance(buckets[0], list):
            self._pages = buckets
        else:
            self._pages = [buckets]
        self._versioning = versioning  # dict name -> Status or None
        self._errors = errors or {}  # dict name -> ClientError

    def get_paginator(self, name):
        assert name == "list_buckets"
        return _FakePaginator([{"Buckets": [{"Name": b} for b in p]} for p in self._pages])

    def get_bucket_versioning(self, Bucket):
        err = self._errors.get(Bucket)
        if err:
            raise err
        st = self._versioning.get(Bucket)
        return {"Status": st} if st else {}


def test_s3_versioning_disabled_is_low():
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(["b1"], {"b1": None})
    findings = scan_s3_versioning(s3)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["b1"]


def test_s3_versioning_enabled_is_empty():
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(["b1"], {"b1": "Enabled"})
    assert scan_s3_versioning(s3) == []


def test_s3_versioning_unversioned_bucket_on_second_page_is_flagged():
    # An unversioned bucket that only shows up on page two of list_buckets must still be
    # evaluated and reported, not silently dropped by reading page one only.
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3([["b1"], ["b2"]], {"b1": "Enabled", "b2": None})
    findings = scan_s3_versioning(s3)
    assert len(findings) == 1 and findings[0].resource.ids == ["b2"]


def _err(code, op="Describe"):
    return ClientError({"Error": {"Code": code, "Message": code}}, op)


# --- EFS: only PolicyNotFound means "backups disabled" (L4) ------------------------------------


def test_efs_policy_not_found_still_reads_as_disabled():
    """Regression-proofs the real case. PolicyNotFound is the one code the EFS service model
    declares for "no backup policy is set", and it must keep producing the finding."""
    from reliability_scanner.scanners import scan_efs_backup

    efs = _FakeEFS(
        [{"FileSystemId": "fs-1"}],
        {},
        errors={"fs-1": _err("PolicyNotFound", "DescribeBackupPolicy")},
    )
    findings = scan_efs_backup("us-east-1", efs)
    assert len(findings) == 1 and findings[0].resource.ids == ["fs-1"]


def test_efs_access_denied_is_skipped_not_reported_as_disabled():
    """A denied read says nothing about the backup configuration. Reporting it as disabled is
    a fabricated finding about the customer's posture."""
    from reliability_scanner.scanners import scan_efs_backup

    efs = _FakeEFS(
        [{"FileSystemId": "fs-denied"}, {"FileSystemId": "fs-2"}, {"FileSystemId": "fs-3"}],
        {"fs-2": "ENABLED", "fs-3": "DISABLED"},
        errors={"fs-denied": _err("AccessDeniedException", "DescribeBackupPolicy")},
    )
    with capture_refusals() as rec:
        findings = scan_efs_backup("us-east-1", efs)
    assert len(findings) == 1 and findings[0].resource.ids == ["fs-3"]
    assert rec == {"elasticfilesystem:DescribeBackupPolicy": 1}


def test_efs_every_file_system_refused_records_all_and_finds_nothing():
    from reliability_scanner.scanners import scan_efs_backup

    err = _err("AccessDeniedException", "DescribeBackupPolicy")
    efs = _FakeEFS(
        [{"FileSystemId": "fs-1"}, {"FileSystemId": "fs-2"}],
        {},
        errors={"fs-1": err, "fs-2": err},
    )
    with capture_refusals() as rec:
        assert scan_efs_backup("us-east-1", efs) == []
    assert rec == {"elasticfilesystem:DescribeBackupPolicy": 2}


def test_efs_throttling_propagates():
    """The fail-loud direction, and the half that is easy to leave untested. Throttling on an
    account with many file systems was the most likely real trigger, and it produced a false
    "backups disabled" finding instead of a visible scanner error."""
    from reliability_scanner.scanners import scan_efs_backup

    efs = _FakeEFS(
        [{"FileSystemId": "fs-1"}],
        {},
        errors={"fs-1": _err("ThrottlingException", "DescribeBackupPolicy")},
    )
    with pytest.raises(ClientError):
        scan_efs_backup("us-east-1", efs)


# --- S3 versioning: a real API failure must not vanish (L5) ------------------------------------


def test_s3_deleted_bucket_is_skipped_silently():
    """A bucket deleted between list_buckets and the versioning read is a benign race."""
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(["gone", "b2"], {"b2": "Enabled"}, errors={"gone": _err("NoSuchBucket")})
    assert scan_s3_versioning(s3) == []


def test_s3_access_denied_bucket_is_recorded_and_the_rest_still_judged():
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(
        ["denied", "b2", "b3"],
        {"b2": "Enabled", "b3": None},
        errors={"denied": _err("AccessDenied")},
    )
    with capture_refusals() as rec:
        findings = scan_s3_versioning(s3)
    assert len(findings) == 1 and findings[0].resource.ids == ["b3"]
    assert rec == {"s3:GetBucketVersioning": 1}


def test_s3_every_bucket_refused_records_all_and_finds_nothing():
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(["b1", "b2"], {}, errors={"b1": _err("AccessDenied"), "b2": _err("AccessDenied")})
    with capture_refusals() as rec:
        assert scan_s3_versioning(s3) == []
    assert rec == {"s3:GetBucketVersioning": 2}


def test_s3_throttling_propagates():
    """The undercount this fixes: a throttled bucket vanished from the check silently, and
    from every future run's count too, on the one check whose rubric justifies its ceiling
    with "buckets are also where data actually lives"."""
    from reliability_scanner.scanners import scan_s3_versioning

    s3 = _FakeS3(["b1"], {}, errors={"b1": _err("ThrottlingException")})
    with pytest.raises(ClientError):
        scan_s3_versioning(s3)


# --- DynamoDB PITR: the same blanket catch, closed in the same pass ----------------------------


def test_dynamodb_pitr_access_denied_table_is_recorded_and_the_rest_still_judged():
    from reliability_scanner.scanners import scan_dynamodb_pitr

    dynamo = _FakeDynamo(
        ["denied", "t2", "t3"],
        {"t2": "ENABLED", "t3": "DISABLED"},
        errors={"denied": _err("AccessDeniedException")},
    )
    with capture_refusals() as rec:
        findings = scan_dynamodb_pitr("us-east-1", dynamo)
    assert len(findings) == 1 and findings[0].resource.ids == ["t3"]
    assert rec == {"dynamodb:DescribeContinuousBackups": 1}


def test_dynamodb_pitr_every_table_refused_records_all_and_finds_nothing():
    from reliability_scanner.scanners import scan_dynamodb_pitr

    err = _err("AccessDeniedException")
    dynamo = _FakeDynamo(["t1", "t2"], {}, errors={"t1": err, "t2": err})
    with capture_refusals() as rec:
        assert scan_dynamodb_pitr("us-east-1", dynamo) == []
    assert rec == {"dynamodb:DescribeContinuousBackups": 2}


def test_dynamodb_pitr_missing_table_is_skipped():
    """A table deleted mid-scan is the same benign race as the S3 case."""
    from reliability_scanner.scanners import scan_dynamodb_pitr

    dynamo = _FakeDynamo(
        ["gone", "t2"], {"t2": "ENABLED"}, errors={"gone": _err("ResourceNotFoundException")}
    )
    assert scan_dynamodb_pitr("us-east-1", dynamo) == []


def test_dynamodb_pitr_throttling_propagates():
    from reliability_scanner.scanners import scan_dynamodb_pitr

    dynamo = _FakeDynamo(["t1"], {}, errors={"t1": _err("ThrottlingException")})
    with pytest.raises(ClientError):
        scan_dynamodb_pitr("us-east-1", dynamo)
