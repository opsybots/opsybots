# SPDX-License-Identifier: Apache-2.0
import boto3

from reliability_scanner import runner
from reliability_scanner.scanners._common import _candidate


def _fake_finding(fid):
    return _candidate(
        finding_id=fid,
        severity_str="medium",
        title="t",
        description="d",
        resource_type="aws:rds:db",
        resource_ids=["db-1"],
        region="us-east-1",
        evidence_query="q",
        evidence_raw=[],
        rec_summary="fix",
    )


def test_build_plan_registers_all_families(monkeypatch):
    # Stub every scanner to a no-op so _build_plan can be exercised without AWS.
    import reliability_scanner.scanners as sc

    for name in [
        "scan_rds_backups",
        "scan_dynamodb_pitr",
        "scan_efs_backup",
        "scan_ebs_snapshot_coverage",
        "scan_s3_versioning",
        "scan_rds_multi_az",
        "scan_elasticache_failover",
        "scan_asg_resilience",
        "scan_elb_single_az",
        "scan_sqs_dlq",
        "scan_lambda_dlq",
        "scan_rds_deletion_protection",
        "scan_elb_deletion_protection",
        "scan_dynamodb_deletion_protection",
        "scan_cfn_termination_protection",
    ]:
        monkeypatch.setattr(sc, name, lambda *a, **k: [], raising=True)

    session = boto3.Session(region_name="us-east-1")
    plan_use1 = runner._build_plan("us-east-1", session)
    plan_usw2 = runner._build_plan("us-west-2", session)

    families = {p.domain for p in plan_use1}
    assert families == {"backups", "availability", "fault_tolerance", "deletion_protection"}
    # S3 versioning is us-east-1 only
    names_use1 = {p.name for p in plan_use1}
    names_usw2 = {p.name for p in plan_usw2}
    assert "s3_versioning" in names_use1
    assert "s3_versioning" not in names_usw2
    assert len(plan_use1) == 15
    assert len(plan_usw2) == 14


def test_run_region_flows_findings_through_without_llm(monkeypatch):
    import reliability_scanner.scanners as sc

    monkeypatch.setattr(
        sc, "scan_rds_backups", lambda region, rds: [_fake_finding("rel-a")], raising=True
    )
    for name in [
        "scan_dynamodb_pitr",
        "scan_efs_backup",
        "scan_ebs_snapshot_coverage",
        "scan_s3_versioning",
        "scan_rds_multi_az",
        "scan_elasticache_failover",
        "scan_asg_resilience",
        "scan_elb_single_az",
        "scan_sqs_dlq",
        "scan_lambda_dlq",
        "scan_rds_deletion_protection",
        "scan_elb_deletion_protection",
        "scan_dynamodb_deletion_protection",
        "scan_cfn_termination_protection",
    ]:
        monkeypatch.setattr(sc, name, lambda *a, **k: [], raising=True)

    run, results = runner.run_region(
        "123456789012",
        "us-east-1",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
    )
    assert run.summary.findings_count == 1
    assert run.findings[0].finding_id == "rel-a"
    assert "domain:backups" in run.findings[0].tags
    assert run.run_status == "success"
