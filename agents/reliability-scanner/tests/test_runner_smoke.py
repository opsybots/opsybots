# SPDX-License-Identifier: Apache-2.0
import boto3

from reliability_scanner import runner


def test_empty_plan_produces_clean_run(monkeypatch):
    # Stub all scanners to return no findings; validates no-findings headline flow.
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

    run, results = runner.run_region(
        "123456789012",
        "us-east-1",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
    )
    assert run.run_status == "success"
    assert run.summary.findings_count == 0
    assert len(results) == 15  # All 15 scanners run on us-east-1
    assert run.agent_id == "reliability-scanner"
    assert "No reliability findings in us-east-1" in run.summary.headline


def test_headline_has_em_dash_delimiter_when_findings_present(monkeypatch):
    from reliability_scanner.scanners._common import _candidate

    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda region, session: [
            runner.PlannedScan(
                "fake",
                "backups",
                lambda: [
                    _candidate(
                        finding_id="rel-x-us-east-1",
                        severity_str="high",
                        title="t",
                        description="d",
                        resource_type="aws:rds:db",
                        resource_ids=["db-1"],
                        region="us-east-1",
                        evidence_query="q",
                        evidence_raw=[],
                        rec_summary="fix it",
                    )
                ],
            )
        ],
    )
    run, _ = runner.run_region(
        "123456789012", "us-east-1", use_llm=False, session=boto3.Session(region_name="us-east-1")
    )
    assert " — " in run.summary.headline  # dashboard splitHeadline contract
    # run_scan (opsybots_agents.scanning) also stamps a check:<name> tag now, ahead of domain:.
    assert run.findings[0].tags == ["check:fake", "domain:backups"]
