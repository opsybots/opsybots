# SPDX-License-Identifier: Apache-2.0
import boto3
from opsybots_agents.scanning import PlannedScan, run_scan
from security_scanner.runner import _build_plan


_ACCOUNT = "111122223333"


def _session():
    return boto3.Session(region_name="us-east-1")


# The full set, spelled out rather than counted. #359 removed a daily tier that ran the first ten
# of these and skipped the rest; the account it ran against then read as clean for six days a week
# because everything it actually had to report lived in the seven that were skipped. A count
# assertion would pass while a scan silently swapped tiers, so name them.
ALL_SCANS = {
    "cloudtrail_posture",
    "guardduty_enabled",
    "guardduty_feature_coverage",
    "vpc_flow_logs_coverage",
    "config_recorder_status",
    "access_analyzer_enabled",
    "sg_internet_exposure",
    "public_ebs_snapshots",
    "public_rds_snapshots",
    "public_amis",
    "resource_policy_exposure",
    "ec2_imdsv1",
    "rds_security_posture",
    "kms_no_rotation",
    "ecr_posture",
    "elb_tls_policies",
    "apigateway_tls_policy",
    "elasticache_transit_encryption",
    "coverage_gap",
}


def test_every_scan_runs_on_every_invocation():
    """There is ONE plan. Nothing filters it, and nothing may start to."""
    assert {s.name for s in _build_plan("us-west-2", _session(), _ACCOUNT)} == ALL_SCANS


def test_s3_posture_is_the_only_region_conditional_scan():
    east = {s.name for s in _build_plan("us-east-1", _session(), _ACCOUNT)}
    west = {s.name for s in _build_plan("us-west-2", _session(), _ACCOUNT)}
    assert east == ALL_SCANS | {"s3_posture"}  # S3 listing is account-global, so us-east-1 only
    assert east - west == {"s3_posture"}


def test_build_plan_takes_no_mode_argument():
    """Guards the reintroduction shape: a `mode` parameter is how the tier split came back into
    scope last time. If a future change needs one, it must also fix the dashboard's
    latestRunPerRegion, which is mode-blind and picks whichever run is newest."""
    import inspect

    assert list(inspect.signature(_build_plan).parameters) == ["region", "session", "account_id"]


def test_every_scanner_declares_a_valid_domain():
    valid = {"detection", "network", "encryption", "data_exposure", "coverage"}
    for s in _build_plan("us-east-1", _session(), _ACCOUNT):
        assert s.domain in valid, s.name


def test_run_scan_tags_findings_with_domain():
    from opsybots_agents.schema import Finding, Resource, Evidence, Recommendation

    f = Finding(
        finding_id="x",
        severity="low",
        title="t",
        description="d",
        resource=Resource(type="aws:x:y", ids=["a"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["existing"],
    )
    res = run_scan(PlannedScan("x", "network", lambda: [f]))
    assert "domain:network" in res.findings[0].tags
    assert "existing" in res.findings[0].tags
