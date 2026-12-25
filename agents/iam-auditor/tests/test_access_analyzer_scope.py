# SPDX-License-Identifier: Apache-2.0
def test_roll_up_counts_only_identity_types():
    from iam_auditor.scanners import scan_access_analyzer_findings, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.access_analyzer_findings = [
        {
            "id": "1",
            "status": "ACTIVE",
            "resourceType": "AWS::IAM::Role",
            "isPublic": False,
            "resource": "arn:aws:iam::111:role/r",
            "principal": {"AWS": "222"},
            "action": ["sts:AssumeRole"],
        },
        {
            "id": "2",
            "status": "ACTIVE",
            "resourceType": "AWS::KMS::Key",
            "isPublic": True,
            "resource": "arn:aws:kms::111:key/k",
            "principal": {"AWS": "*"},
            "action": ["kms:Decrypt"],
        },
        {
            "id": "3",
            "status": "ACTIVE",
            "resourceType": "AWS::SQS::Queue",
            "isPublic": True,
            "resource": "arn:aws:sqs::111:q",
            "principal": {"AWS": "*"},
            "action": ["sqs:SendMessage"],
        },
        {
            "id": "4",
            "status": "ACTIVE",
            "resourceType": "AWS::SecretsManager::Secret",
            "isPublic": False,
            "resource": "arn:aws:secretsmanager::111:secret/s",
            "principal": {"AWS": "222"},
            "action": ["x"],
        },
    ]
    findings = scan_access_analyzer_findings(ctx)
    assert len(findings) == 1
    f = findings[0]
    # Only the 2 identity findings (IAM role + KMS key) are counted; 1 of them is public.
    assert "2 active" in f.title and "1 public" in f.title.replace("(", "").replace(")", "")
    assert set(f.evidence.raw and [r["id"] for r in f.evidence.raw]) == {"1", "2"}


def test_no_identity_findings_returns_empty():
    from iam_auditor.scanners import scan_access_analyzer_findings, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.access_analyzer_findings = [
        {
            "id": "9",
            "status": "ACTIVE",
            "resourceType": "AWS::SQS::Queue",
            "isPublic": True,
            "resource": "arn:aws:sqs::111:q",
            "principal": {"AWS": "*"},
            "action": ["x"],
        },
    ]
    assert scan_access_analyzer_findings(ctx) == []


def test_an_analyzer_in_another_region_is_read():
    """Access Analyzer is REGIONAL and the client was built once against us-east-1, so an
    analyzer in eu-west-1 and every finding it raised were invisible, and "no analyzer in
    us-east-1" was indistinguishable from "no analyzer anywhere"."""
    from iam_auditor import scanners
    from iam_auditor.scanners import build_context

    from tests.test_prefetch_failfast import FakeAccessAnalyzer, FakeIam, FakeOrganizations

    eu_arn = "arn:aws:access-analyzer:eu-west-1:111111111111:analyzer/eu"
    eu = FakeAccessAnalyzer(
        analyzer_pages=[[{"arn": eu_arn, "status": "ACTIVE"}]],
        findings_by_arn={
            eu_arn: [
                {
                    "id": "f-eu",
                    "status": "ACTIVE",
                    "resourceType": "AWS::KMS::Key",
                    "isPublic": True,
                    "resource": "arn:aws:kms:eu-west-1:111111111111:key/abc",
                    "principal": {"AWS": "*"},
                    "action": ["kms:Decrypt"],
                }
            ]
        },
    )
    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer_by_region={"us-east-1": FakeAccessAnalyzer(), "eu-west-1": eu},
    )
    findings = scanners.scan_access_analyzer_findings(ctx)
    assert len(findings) == 1
    assert findings[0].evidence.raw[0]["id"] == "f-eu"
    assert findings[0].evidence.raw[0]["region"] == "eu-west-1"


def test_one_regions_failure_does_not_lose_another_regions_findings():
    """A denied region must cost that region only. Recording a prefetch error for a partial
    failure would make scan_access_analyzer_findings raise and discard the findings that DID
    come back, which is a worse outcome than the gap being fixed."""
    from botocore.exceptions import ClientError

    from iam_auditor import scanners
    from iam_auditor.scanners import build_context
    from opsybots_agents.refusals import capture_refusals

    from tests.test_prefetch_failfast import FakeAccessAnalyzer, FakeIam, FakeOrganizations

    us_arn = "arn:aws:access-analyzer:us-east-1:111111111111:analyzer/us"
    us = FakeAccessAnalyzer(
        analyzer_pages=[[{"arn": us_arn, "status": "ACTIVE"}]],
        findings_by_arn={
            us_arn: [
                {
                    "id": "f-us",
                    "status": "ACTIVE",
                    "resourceType": "AWS::IAM::Role",
                    "isPublic": False,
                    "resource": "arn:aws:iam::111111111111:role/example",
                    "principal": {"AWS": "222222222222"},
                    "action": ["sts:AssumeRole"],
                }
            ]
        },
    )

    class _DeniedRegion:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "ListAnalyzers")

    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer_by_region={"us-east-1": us, "eu-west-1": _DeniedRegion()},
    )
    assert "access_analyzer" not in ctx.prefetch_errors
    assert ctx.access_analyzer_failed_regions == ["eu-west-1"]
    with capture_refusals() as rec:
        findings = scanners.scan_access_analyzer_findings(ctx)
    assert findings[0].evidence.raw[0]["id"] == "f-us"
    assert rec == {"access-analyzer:ListAnalyzers": 1}


def test_every_region_refused_is_a_refusal_that_cannot_pass():
    """Total loss must keep failing loud: a security check reporting nothing because it could
    read nothing is the false all-clear this agent's prefetch contract exists to prevent. A
    refusal reads "not verified" and names the action; any other failure is a prefetch error
    (see test_refused_reads)."""
    import pytest
    from botocore.exceptions import ClientError

    from iam_auditor import scanners
    from iam_auditor.scanners import build_context
    from opsybots_agents.refusals import ScanRefused, capture_refusals

    from tests.test_prefetch_failfast import FakeIam, FakeOrganizations

    class _DeniedRegion:
        def get_paginator(self, name):
            raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "ListAnalyzers")

    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer_by_region={"us-east-1": _DeniedRegion(), "eu-west-1": _DeniedRegion()},
    )
    assert "access_analyzer" not in ctx.prefetch_errors
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scanners.scan_access_analyzer_findings(ctx)
    assert rec == {"access-analyzer:ListAnalyzers": 2}
