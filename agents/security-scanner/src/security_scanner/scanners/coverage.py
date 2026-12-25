# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ._common import EXTERNAL_ACCESS_ANALYZER_TYPES, _candidate

# Service codes (ARN field 2) that carry real security posture. Value = human label.
SECURITY_RELEVANT_SERVICES: dict[str, str] = {
    "es": "OpenSearch/Elasticsearch domains",
    "aoss": "OpenSearch Serverless collections",
    "apigateway": "API Gateway APIs",
    "cloudfront": "CloudFront distributions",
    "redshift": "Redshift clusters",
    "elasticache": "ElastiCache clusters",
    "eks": "EKS clusters",
    "dynamodb": "DynamoDB tables",
    "kafka": "MSK clusters",
    "sagemaker": "SageMaker resources",
    "sns": "SNS topics",
    "sqs": "SQS queues",
    "secretsmanager": "Secrets Manager secrets",
    "elasticfilesystem": "EFS file systems",
    "ecr": "ECR repositories",
    "elasticloadbalancing": "Load balancers",
    "rds": "RDS databases",
    "lambda": "Lambda functions",
    "s3": "S3 buckets",
    "kms": "KMS keys",
    "ec2": "EC2/EBS/AMI resources",
}

# Service codes deep-inspected by a DEDICATED scanner (encryption/network/snapshot scanners).
# Covered unconditionally. `apigateway` (apigateway_tls_policy) and `elasticache`
# (elasticache_transit_encryption) joined on the same footing as `elasticloadbalancing`, whose
# only check is also its TLS policy. HTTP and WebSocket APIs share the `apigateway` code and are
# never read, because they are TLS 1.2 only and so cannot fail it.
DEDICATED_COVERED: frozenset[str] = frozenset(
    {
        "s3",
        "rds",
        "kms",
        "ec2",
        "ecr",
        "elasticloadbalancing",
        "apigateway",
        "elasticache",
    }
)
# Service codes whose ONLY inspection is scan_resource_policy_exposure, which reads IAM Access
# Analyzer findings and returns nothing when no analyzer is ACTIVE. So these are "covered" ONLY
# when an active analyzer exists; with AA off they are a genuine coverage gap (don't over-claim).
AA_DEPENDENT_COVERED: frozenset[str] = frozenset(
    {
        "sns",
        "sqs",
        "secretsmanager",
        "elasticfilesystem",
        "lambda",
    }
)


def _has_active_analyzer(accessanalyzer: Any) -> bool:
    """True when an EXTERNAL-access analyzer is active.

    AA_DEPENDENT_COVERED is claimed only on the strength of scan_resource_policy_exposure,
    which reads external-access findings, so an unused-access analyzer must not satisfy it.
    """
    try:
        return any(
            a.get("status") == "ACTIVE" and a.get("type") in EXTERNAL_ACCESS_ANALYZER_TYPES
            for page in accessanalyzer.get_paginator("list_analyzers").paginate()
            for a in page.get("analyzers", [])
        )
    except ClientError as e:
        # Can't confirm an analyzer, so be conservative and don't claim AA-dependent coverage.
        # The refusal is recorded; any other failure is a scanner error.
        if skip_if_refused(e, "access-analyzer:ListAnalyzers"):
            return False
        raise


def scan_coverage_gap(region: str, tagging: Any, accessanalyzer: Any) -> list[Finding]:
    present: dict[str, int] = {}
    try:
        for page in tagging.get_paginator("get_resources").paginate():
            for r in page.get("ResourceTagMappingList", []):
                parts = r.get("ResourceARN", "").split(":")
                if len(parts) < 3 or not parts[2]:
                    continue
                svc = parts[2]
                present[svc] = present.get(svc, 0) + 1
    except ClientError as e:
        if skip_if_refused(e, "tag:GetResources"):
            return []
        raise
    covered = DEDICATED_COVERED
    aa_active = _has_active_analyzer(accessanalyzer)
    if aa_active:
        covered = covered | AA_DEPENDENT_COVERED
    uncovered = {
        svc: n
        for svc, n in present.items()
        if svc in SECURITY_RELEVANT_SERVICES and svc not in covered
    }
    if not uncovered:
        return []
    # If AA is off and that is WHY some services are uncovered, say so. The fix is to enable
    # Access Analyzer (the access_analyzer_enabled scanner also flags this separately).
    aa_note = ""
    if not aa_active and any(svc in AA_DEPENDENT_COVERED for svc in uncovered):
        aa_note = (
            " Some of these (SNS/SQS/Secrets Manager/EFS/Lambda) are inspected via IAM Access "
            "Analyzer, which is not currently enabled; enabling it adds resource-policy exposure "
            "coverage for them."
        )
    listing = ", ".join(
        f"{SECURITY_RELEVANT_SERVICES[s]} ({n})" for s, n in sorted(uncovered.items())
    )
    return [
        _candidate(
            finding_id=f"coverage-gap-{region}",
            severity_str="info",
            title=f"{len(uncovered)} security-relevant service(s) in {region} are not yet deeply inspected",
            description=(
                f"These resource types are present in {region} and the scanner has no dedicated posture "
                f"check for them yet: {listing}. They are part of your attack surface; treat this as a "
                f"coverage note, not a confirmed issue.{aa_note}"
            ),
            resource_type="aws:coverage:gap",
            resource_ids=sorted(uncovered.keys()),
            region=region,
            evidence_query=(
                "resourcegroupstaggingapi.get_resources -> service codes not in DEDICATED_COVERED "
                "(+ AA_DEPENDENT_COVERED when an IAM Access Analyzer is active)"
            ),
            evidence_raw={"uncovered": uncovered, "access_analyzer_active": aa_active},
            rec_summary="No action required. Tracked internally as a roadmap for future scanner coverage.",
            confidence="medium",
            tags=["coverage", "info"],
        )
    ]
