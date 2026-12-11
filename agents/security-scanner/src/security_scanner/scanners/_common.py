# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from datetime import timezone
from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

UTC = timezone.utc

# The three shapes AWS uses to say "you may not read this resource". S3 answers AccessDenied,
# most modern JSON services AccessDeniedException, EC2-family APIs UnauthorizedOperation.
# Mirrors performance-scanner's copy of the same set.
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"})


def is_access_denied(err: ClientError) -> bool:
    """True when the caller is not permitted to read THIS resource.

    A scanner that enumerates a service account-wide and then calls a per-resource API will
    meet resources it may not read. Callers skip those and keep scanning; any other ClientError
    (throttling, a genuine API failure) is re-raised so a real problem surfaces as a scanner
    error and the run degrades to `partial`.

    Swallowing every ClientError instead is the false all-clear shape, and it matters more in
    this agent than most: a security scanner that silently drops throttled resources reports a
    clean posture for an account it did not finish reading (#298).
    """
    return err.response.get("Error", {}).get("Code", "") in _ACCESS_DENIED_CODES


# list_analyzers returns six types: ACCOUNT, ORGANIZATION, ACCOUNT_UNUSED_ACCESS,
# ORGANIZATION_UNUSED_ACCESS, ACCOUNT_INTERNAL_ACCESS, ORGANIZATION_INTERNAL_ACCESS. Only the
# first two perform EXTERNAL-access analysis, and the finding shapes are disjoint
# (ExternalAccess against UnusedIAMRole, UnusedPermission, InternalAccess and friends), so an
# unused-access analyzer satisfying "Access Analyzer is enabled" claims external-access
# coverage that does not exist. ListFindings is also unsupported for those types, which is what
# made the shared try/except in scan_resource_policy_exposure discard real findings.
EXTERNAL_ACCESS_ANALYZER_TYPES = frozenset({"ACCOUNT", "ORGANIZATION"})

# Sensitive ports for "0.0.0.0/0 + sensitive port" findings.
SENSITIVE_PORTS = {
    22: "SSH",
    3389: "RDP",
    3306: "MySQL",
    5432: "PostgreSQL",
    1433: "MSSQL",
    1521: "Oracle",
    27017: "MongoDB",
    6379: "Redis",
    11211: "Memcached",
    9200: "Elasticsearch",
    5984: "CouchDB",
    9092: "Kafka",
    2049: "NFS",
    445: "SMB",
}


def _candidate(
    *,
    finding_id: str,
    severity_str: Severity,
    title: str,
    description: str,
    resource_type: str,
    resource_ids: list[str],
    region: str | None,
    evidence_query: str,
    evidence_raw: Any,
    rec_summary: str,
    confidence: str = "high",
    action_type: str = "manual_review",
    tags: list[str] | None = None,
    metadata: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity_str,
        title=title,
        description=description,
        resource=Resource.capped(type=resource_type, ids=resource_ids, region=region),
        evidence=Evidence(query=evidence_query, raw=evidence_raw),
        recommendation=Recommendation(
            summary=rec_summary,
            estimated_impact_usd_monthly=None,
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )
