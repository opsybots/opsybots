# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import timezone
from typing import Any


from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

from ..severity import looks_phi_adjacent

UTC = timezone.utc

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
    rec_warning: str | None = None,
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
            warning=rec_warning,
            estimated_impact_usd_monthly=None,
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )


def _tags_or_name_phi(tags: list[dict] | None, *extra: str) -> bool:
    """True when a name, description or tag (key or value) looks PHI-adjacent."""
    vals = list(extra)
    for t in tags or []:
        vals.append(t.get("Value", ""))
        vals.append(t.get("Key", ""))
    return any(looks_phi_adjacent(v) for v in vals)
