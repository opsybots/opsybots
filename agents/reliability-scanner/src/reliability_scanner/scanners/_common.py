# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from typing import Any

from botocore.exceptions import ClientError

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

# The three shapes AWS uses to say "you may not read this resource". S3 answers AccessDenied,
# most modern JSON services AccessDeniedException, EC2-family APIs UnauthorizedOperation.
_ACCESS_DENIED_CODES = frozenset({"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"})


def is_access_denied(err: ClientError) -> bool:
    """True when the caller is not permitted to read THIS resource.

    A scanner that enumerates a service account-wide and then calls a per-resource API will meet
    resources it may not read: an explicit Deny in a permissions boundary, a restrictive resource
    policy, or a permission this deployment's role predates. Callers skip those and keep
    scanning; any other ClientError (throttling, a genuine API failure) is re-raised so a real
    problem still surfaces as a scanner error. Losing the whole scanner to one denied resource is
    the false all-clear shape, since it reports zero findings for every OTHER resource too.

    Mirrors performance-scanner's `_common.is_access_denied`.
    """
    return err.response.get("Error", {}).get("Code", "") in _ACCESS_DENIED_CODES


# Substrings that mark a resource (by name) as production or regulated. The LLM does the
# real judgment; these only set a metadata signal that lets it bump context-sensitively.
_PROD_TOKENS = ("prod", "production", "prd", "live")
_REGULATED_TOKENS = (
    "hipaa",
    "phi",
    "pci",
    "hitrust",
    "compliance",
    "regulated",
    "patient",
    "clinical",
)
# Tag keys whose value marks an environment.
_ENV_TAG_KEYS = ("environment", "env", "stage", "tier")
_PROD_TAG_VALUES = ("prod", "production", "prd")


def _tag_value(tags: list[dict] | None, key: str) -> str | None:
    for t in tags or []:
        if str(t.get("Key", "")).lower() == key.lower():
            return t.get("Value")
    return None


def looks_prod(name: str | None, tags: list[dict] | None) -> bool:
    n = (name or "").lower()
    if any(tok in n for tok in _PROD_TOKENS):
        return True
    for k in _ENV_TAG_KEYS:
        v = (_tag_value(tags, k) or "").lower()
        if any(pv in v for pv in _PROD_TAG_VALUES):
            return True
    return False


def looks_regulated(name: str | None, tags: list[dict] | None) -> bool:
    n = (name or "").lower()
    if any(tok in n for tok in _REGULATED_TOKENS):
        return True
    for t in tags or []:
        v = f"{t.get('Key', '')} {t.get('Value', '')}".lower()
        if any(tok in v for tok in _REGULATED_TOKENS):
            return True
    return False


def signals_for(names: list[str | None], tags_by_name: dict[str, list[dict]] | None = None) -> dict:
    """Coarse group-level metadata signals for the LLM bump. True if ANY resource in the group looks prod/regulated."""
    tags_by_name = tags_by_name or {}
    prod = any(looks_prod(n, tags_by_name.get(n or "")) for n in names)
    reg = any(looks_regulated(n, tags_by_name.get(n or "")) for n in names)
    return {"prod_signal": prod, "compliance_signal": reg}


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
