# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
from typing import Any

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity
from opsybots_agents.severity import SEVERITY_CEILING_KEY

from ..severity import base_severity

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

# Appended wherever the recommendation means stopping or replacing an EC2 instance.
EC2_STOP_WARNING = (
    "Stopping an instance clears its instance store volumes and releases its public IP address, "
    "unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may "
    "terminate it when it stops and launch a replacement."
)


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


def stable_id(prefix: str, *parts: str) -> str:
    """The prefix and a hash of the parts: the same on every run, and it shows none of them."""
    return f"{prefix}-{hashlib.sha256('|'.join(parts).encode()).hexdigest()[:10]}"


def own_deadline(days_until: int | None) -> dict:
    """How a deadline on OpsyBots' own resources is graded, as `_candidate` arguments.

    A release moves them, so until AWS's date there is nothing for the customer to do. After it, an
    install that is behind is a real problem, graded like any other and fixed by an update.
    """
    if days_until is not None and days_until <= 0:
        return {
            "severity_str": base_severity(days_until, True),
            "rec_summary": "Update OpsyBots to its latest release.",
            "metadata": {"forced": True, "days_until": days_until},
        }
    return {
        "severity_str": "info",
        "rec_summary": "No change needed beyond keeping OpsyBots up to date.",
        "action_type": "informational",
        # Not `forced`: that counts a finding among the headline's actions with a deadline.
        "metadata": {"forced": False, "days_until": days_until, SEVERITY_CEILING_KEY: "info"},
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
