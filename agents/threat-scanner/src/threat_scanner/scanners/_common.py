# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
from collections import Counter
from datetime import timezone
from typing import Any, Iterable

from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

UTC = timezone.utc

# Every `*-minor-*` roll-up holds medium and low only, by construction: anything higher is
# emitted as its own finding. Naming the tiers once keeps the three roll-ups' evidence one
# shape, which is what makes them comparable across a corpus.
MINOR_TIERS: tuple[str, ...] = ("medium", "low")


def tier_mix(sevs: Iterable[str]) -> dict[str, int]:
    """Count each minor tier, zeros included.

    A roll-up grades on whether its bucket holds a medium, and no run stores a draft severity,
    so `evidence.raw` is the only record of that input. Without it, one grouped finding
    dropping medium to low flips the grade while the bucket's total stays put, and the stored
    run reads as byte-identical when the deciding value actually moved (#390).
    """
    counted = Counter(sevs)
    return {tier: counted.get(tier, 0) for tier in MINOR_TIERS}


_GUARDDUTY_CRITICAL = 9.0
_GUARDDUTY_HIGH = 7.0
_GUARDDUTY_MEDIUM = 4.0

_INSPECTOR_MAP: dict[str, Severity] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFORMATIONAL": "info",
    "UNTRIAGED": "info",
}

_SECURITYHUB_MAP: dict[str, Severity] = {
    "CRITICAL": "critical",
    "HIGH": "high",
    "MEDIUM": "medium",
    "LOW": "low",
    "INFORMATIONAL": "info",
}


def guardduty_severity(score: float) -> Severity:
    """GuardDuty 0-10 float -> our Severity. GuardDuty has no 'info' tier; floor at low."""
    if score >= _GUARDDUTY_CRITICAL:
        return "critical"
    if score >= _GUARDDUTY_HIGH:
        return "high"
    if score >= _GUARDDUTY_MEDIUM:
        return "medium"
    return "low"


def inspector_severity(label: str) -> Severity:
    return _INSPECTOR_MAP.get((label or "").upper(), "info")


def securityhub_severity(label: str) -> Severity:
    return _SECURITYHUB_MAP.get((label or "").upper(), "info")


def stable_id(prefix: str, *parts: str) -> str:
    """Deterministic short id from the parts, so a recurring finding keeps a stable id for suppression."""
    digest = hashlib.sha1("|".join(parts).encode("utf-8")).hexdigest()[:10]
    return f"{prefix}-{digest}"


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
