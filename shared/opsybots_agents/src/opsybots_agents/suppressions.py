# SPDX-License-Identifier: Apache-2.0
"""Suppressions: ack/drop/partial, parameterized by agent_id."""

from __future__ import annotations

import logging
from datetime import date, datetime, timedelta, timezone
from typing import Literal

import boto3
from botocore.exceptions import ClientError
from pydantic import BaseModel, ConfigDict, Field

from .schema import Evidence, Finding, Recommendation, Resource

log = logging.getLogger(__name__)

# `metadata` key: what each listed resource saves, in dollars a month and always positive. Set on a
# finding whose resources save different amounts, so that accepting one takes off exactly its own.
SAVINGS_BY_ID_KEY = "savings_by_id"


def s3_key_for(agent_id: str) -> str:
    return f"_config/{agent_id}/suppressions.json"


def suppression_notice_finding_id(agent_id: str) -> str:
    return f"{agent_id}-suppressions-active"


class Suppression(BaseModel):
    model_config = ConfigDict(extra="forbid")

    finding_id: str
    mode: Literal["ack", "drop"] = "ack"
    resource_ids: list[str] | None = None
    reason: str
    added_by: str
    added_at: str
    expires_at: str | None = None


class SuppressionFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    version: int = 1
    updated_at: str | None = None
    suppressions: list[Suppression] = Field(default_factory=list)


def _today() -> date:
    return datetime.now(timezone.utc).date()


def _is_active(s: Suppression, today: date) -> bool:
    if s.expires_at is None:
        return True
    try:
        return date.fromisoformat(s.expires_at) >= today
    except ValueError:
        return True


def load(bucket: str, agent_id: str, s3=None) -> SuppressionFile:
    s3 = s3 or boto3.client("s3")
    key = s3_key_for(agent_id)
    try:
        obj = s3.get_object(Bucket=bucket, Key=key)
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code")
        # A genuinely absent suppressions file is the normal case and means "nothing
        # suppressed". AccessDenied is NOT that: it used to be swallowed here, which made a
        # real permissions problem indistinguishable from an absent file (#200). Every agent
        # role now holds s3:ListBucket, so S3 answers 404 rather than 403 for a missing key,
        # and a 403 that still reaches us is a genuine problem worth surfacing. The runners
        # wrap this call, so it degrades to a named "suppressions" error and a partial run
        # with findings still written unsuppressed.
        if code in {"NoSuchKey", "404"}:
            return SuppressionFile()
        raise
    body = obj["Body"].read()
    try:
        return SuppressionFile.model_validate_json(body)
    except Exception as e:
        log.warning("suppressions file at s3://%s/%s is malformed (%s); ignoring", bucket, key, e)
        return SuppressionFile()


def save(bucket: str, agent_id: str, doc: SuppressionFile, s3=None) -> None:
    s3 = s3 or boto3.client("s3")
    doc.updated_at = datetime.now(timezone.utc).isoformat()
    s3.put_object(
        Bucket=bucket,
        Key=s3_key_for(agent_id),
        Body=doc.model_dump_json(indent=2).encode("utf-8"),
        ContentType="application/json",
    )


def _impact_left(f: Finding, removed: list[str], share_left: float) -> tuple[float, str]:
    """The $/mo of a finding once `removed` are accepted, and how it was worked out.

    Subtracted from the total, never summed over what is still listed: a finding over more resources
    than it can list has an amount only for the listed ones, and the total covers them all.
    """
    impact = f.recommendation.estimated_impact_usd_monthly or 0.0
    savings = (f.metadata or {}).get(SAVINGS_BY_ID_KEY) or {}
    if savings and all(i in savings for i in removed):
        # A saving is a negative impact. Rounding must not leave a cost behind.
        left = min(impact + sum(savings[i] for i in set(removed)), 0.0)
        return round(left, 2), "per_resource"
    return round(impact * share_left, 2), "linear"


def apply(
    findings: list[Finding],
    doc: SuppressionFile,
    *,
    rescale_impact: bool = False,
) -> tuple[list[Finding], list[Suppression], list[Suppression], list[dict]]:
    """Apply suppressions to a finding list.

    Returns: (final_findings, active_applied, expired, partial_summaries)

    A partial suppression that covers every id a finding lists accepts the whole finding only when
    the finding lists everything it found. `Resource.capped` stores at most RESOURCE_ID_CAP ids, and
    nobody has accepted the rest, so such a finding keeps its severity with an empty id list and its
    full total_count. Only a whole-finding entry covers resources that are not listed.

    rescale_impact: when True (Cost Watchdog, Commitment Scanner), a partial suppression also takes the
    accepted resources out of estimated_impact_usd_monthly. A finding with an amount for each of them
    (SAVINGS_BY_ID_KEY) loses exactly those. Any other is scaled by remaining/original resource count,
    over every resource found and not only the listed ones, because the impact covers them all.
    Default False (the other agents' findings have no $/mo).
    """
    today = _today()
    expired: list[Suppression] = []
    by_id: dict[str, list[Suppression]] = {}
    for s in doc.suppressions:
        if not _is_active(s, today):
            expired.append(s)
            continue
        by_id.setdefault(s.finding_id, []).append(s)

    final: list[Finding] = []
    applied: list[Suppression] = []
    partial_summaries: list[dict] = []

    for f in findings:
        matches = by_id.get(f.finding_id, [])
        if not matches:
            final.append(f)
            continue

        partial_match = next((m for m in matches if m.resource_ids), None)
        whole_match = next((m for m in matches if not m.resource_ids), None)

        if partial_match and not whole_match:
            suppressed_ids = set(partial_match.resource_ids or [])
            original_ids = list(f.resource.ids)
            remaining = [i for i in original_ids if i not in suppressed_ids]
            removed = [i for i in original_ids if i in suppressed_ids]
            unlisted = f.resource.unlisted_count
            original_count = len(original_ids) + unlisted
            remaining_count = len(remaining) + unlisted
            if not remaining_count:
                whole_match = partial_match  # all resources filtered → degrade to whole-finding
            else:
                meta = dict(f.metadata or {})
                meta["partially_suppressed"] = True
                meta["suppression"] = {
                    "removed_resource_ids": removed,
                    "reason": partial_match.reason,
                    "added_by": partial_match.added_by,
                    "expires_at": partial_match.expires_at,
                    "original_resource_count": original_count,
                }
                rec_update: dict = {"confidence": "low"}
                if rescale_impact:
                    impact = f.recommendation.estimated_impact_usd_monthly
                    if impact is not None:
                        left, how = _impact_left(f, removed, remaining_count / original_count)
                        rec_update["estimated_impact_usd_monthly"] = left
                        meta["suppression"]["original_impact_usd_monthly"] = impact
                        meta["suppression"]["impact_rescaling"] = how
                final.append(
                    f.model_copy(
                        update={
                            "resource": f.resource.model_copy(update={"ids": remaining}),
                            "recommendation": f.recommendation.model_copy(update=rec_update),
                            "metadata": meta,
                        }
                    )
                )
                applied.append(partial_match)
                partial_summaries.append(
                    {
                        "finding_id": f.finding_id,
                        "removed_count": len(removed),
                        "remaining_count": remaining_count,
                    }
                )
                continue

        if whole_match:
            applied.append(whole_match)
            if whole_match.mode == "drop":
                continue
            meta = dict(f.metadata or {})
            meta["suppressed"] = True
            meta["suppression"] = {
                "mode": "ack",
                "reason": whole_match.reason,
                "added_by": whole_match.added_by,
                "added_at": whole_match.added_at,
                "expires_at": whole_match.expires_at,
                "original_severity": f.severity,
            }
            final.append(f.model_copy(update={"severity": "info", "metadata": meta}))

    return final, applied, expired, partial_summaries


def build_notice_finding(
    agent_id: str,
    bucket: str,
    applied: list[Suppression],
    expired: list[Suppression],
    partial_summaries: list[dict],
) -> Finding | None:
    if not applied and not expired:
        return None

    today = _today()
    expiring_soon = [
        s
        for s in applied
        if s.expires_at and (date.fromisoformat(s.expires_at) - today) <= timedelta(days=14)
    ]

    parts: list[str] = []
    if applied:
        parts.append(f"{len(applied)} active suppression(s) applied this run")
    if expiring_soon:
        parts.append(f"{len(expiring_soon)} expire within 14 days")
    if expired:
        parts.append(
            f"{len(expired)} already-expired entries (no longer filtering — remove from suppressions.json)"
        )
    title = "Suppressions: " + "; ".join(parts)

    rec_summary = (
        "Review expiring suppressions before they auto-resurface in the report. "
        f"Remove fully-expired entries from `_config/{agent_id}/suppressions.json`."
    )
    return Finding(
        finding_id=suppression_notice_finding_id(agent_id),
        severity="info",
        title=title,
        description=(
            f"This run filtered {len(applied)} finding(s) per the suppressions file at "
            f"`s3://{bucket}/_config/{agent_id}/suppressions.json`. "
            "ack-mode suppressions remain in the JSON record (downgraded to info) but are excluded from "
            "the headline counts. drop-mode suppressions are omitted entirely."
        ),
        resource=Resource(
            type="aws:meta:suppression",
            ids=[s.finding_id for s in applied] or ["(none)"],
            region=None,
        ),
        evidence=Evidence(
            query="suppressions.apply(...)",
            raw={
                "applied": [s.model_dump() for s in applied],
                "expired": [s.model_dump() for s in expired],
                "partial_details": partial_summaries,
            },
        ),
        recommendation=Recommendation(
            summary=rec_summary,
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="informational",
        ),
        tags=["info", "suppressions", "config"],
        metadata=None,
    )
