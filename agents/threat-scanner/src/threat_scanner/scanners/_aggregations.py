# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from opsybots_agents.schema import Severity

# Aggregation rows are per-unit roll-ups, not per-finding, so the realistic count is tens to
# low hundreds. This bound exists so a paginator that never terminates cannot hang a region
# run; it is not a sampling decision. If it ever binds, the reconciliation check in
# vulnerabilities.py notices the shortfall and discloses it.
AGG_PAGE_CAP = 50

_TIERS: tuple[tuple[str, Severity], ...] = (
    ("critical", "critical"),
    ("high", "high"),
    ("medium", "medium"),
    ("low", "low"),
)


def severity_from_counts(counts: dict | None) -> Severity:
    """Highest severity tier with a positive count.

    Inspector omits empty tiers rather than reporting them as zero, and exposes no 'info'
    tier in an aggregation, so a row with nothing positive falls through to 'info'.
    """
    c = counts or {}
    for key, sev in _TIERS:
        if (c.get(key) or 0) > 0:
            return sev
    return "info"


# A unit draft sits one band below the unit's worst native tier. The two are different questions
# and only the first is Inspector's: `severity_from_counts` answers "what is the worst thing in
# here", which is the honest label for a roll-up formed BY severity, while a per-unit finding is
# asserting how urgent this repository or instance is. Since #290 this lens reads aggregations and
# never sees a per-CVE severity, so a unit severity is entirely ours, and taking the maximum made
# one critical CVE on an instance carrying nine hundred findings identical to nine hundred
# criticals. It also left the contextual adjustment nowhere to go, since nothing outranks critical
# (#378).
#
# `critical` is never a draft outcome here. It is reached either by the review judging it so from
# context, or by a deterministic prod/PHI bump where the agent declares one (`SIGNAL_BUMPS` in
# output_contract.py). Both routes need context, which is the point: critical means this account
# is in danger now, and arithmetic over CVE counts cannot know that.
_UNIT_DRAFT_SHIFT: dict[Severity, Severity] = {"critical": "high", "high": "medium"}


def unit_draft_severity(counts: dict | None) -> Severity:
    """The draft severity for ONE remediation unit, one band below its worst native tier."""
    native = severity_from_counts(counts)
    return _UNIT_DRAFT_SHIFT.get(native, native)


def sum_counts(rows: list[dict]) -> dict[str, int]:
    """Per-tier totals across aggregation rows, plus Inspector's own 'all' total per row.

    Every tier is present, defaulting to 0. 'all' is summed separately from the four tracked
    tiers because Inspector's severityCounts payload folds in severities with no tier of their
    own (INFORMATIONAL, UNTRIAGED), so 'all' can exceed critical+high+medium+low. The
    reconciliation check in vulnerabilities.py compares 'all' for exactly this reason: a
    shortfall hiding entirely in an untracked severity is invisible to a tier-only comparison.
    """
    total = {key: 0 for key, _ in _TIERS}
    total["all"] = 0
    for row in rows:
        counts = row.get("severityCounts") or {}
        for key, _ in _TIERS:
            total[key] += counts.get(key) or 0
        total["all"] += counts.get("all") or 0
    return total


def fetch_aggregation(inspector, agg_type: str) -> list[dict]:
    """Every aggregation row of one type, unwrapped from its per-type envelope.

    Each element of `responses` is a dict with exactly one key naming the aggregation shape,
    and that key does not always match the requested type (AWS_ECR_CONTAINER comes back under
    aggregationType AWS_CONTAINER), so unwrap by taking the sole value instead of naming keys.
    """
    rows: list[dict] = []
    token: str | None = None
    for _ in range(AGG_PAGE_CAP):
        kwargs: dict[str, Any] = {"aggregationType": agg_type, "maxResults": 100}
        if token:
            kwargs["nextToken"] = token
        resp = inspector.list_finding_aggregations(**kwargs)
        for item in resp.get("responses", []):
            rows.extend(item.values())
        token = resp.get("nextToken")
        if not token:
            break
    return rows
