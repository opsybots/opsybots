# SPDX-License-Identifier: Apache-2.0
"""Semantic audit of a run headline against the findings it claims to summarize.

Root CLAUDE.md's hardest rule is that every count and dollar total in the output is computed
in Python precisely so it can be trusted. Nothing checked any of them. sunset-scanner shipped
a headline claiming "21 forced within 90 days" when 4 were, because the predicate counted
negative day values, and it was fixed for sunset alone in #293 (#297).

INDEPENDENCE IS THE POINT. A verifier that reuses the agent's own predicate cannot fail: run
the sunset bug through its own counting code and it agrees with itself. So every rule here is
derived from what the SENTENCE says, in English, and compared against the findings. "N forced
within 90 days" means 0 to 90 inclusive, because that is what the words mean, whatever the
composing expression happens to do.

Audit the NARRATIVE-FREE headline. Call the agent's `_compose_headline(..., narrative=None)`
and pass the result. Two reasons: the LLM narrative legitimately contains digits, so scanning
it would produce false positives on prose this module has no business judging; and the
mechanical half is exactly the half that is supposed to be trustworthy.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Sequence

from .schema import Evidence, Finding, Recommendation, Resource, Severity, SeverityCounts

_SEVERITY_LEVELS = ("critical", "high", "medium", "low", "info")

# "3 findings", "3 IAM findings", "3 end-of-support findings". The optional middle group is the
# agent's own noun, so a new agent's wording is covered without registering it. Hyphens are
# allowed inside it so "end-of-support" is one token.
_TOTAL = re.compile(r"\b(\d+)\s+(?:[A-Za-z][\w-]*\s+)?findings\b")

# "2 critical", "1 high". Anchored on the severity WORD, so "21 forced" and "90 days" cannot
# match it. Every level the headline names is checked, and every nonzero level must be named.
_SEVERITY = re.compile(rf"\b(\d+)\s+({'|'.join(_SEVERITY_LEVELS)})\b")

# "4 actionable". Seven of the nine agents state this, and it is a second, independent view of
# the same finding list, so a headline whose total and actionable disagree is caught even when
# each looks plausible alone.
_ACTIONABLE = re.compile(r"\b(\d+)\s+actionable\b")


@dataclass(frozen=True)
class Claim:
    """One agent-specific numeric assertion, and the value it should have.

    `expected` must be computed by the CALLER, from the findings, written against the meaning
    of the sentence rather than by calling back into the code that composed it. A Claim whose
    expected value comes from the composing expression proves only that the expression equals
    itself.
    """

    label: str
    pattern: str
    expected: int | float
    tolerance: float = 0.0


def _fmt(value: int | float) -> str:
    return f"{value:,.0f}" if isinstance(value, float) else str(value)


def audit_headline(
    headline: str,
    findings: Sequence[Finding],
    *,
    claims: Sequence[Claim] = (),
) -> list[str]:
    """Return one message per numeric claim the headline makes that the findings do not support.

    An empty list means every number in the headline that this module knows how to read was
    re-derived and agreed. It does NOT mean the headline is fully verified: a number no rule
    matches is invisible here, which is why agents pass their own `claims`.
    """
    problems: list[str] = []

    total = _TOTAL.search(headline)
    if total is not None and int(total.group(1)) != len(findings):
        problems.append(
            f"headline claims {total.group(1)} findings, but the run carries {len(findings)}"
        )

    counts = SeverityCounts.from_findings(list(findings))
    stated: dict[str, int] = {}
    for value, level in _SEVERITY.findall(headline):
        stated[level] = int(value)
    for level, value in stated.items():
        actual = getattr(counts, level)
        if value != actual:
            problems.append(f"headline claims {value} {level}, but the findings hold {actual}")
    # A level the headline omits must genuinely be zero, so a headline cannot quietly stop
    # mentioning its criticals and read as an all-clear.
    #
    # Only when the headline states a breakdown AT ALL. Not every agent does: drift-watcher's
    # headline counts resources that appeared and disappeared and names no severity, and
    # commitment-scanner's leads with dollars. Demanding a breakdown from them would be this
    # module inventing a claim they never made.
    if stated:
        for level in _SEVERITY_LEVELS:
            actual = getattr(counts, level)
            if actual and level not in stated:
                problems.append(f"headline omits {level}, but the findings hold {actual}")

    actionable = _ACTIONABLE.search(headline)
    if actionable is not None:
        expected = sum(1 for f in findings if f.severity != "info")
        if int(actionable.group(1)) != expected:
            problems.append(
                f"headline claims {actionable.group(1)} actionable, but {expected} findings "
                "are not info-severity"
            )

    for claim in claims:
        match = re.search(claim.pattern, headline)
        if match is None:
            # Only a problem when the claim should be there. A claim whose expected value is
            # zero is usually omitted by design ("0 past due" reads badly), so absence agrees.
            if claim.expected:
                problems.append(
                    f"headline states no {claim.label}, but {_fmt(claim.expected)} was expected"
                )
            continue
        found = float(match.group(1).replace(",", ""))
        if abs(found - float(claim.expected)) > claim.tolerance:
            problems.append(
                f"headline claims {match.group(1)} {claim.label}, "
                f"but the findings support {_fmt(claim.expected)}"
            )

    return problems


def sample_finding(
    *,
    finding_id: str = "f-1",
    severity: Severity = "high",
    ids: Sequence[str] = ("r-1",),
    total_count: int | None = None,
    impact_usd_monthly: float | None = None,
    action_type: str = "manual_review",
    tags: Sequence[str] = (),
    metadata: dict | None = None,
) -> Finding:
    """A minimal Finding for headline tests.

    Lives beside the auditor rather than in one agent's tests because all nine need the same
    thing, and nine hand-rolled copies is nine chances for a fixture to drift into agreeing
    with the bug it should catch. `total_count` is settable on purpose: a headline that counts
    `len(resource.ids)` reads the CAPPED list, and that is a defect this module exists to find.
    `action_type` likewise: an informational finding that carries a dollar figure must not reach
    a headline's money total, and #457 shipped because no fixture could express one.
    """
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="t",
        description="d",
        resource=Resource(
            type="aws:ec2:instance", ids=list(ids), region="us-east-1", total_count=total_count
        ),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(
            summary="s",
            confidence="high",
            action_type=action_type,
            estimated_impact_usd_monthly=impact_usd_monthly,
        ),
        tags=list(tags),
        metadata=metadata,
    )
