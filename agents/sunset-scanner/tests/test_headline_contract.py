# SPDX-License-Identifier: Apache-2.0
"""sunset-scanner's headline must be supported by its own findings (#297).

This is the agent the invariant was written for. Its headline claimed "21 forced within 90
days" when 4 were, because the predicate counted negative day values as being within 90.
#293 fixed the predicate; nothing stopped it coming back, and nothing checked the other eight
agents for the same shape.

The headline is composed with narrative=None so the audit sees only the mechanical half, which
is the half root CLAUDE.md promises is trustworthy.
"""

from opsybots_agents.headline_audit import Claim, audit_headline, sample_finding

from sunset_scanner.runner import _compose_headline

REGION = "us-east-1"


def _eos(finding_id, severity, *, forced=False, days_until=None, suppressed=False):
    metadata = {"forced": forced}
    if days_until is not None:
        metadata["days_until"] = days_until
    if suppressed:
        metadata["suppressed"] = True
    return sample_finding(finding_id=finding_id, severity=severity, metadata=metadata)


def _claims(findings):
    """The two urgency claims, re-derived from what the SENTENCE says.

    Written against the English rather than by calling the runner's helpers. "forced within 90
    days" is 0 to 90 inclusive: a deprecation 337 days past due is not within the next 90, and
    reading it as one is exactly the defect. "already past due" is strictly negative.
    """

    def days(f):
        md = f.metadata or {}
        if md.get("suppressed") is True or not md.get("forced"):
            return None
        d = md.get("days_until")
        return d if isinstance(d, int) else None

    vals = [d for d in (days(f) for f in findings) if d is not None]
    return [
        Claim(
            label="forced within 90 days",
            pattern=r"(\d+) forced within 90 days",
            expected=sum(1 for d in vals if 0 <= d <= 90),
        ),
        Claim(
            label="already past due",
            pattern=r"(\d+) already past due",
            expected=sum(1 for d in vals if d < 0),
        ),
    ]


def _audit(findings):
    headline = _compose_headline(findings, REGION, None)
    return audit_headline(headline, findings, claims=_claims(findings)), headline


def test_headline_is_supported_on_a_mixed_run():
    findings = [
        _eos("a", "critical", forced=True, days_until=10),
        _eos("b", "high", forced=True, days_until=45),
        _eos("c", "medium", forced=False, days_until=5),
        _eos("d", "info"),
    ]

    problems, _ = _audit(findings)

    assert problems == []


def test_a_long_past_due_deprecation_is_not_counted_as_forced_within_90_days():
    """The exact #293 shape. nodejs18.x on a live account read days_until -337, and the
    old predicate counted every negative value as being within the next 90 days, so a headline
    said 21 when 4 were true."""
    findings = [
        _eos("past-1", "critical", forced=True, days_until=-337),
        _eos("past-2", "critical", forced=True, days_until=-12),
        _eos("soon", "high", forced=True, days_until=30),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "1 forced within 90 days" in headline
    assert "2 already past due" in headline


def test_a_deprecation_exactly_at_the_boundary_counts():
    """0 and 90 are both inside "within 90 days". An off-by-one at either end is a wrong
    number in customer-facing output."""
    findings = [
        _eos("today", "critical", forced=True, days_until=0),
        _eos("ninety", "high", forced=True, days_until=90),
        _eos("ninety-one", "medium", forced=True, days_until=91),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "2 forced within 90 days" in headline


def test_suppressed_findings_do_not_inflate_the_urgency_counts():
    findings = [
        _eos("live", "high", forced=True, days_until=10),
        _eos("hidden", "critical", forced=True, days_until=10, suppressed=True),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "1 forced within 90 days" in headline


def test_a_run_with_no_forced_actions_states_none():
    findings = [_eos("a", "low", forced=False, days_until=400)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "0 forced within 90 days" in headline


def test_empty_run_headline_makes_no_claims():
    problems, headline = _audit([])

    assert problems == []
    assert headline == f"No end-of-support findings in {REGION}"
