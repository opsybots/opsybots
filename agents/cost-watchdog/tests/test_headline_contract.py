# SPDX-License-Identifier: Apache-2.0
"""cost-watchdog's headline must be supported by its own findings (#297).

This agent's headline carries a DOLLAR total, which root CLAUDE.md singles out as the thing
the LLM must never emit precisely because it has to be trustworthy. It is the figure the
dashboard's cost-pillar rollup parses back out, so a wrong one propagates.

Independence has a limit here worth stating rather than implying: "identified waste" is a sum
over the same field the composing code sums, so this cannot catch a wrong DEFINITION of waste
the way the sunset tests catch a wrong day window. What it does catch is the arithmetic and
the exclusions, which is where the shipped defects in this product have actually been: a
suppressed finding leaking back into the total, a positive impact netting against a negative,
a rounding change.

Composed with narrative=None so the audit sees only the mechanical half.
"""

from opsybots_agents.headline_audit import Claim, audit_headline, sample_finding

from cost_watchdog.runner import _compose_headline

REGION = "us-east-1"


def _f(finding_id, severity, impact=None, suppressed=False, action_type="manual_review"):
    return sample_finding(
        finding_id=finding_id,
        severity=severity,
        impact_usd_monthly=impact,
        action_type=action_type,
        metadata={"suppressed": True} if suppressed else None,
    )


def _claims(findings):
    """ "$X/mo identified waste" is the monthly spend the run says could be recovered.

    Waste is carried as a NEGATIVE impact (money coming off the bill), suppressed findings are
    not part of what the customer is being shown, and a positive impact is a cost increase
    rather than waste, so none of the three belongs in this sum.

    Nor does an INFORMATIONAL finding. #457: `cw-cross-region-drift` booked the total spend of
    every unscanned region as recoverable waste, which put a customer's production bill in the
    savings figure and had the LLM recommend deleting it. The exclusion is expressed here rather
    than only at the scanner because the defect class is "a finding that says it is
    informational and carries a dollar figure anyway", not one finding.
    """
    waste = sum(
        -(f.recommendation.estimated_impact_usd_monthly or 0)
        for f in findings
        if (f.recommendation.estimated_impact_usd_monthly or 0) < 0
        and f.recommendation.action_type != "informational"
        and not (f.metadata and f.metadata.get("suppressed") is True)
    )
    return [
        Claim(
            label="/mo identified waste",
            pattern=r"\$([\d,]+)/mo identified waste",
            expected=waste,
            tolerance=1.0,
        )
    ]


def _audit(findings):
    headline = _compose_headline(findings, REGION, None)
    return audit_headline(headline, findings, claims=_claims(findings)), headline


def test_headline_totals_the_waste_it_found():
    findings = [_f("a", "high", impact=-1200.0), _f("b", "medium", impact=-34.4)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$1,234/mo identified waste" in headline


def test_a_suppressed_finding_is_not_counted_in_the_dollar_total():
    """A suppression is the customer saying "I know, leave it". Billing them for it in the
    headline makes the number they see disagree with the list underneath it."""
    findings = [
        _f("live", "high", impact=-100.0),
        _f("hidden", "high", impact=-9000.0, suppressed=True),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$100/mo identified waste" in headline


def test_a_positive_impact_does_not_net_against_the_waste():
    """Only negative impacts are waste. A finding that would INCREASE spend must not quietly
    shrink the recoverable figure."""
    findings = [_f("waste", "high", impact=-500.0), _f("increase", "low", impact=250.0)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$500/mo identified waste" in headline


def test_findings_with_no_dollar_impact_are_counted_but_add_nothing():
    findings = [_f("a", "high", impact=-40.0), _f("b", "info", impact=None)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "2 findings" in headline
    assert "$40/mo identified waste" in headline


def test_empty_run_headline_makes_no_claims():
    problems, headline = _audit([])

    assert problems == []
    assert headline == f"No cost-waste findings in {REGION}"


def test_an_informational_finding_does_not_count_as_waste():
    """#457. `cw-cross-region-drift` reported the whole bill of every unscanned region as
    recoverable savings. On the account where it was caught that was $2,803/mo of live
    production spend,
    79.7% of a headline that read 4.9x the real figure, and the run's top recommendation was to
    go delete it. A finding whose own `action_type` is "informational" is a pointer, not money.
    """
    findings = [
        _f("real-waste", "high", impact=-498.58),
        _f("cw-cross-region-drift", "medium", impact=-2803.44, action_type="informational"),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$499/mo identified waste" in headline
    assert "2,803" not in headline
    assert "3,302" not in headline


def test_an_informational_finding_is_still_counted_and_graded():
    """Excluding it from the money must not hide it. It is still a finding the customer sees."""
    findings = [
        _f("real-waste", "high", impact=-40.0),
        _f("pointer", "info", impact=-9000.0, action_type="informational"),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "2 findings" in headline
    assert "1 high, 1 info" in headline
    assert "$40/mo identified waste" in headline
