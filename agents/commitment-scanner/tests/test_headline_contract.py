# SPDX-License-Identifier: Apache-2.0
"""commitment-scanner's headline must be supported by its own findings (#297).

The most claim-dense headline in the fleet: three independent dollar segments plus an
opportunity COUNT, each keyed off a different domain tag, and every one of them feeds the
dashboard's cost-pillar rollup. It carries no severity breakdown at all, so the dollars are
the only thing a reader has to go on.

Composed with narrative=None so the audit sees only the mechanical half.
"""

from opsybots_agents.headline_audit import Claim, audit_headline, sample_finding

from commitment_scanner.runner import _compose_headline
from commitment_scanner.scanners import EXPIRY_WINDOW_DAYS


def _f(finding_id, domain, impact, severity="medium", suppressed=False):
    return sample_finding(
        finding_id=finding_id,
        severity=severity,
        impact_usd_monthly=impact,
        tags=[f"domain:{domain}"],
        metadata={"suppressed": True} if suppressed else None,
    )


def _live(findings, domain):
    return [
        f
        for f in findings
        if f"domain:{domain}" in f.tags
        and not (f.metadata and f.metadata.get("suppressed") is True)
    ]


def _total(findings, domain):
    return sum(f.recommendation.estimated_impact_usd_monthly or 0 for f in _live(findings, domain))


def _claims(findings):
    """Each segment names its own domain, so each is re-derived from that domain's findings.

    The opportunity count is the one that is easy to get wrong: it is a COUNT of coverage
    findings, not a count of all findings, and it drives singular-vs-plural wording too.
    """
    return [
        Claim(
            label="/mo identified savings",
            pattern=r"\$([\d,]+)/mo identified savings",
            expected=_total(findings, "coverage"),
            tolerance=1.0,
        ),
        Claim(
            label="opportunities",
            pattern=r"across (\d+) opportunit",
            # "across N opportunities" is a clause INSIDE the identified-savings segment, so it
            # is only claimed when there are savings to attribute. Coverage findings worth $0
            # produce no segment and therefore no count, which is the headline being accurate
            # rather than incomplete.
            expected=(len(_live(findings, "coverage")) if _total(findings, "coverage") > 0 else 0),
        ),
        Claim(
            label="/mo underutilized",
            pattern=r"\$([\d,]+)/mo underutilized",
            expected=_total(findings, "utilization"),
            tolerance=1.0,
        ),
        Claim(
            label="/mo expiring",
            pattern=r"\$([\d,]+)/mo expiring",
            expected=_total(findings, "expiry"),
            tolerance=1.0,
        ),
    ]


def _audit(findings):
    headline = _compose_headline(findings, None)
    return audit_headline(headline, findings, claims=_claims(findings)), headline


def test_all_three_segments_are_supported():
    findings = [
        _f("cov-1", "coverage", 800.0),
        _f("cov-2", "coverage", 400.0),
        _f("util", "utilization", 250.0),
        _f("exp", "expiry", 90.0),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$1,200/mo identified savings across 2 opportunities" in headline
    assert "$250/mo underutilized" in headline
    assert f"$90/mo expiring within {EXPIRY_WINDOW_DAYS} days" in headline


def test_a_single_opportunity_is_worded_singular():
    findings = [_f("cov", "coverage", 500.0)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "across 1 opportunity" in headline


def test_a_suppressed_finding_leaves_both_the_dollars_and_the_count():
    """The count and the dollar total have to agree with each other, not just with the code.
    A suppression that drops out of one but not the other produces a headline that contradicts
    itself, and a reader has no way to tell which half is wrong."""
    findings = [
        _f("live", "coverage", 300.0),
        _f("hidden", "coverage", 9000.0, suppressed=True),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "$300/mo identified savings across 1 opportunity" in headline


def test_a_domain_with_nothing_to_say_is_omitted_entirely():
    findings = [_f("cov", "coverage", 100.0)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "underutilized" not in headline
    assert "expiring" not in headline


def test_findings_with_no_dollars_fall_back_to_a_plain_count():
    findings = [_f("a", "coverage", 0.0), _f("b", "utilization", 0.0)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "2 findings" in headline


def test_empty_run_headline_makes_no_claims():
    problems, headline = _audit([])

    assert problems == []
    assert headline == "No commitment findings"
