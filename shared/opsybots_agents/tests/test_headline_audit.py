# SPDX-License-Identifier: Apache-2.0
"""The auditor has to be right, or every agent test built on it is theater.

These cover the auditor itself: that it reads each claim shape, that it catches a wrong number
in both directions, and that it does not fire on headlines that are correct.
"""

from opsybots_agents.headline_audit import Claim, audit_headline
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource


def _finding(finding_id="f-1", severity="high", metadata=None):
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="t",
        description="d",
        resource=Resource(type="aws:ec2:instance", ids=["i-1"]),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(summary="s", confidence="high", action_type="manual_review"),
        metadata=metadata,
    )


def _findings(**by_severity):
    out = []
    for severity, n in by_severity.items():
        out.extend(_finding(f"{severity}-{i}", severity) for i in range(n))
    return out


# --- the total ---------------------------------------------------------------------------------


def test_correct_total_passes():
    findings = _findings(high=2)
    assert audit_headline("2 findings in us-east-1 (2 high)", findings) == []


def test_wrong_total_is_caught():
    findings = _findings(high=2)

    problems = audit_headline("21 findings in us-east-1 (2 high)", findings)

    assert any("claims 21 findings" in p for p in problems)


def test_the_agents_own_noun_is_read():
    """Each agent names its own domain, and a new agent's wording must not silently stop the
    rule from matching."""
    findings = _findings(high=3)
    for noun in ("IAM", "security", "end-of-support", "performance"):
        assert audit_headline(f"3 {noun} findings (3 high)", findings) == []
        assert audit_headline(f"9 {noun} findings (3 high)", findings) != []


def test_a_region_number_is_not_mistaken_for_a_count():
    """ "us-east-1" and "90 days" are not claims. A rule that matched bare digits would fire on
    every headline in the fleet."""
    findings = _findings(high=1)

    assert audit_headline("1 findings in us-east-1 (1 high), forced within 90 days", findings) == []


# --- the severity breakdown --------------------------------------------------------------------


def test_correct_severity_breakdown_passes():
    findings = _findings(critical=1, high=2, info=3)

    assert audit_headline("6 findings (1 critical, 2 high, 3 info)", findings) == []


def test_a_wrong_severity_count_is_caught():
    findings = _findings(critical=1, high=2)

    problems = audit_headline("3 findings (1 critical, 5 high)", findings)

    assert any("claims 5 high" in p and "hold 2" in p for p in problems)


def test_a_severity_the_headline_omits_must_be_zero():
    """The failure that matters most: a headline that simply stops mentioning its criticals
    reads as an all-clear. Checking only the levels present would pass it."""
    findings = _findings(critical=2, high=1)

    problems = audit_headline("3 findings (1 high)", findings)

    assert any("omits critical" in p and "hold 2" in p for p in problems)


def test_omitting_a_genuinely_zero_severity_is_fine():
    findings = _findings(high=1)

    assert audit_headline("1 findings (1 high)", findings) == []


# --- actionable --------------------------------------------------------------------------------


def test_actionable_counts_everything_that_is_not_info():
    findings = _findings(critical=1, high=1, info=4)

    assert audit_headline("6 findings (1 critical, 1 high, 4 info) - 2 actionable", findings) == []


def test_a_wrong_actionable_count_is_caught():
    findings = _findings(high=1, info=4)

    problems = audit_headline("5 findings (1 high, 4 info) - 5 actionable", findings)

    assert any("actionable" in p for p in problems)


# --- agent-supplied claims ---------------------------------------------------------------------


def test_an_agent_claim_is_checked_against_the_expected_value():
    findings = _findings(high=1)
    claim = Claim(label="forced within 90 days", pattern=r"(\d+) forced within 90 days", expected=4)

    assert (
        audit_headline("1 findings (1 high); 4 forced within 90 days", findings, claims=[claim])
        == []
    )

    problems = audit_headline(
        "1 findings (1 high); 21 forced within 90 days", findings, claims=[claim]
    )
    assert any("claims 21 forced within 90 days" in p for p in problems)


def test_a_missing_claim_is_only_a_problem_when_it_was_expected():
    """Agents omit a zero rather than writing "0 past due", so absence agrees with zero."""
    findings = _findings(high=1)

    zero = Claim(label="past due", pattern=r"(\d+) already past due", expected=0)
    assert audit_headline("1 findings (1 high)", findings, claims=[zero]) == []

    nonzero = Claim(label="past due", pattern=r"(\d+) already past due", expected=3)
    problems = audit_headline("1 findings (1 high)", findings, claims=[nonzero])
    assert any("states no past due" in p for p in problems)


def test_a_dollar_claim_compares_within_tolerance():
    """Dollar figures are rendered with thousands separators and rounded, so an exact string
    match would fail on formatting rather than on meaning."""
    findings = _findings(high=1)
    claim = Claim(
        label="/mo identified waste",
        pattern=r"\$([\d,]+)/mo identified waste",
        expected=1234.4,
        tolerance=1.0,
    )

    assert (
        audit_headline(
            "1 findings (1 high) - ~$1,234/mo identified waste", findings, claims=[claim]
        )
        == []
    )

    problems = audit_headline(
        "1 findings (1 high) - ~$3,702/mo identified waste", findings, claims=[claim]
    )
    assert any("identified waste" in p for p in problems)


# --- the empty run -----------------------------------------------------------------------------


def test_a_no_findings_headline_states_no_numbers_and_passes():
    assert audit_headline("No cost-waste findings in us-east-1", []) == []
