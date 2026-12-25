# SPDX-License-Identifier: Apache-2.0
"""performance-scanner's headline must be supported by its own findings (#297).

Every count in a headline is computed in Python precisely so it can be trusted, and until now
nothing checked any of them. sunset-scanner shipped a headline claiming "21 forced within 90
days" when 4 were; that was fixed for sunset alone, and this agent was never examined.

Composed with narrative=None so the audit sees only the mechanical half.
"""

from opsybots_agents.headline_audit import audit_headline, sample_finding

from performance_scanner.runner import _compose_headline


def _f(finding_id, severity):
    return sample_finding(finding_id=finding_id, severity=severity)


def _audit(findings):
    headline = _compose_headline(findings, "us-east-1", None)
    return audit_headline(headline, findings), headline


def test_headline_is_supported_on_a_mixed_severity_run():
    findings = [
        _f("a", "critical"),
        _f("b", "high"),
        _f("c", "high"),
        _f("d", "medium"),
        _f("e", "low"),
        _f("f", "info"),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "6 " in headline and "1 critical, 2 high, 1 medium, 1 low, 1 info" in headline


def test_actionable_excludes_info_only():
    """The actionable figure is a second, independent view of the same list. A run that is all
    noise must not advertise work to do."""
    findings = [_f("a", "info"), _f("b", "info"), _f("c", "high")]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "1 actionable" in headline


def test_an_all_info_run_claims_nothing_actionable():
    findings = [_f("a", "info"), _f("b", "info")]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "0 actionable" in headline


def test_a_single_severity_run_names_only_that_level():
    findings = [_f("a", "critical"), _f("b", "critical")]

    problems, headline = _audit(findings)

    assert problems == [], headline


def test_empty_run_headline_makes_no_claims():
    problems, _ = _audit([])

    assert problems == []
