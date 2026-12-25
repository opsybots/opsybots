# SPDX-License-Identifier: Apache-2.0
"""quantum-scanner's headline must be supported by its own findings (#297).

The headline is composed with narrative=None so the audit sees only the mechanical half, which
is the half root CLAUDE.md promises is trustworthy. The one number that is not a finding count
is the Chrome P-256 certificate count, so it is the one Claim.
"""

from opsybots_agents.headline_audit import Claim, audit_headline, sample_finding

from quantum_scanner.runner import _compose_headline

REGION = "us-east-1"


def _finding(finding_id, severity, *, ids=("r-1",), total_count=None, suppressed=False):
    metadata = {"suppressed": True} if suppressed else None
    return sample_finding(
        finding_id=finding_id,
        severity=severity,
        ids=ids,
        total_count=total_count,
        metadata=metadata,
    )


def _claims(findings):
    """The Chrome claim, re-derived from what the sentence says: the affected total of the
    unsuppressed P-256 finding, computed here from the findings and never hard-coded."""
    expected = sum(
        f.resource.total_count or len(f.resource.ids)
        for f in findings
        if f.finding_id.startswith("qr-acm-p256-chrome")
        and not (f.metadata and f.metadata.get("suppressed") is True)
    )
    return [
        Claim(
            label="Chrome P-256 certificates",
            pattern=r"(\d+) certificates before Chrome's P-256 cutoff",
            expected=expected,
        )
    ]


def _audit(findings):
    headline = _compose_headline(findings, REGION, None)
    return audit_headline(headline, findings, claims=_claims(findings)), headline


def test_headline_is_supported_on_a_mixed_run():
    findings = [
        _finding("qr-acm-p256-chrome-us-east-1", "high", ids=("a", "b", "c")),
        _finding("qr-elb-classical-us-east-1", "medium"),
        _finding("qr-kms-rsa-us-east-1", "info"),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "3 certificates before Chrome's P-256 cutoff" in headline


def test_a_truncated_resource_list_reports_the_full_count():
    findings = [
        _finding("qr-acm-p256-chrome-us-east-1", "critical", ids=("a",) * 200, total_count=214)
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "214 certificates before Chrome's P-256 cutoff" in headline


def test_a_suppressed_chrome_finding_is_not_claimed():
    findings = [
        _finding("qr-acm-p256-chrome-us-east-1", "high", ids=("a", "b"), suppressed=True),
        _finding("qr-elb-classical-us-east-1", "medium"),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "Chrome" not in headline


def test_a_run_without_a_chrome_finding_makes_no_chrome_claim():
    problems, headline = _audit([_finding("qr-elb-classical-us-east-1", "low")])

    assert problems == [], headline
    assert "Chrome" not in headline


def test_empty_run_headline_makes_no_claims():
    problems, headline = _audit([])

    assert problems == []
    assert headline == f"No post-quantum findings in {REGION}"
