# SPDX-License-Identifier: Apache-2.0
from iam_auditor import scanners
from iam_auditor.scanners import IamContext


def _root_row(**overrides):
    row = {
        "user": "<root_account>",
        "password_enabled": "false",
        "password_last_used": "N/A",
        "mfa_active": "true",
        "cert_1_active": "false",
        "cert_1_last_rotated": "N/A",
        "cert_2_active": "false",
        "cert_2_last_rotated": "N/A",
    }
    row.update(overrides)
    return row


def _ctx(row):
    ctx = IamContext(account_id="111111111111")
    ctx.credential_rows = [row]
    return ctx


def _by_id(findings):
    return {f.finding_id: f for f in findings}


def test_a_stale_second_signing_certificate_is_reported():
    """cert_2_active and cert_2_last_rotated are real credential-report columns, present in
    this agent's own test fixture header, and nothing in scanners.py ever read them. The check
    exists specifically to catch stray legacy root credentials, and a second active
    certificate is exactly that."""
    ctx = _ctx(_root_row(cert_2_active="true", cert_2_last_rotated="2019-01-01T00:00:00+00:00"))
    by_id = _by_id(scanners.scan_root_account(ctx))
    assert "iam-root-old-signing-cert" in by_id
    assert by_id["iam-root-old-signing-cert"].evidence.raw["certificates"][0]["index"] == 2


def test_a_stale_first_signing_certificate_is_still_reported():
    """The negative control, and the finding_id must not change: it is the suppression key."""
    ctx = _ctx(_root_row(cert_1_active="true", cert_1_last_rotated="2019-01-01T00:00:00+00:00"))
    by_id = _by_id(scanners.scan_root_account(ctx))
    assert "iam-root-old-signing-cert" in by_id


def test_both_stale_certificates_produce_one_finding():
    ctx = _ctx(
        _root_row(
            cert_1_active="true",
            cert_1_last_rotated="2019-01-01T00:00:00+00:00",
            cert_2_active="true",
            cert_2_last_rotated="2018-01-01T00:00:00+00:00",
        )
    )
    findings = [
        f for f in scanners.scan_root_account(ctx) if f.finding_id == "iam-root-old-signing-cert"
    ]
    assert len(findings) == 1
    assert len(findings[0].evidence.raw["certificates"]) == 2


def test_a_recently_rotated_certificate_is_not_reported():
    from datetime import datetime, timedelta, timezone

    recent = (datetime.now(timezone.utc) - timedelta(days=10)).isoformat()
    ctx = _ctx(_root_row(cert_2_active="true", cert_2_last_rotated=recent))
    assert "iam-root-old-signing-cert" not in _by_id(scanners.scan_root_account(ctx))


def test_an_inactive_certificate_is_not_reported():
    ctx = _ctx(_root_row(cert_2_active="false", cert_2_last_rotated="2019-01-01T00:00:00+00:00"))
    assert "iam-root-old-signing-cert" not in _by_id(scanners.scan_root_account(ctx))
