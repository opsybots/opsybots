# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog.scanners import scan_unused_private_cas


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeACMPCA:
    """Serves list_certificate_authorities only.

    Deliberately has NO list_certificates attribute: the whole defect was a call to an
    operation the ACM PCA API does not define, and boto3 answers that with AttributeError, not
    ClientError. A fake carrying the method would hide exactly the bug under test.
    """

    def __init__(self, cas, error=None):
        self._cas = cas
        self._error = error

    def get_paginator(self, name):
        assert name == "list_certificate_authorities"
        if self._error is not None:
            raise self._error
        return _FakePaginator([{"CertificateAuthorities": self._cas}])


def _ca(
    arn="arn:aws:acm-pca:us-east-1:111:certificate-authority/abc",
    status="ACTIVE",
    usage_mode="GENERAL_PURPOSE",
):
    return {
        "Arn": arn,
        "Status": status,
        "Type": "ROOT",
        "UsageMode": usage_mode,
        "CreatedAt": datetime(2025, 1, 1, tzinfo=timezone.utc),
    }


def test_no_certificate_authorities_produces_nothing():
    assert scan_unused_private_cas("us-east-1", _FakeACMPCA([])) == []


def test_an_active_ca_no_longer_raises_and_produces_an_inventory_finding():
    """The regression this whole task exists for: the old code called a nonexistent operation
    and the resulting AttributeError escaped the ClientError guard, so every account with a CA
    got a partial run and never the finding."""
    findings = scan_unused_private_cas("us-east-1", _FakeACMPCA([_ca()]))
    assert len(findings) == 1
    f = findings[0]
    assert f.finding_id == "cw-pca-unused-us-east-1"
    assert f.severity == "info"
    assert f.recommendation.action_type == "informational"
    assert f.recommendation.estimated_impact_usd_monthly == 0
    assert f.resource.ids == ["arn:aws:acm-pca:us-east-1:111:certificate-authority/abc"]


def test_a_ca_being_created_or_deleted_is_skipped():
    """Only ACTIVE and DISABLED CAs bill, which is why the status filter exists."""
    for status in ("CREATING", "PENDING_CERTIFICATE", "EXPIRED", "FAILED", "DELETED"):
        assert scan_unused_private_cas("us-east-1", _FakeACMPCA([_ca(status=status)])) == []


def test_a_disabled_ca_is_still_inventoried():
    """Disabling a CA does not stop the bill; only deletion does."""
    findings = scan_unused_private_cas("us-east-1", _FakeACMPCA([_ca(status="DISABLED")]))
    assert len(findings) == 1
    assert findings[0].evidence.raw[0]["status"] == "DISABLED"


def test_short_lived_mode_is_priced_at_its_own_rate():
    """UsageMode is already in the ListCertificateAuthorities response and was never read, so
    a short-lived-certificate CA was costed at the general-purpose rate, eight times over."""
    findings = scan_unused_private_cas(
        "us-east-1", _FakeACMPCA([_ca(usage_mode="SHORT_LIVED_CERTIFICATE")])
    )
    assert findings[0].evidence.raw[0]["monthly_usd_estimate"] == 50.0


def test_general_purpose_mode_keeps_the_general_purpose_rate():
    findings = scan_unused_private_cas("us-east-1", _FakeACMPCA([_ca()]))
    assert findings[0].evidence.raw[0]["monthly_usd_estimate"] == 400.0


def test_a_missing_usage_mode_falls_back_to_the_more_expensive_rate():
    """An unknown mode must over-state rather than under-state an inventory figure."""
    ca = _ca()
    del ca["UsageMode"]
    findings = scan_unused_private_cas("us-east-1", _FakeACMPCA([ca]))
    assert findings[0].evidence.raw[0]["monthly_usd_estimate"] == 400.0


def test_a_denied_listing_is_recorded_not_passed():
    error = ClientError(
        {
            "Error": {
                "Code": "AccessDenied",
                "Message": "User: arn:aws:iam::123456789012:user/x is not authorized to perform: acm-pca:ListCertificateAuthorities on resource: *",
            }
        },
        "ListCertificateAuthorities",
    )
    r = run_scan(
        PlannedScan(
            "pca", None, lambda: scan_unused_private_cas("us-east-1", _FakeACMPCA([], error=error))
        )
    )
    assert r.findings == [] and r.error is None
    assert r.unread == {"acm-pca:ListCertificateAuthorities": 1}


def test_a_throttled_listing_raises():
    error = ClientError({"Error": {"Code": "ThrottlingException"}}, "ListCertificateAuthorities")
    with pytest.raises(ClientError):
        scan_unused_private_cas("us-east-1", _FakeACMPCA([], error=error))


def test_the_finding_never_claims_recoverable_waste():
    """The scan has no usage signal at all, so claiming a share of the spend is recoverable
    would be inventing it, which is the same correction scan_directory_service_inventory
    already carries."""
    findings = scan_unused_private_cas("us-east-1", _FakeACMPCA([_ca()]))
    assert findings[0].recommendation.estimated_impact_usd_monthly == 0
    assert "unused" not in findings[0].title.lower()
