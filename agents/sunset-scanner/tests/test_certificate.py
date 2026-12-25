# SPDX-License-Identifier: Apache-2.0
from datetime import date, datetime, timezone

import pytest
from botocore.exceptions import ClientError

from opsybots_agents.refusals import capture_refusals
from sunset_scanner.scanners.certificate import scan_rds_ca_expiry


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, instances, certificates=None, certificates_error=None):
        self._i = instances
        self._c = certificates or []
        self._certificates_error = certificates_error

    def get_paginator(self, name):
        if name == "describe_db_instances":
            return _FakePaginator([{"DBInstances": self._i}])
        assert name == "describe_certificates"
        if self._certificates_error is not None:
            raise self._certificates_error
        return _FakePaginator([{"Certificates": self._c}])


def _dt(y, m, d):
    return datetime(y, m, d, tzinfo=timezone.utc)


def _ca(identifier, valid_till):
    return {"CertificateIdentifier": identifier, "ValidTill": valid_till}


def test_ca_expiring_within_horizon_is_forced():
    # certificates= carries the CA's OWN expiry (L2): CertificateDetails.ValidTill on the
    # instance is the SERVER certificate's date, no longer what this check grades on.
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "prod-db",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 3, 1)},
            }
        ],
        certificates=[_ca("rds-ca-2019", _dt(2026, 3, 1))],
    )
    findings = scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is True
    assert f.severity in ("critical", "high")  # ~59 days out
    assert f.resource.ids == ["prod-db"]


def test_ca_far_out_is_empty():
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "db",
                "CertificateDetails": {
                    "CAIdentifier": "rds-ca-rsa2048-g1",
                    "ValidTill": _dt(2030, 1, 1),
                },
            }
        ],
        certificates=[_ca("rds-ca-rsa2048-g1", _dt(2030, 1, 1))],
    )
    assert scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1)) == []


def test_missing_certificate_details_skipped():
    rds = _FakeRDS([{"DBInstanceIdentifier": "db"}])
    assert scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1)) == []


def test_groups_by_ca_identifier():
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "a",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 2, 1)},
            },
            {
                "DBInstanceIdentifier": "b",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 2, 1)},
            },
        ],
        certificates=[_ca("rds-ca-2019", _dt(2026, 2, 1))],
    )
    findings = scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert len(findings) == 1 and sorted(findings[0].resource.ids) == ["a", "b"]


def test_an_auto_rotating_ca_is_not_a_forced_deadline():
    """CertificateDetails.ValidTill is the DB instance's SERVER certificate, not the CA. For a
    CA that supports automatic server-certificate rotation RDS renews it under the same CA with
    no customer action, so treating that date as forced manufactured a critical for a routine,
    AWS-handled renewal that recurs every cycle."""
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "prod-db",
                "CertificateDetails": {
                    "CAIdentifier": "rds-ca-rsa2048-g1",
                    "ValidTill": _dt(2026, 2, 1),
                },
            }
        ],
        certificates=[_ca("rds-ca-rsa2048-g1", _dt(2061, 5, 1))],
    )
    findings = scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert findings == []


def test_a_genuinely_lapsing_ca_is_still_forced():
    """The negative control, and the case the check exists for: when the CA itself expires,
    the customer really must move the instance to a new one."""
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "prod-db",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 2, 1)},
            }
        ],
        certificates=[_ca("rds-ca-2019", _dt(2026, 2, 15))],
    )
    findings = scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is True
    # 45 days out: the CA's own ValidTill is 2026-02-15 against now=2026-01-01. That lands in
    # the forced 31-90-day band (base_severity), not the imminent <=30-day one, so "high" here
    # rather than "critical".
    assert f.severity == "high"
    assert f.resource.ids == ["prod-db"]


def test_a_ca_expiring_beyond_the_horizon_is_silent():
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "db",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 2, 1)},
            }
        ],
        certificates=[_ca("rds-ca-2019", _dt(2030, 1, 1))],
    )
    assert scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1)) == []


def test_a_refused_certificate_list_reports_nothing_and_records_the_refusal():
    """Whole refusal: with no CA data the check cannot claim a deadline, so it reports nothing,
    and the refused read is recorded so the check reads "not verified" instead of passing."""
    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "db",
                "CertificateDetails": {"CAIdentifier": "rds-ca-2019", "ValidTill": _dt(2026, 2, 1)},
            }
        ],
        certificates_error=ClientError({"Error": {"Code": "AccessDenied"}}, "DescribeCertificates"),
    )
    with capture_refusals() as rec:
        findings = scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert findings == []
    assert rec == {"rds:DescribeCertificates": 1}


def test_a_throttled_certificate_list_raises():
    rds = _FakeRDS(
        [],
        certificates_error=ClientError(
            {"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "DescribeCertificates"
        ),
    )
    with capture_refusals() as rec, pytest.raises(ClientError):
        scan_rds_ca_expiry("us-east-1", rds, now=date(2026, 1, 1))
    assert rec == {}
