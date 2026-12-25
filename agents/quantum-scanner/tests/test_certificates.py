# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.scanners import certificates
from quantum_scanner.scanners.certificates import (
    scan_private_ca_algorithms,
    scan_public_cert_p256_chains,
)
from tests.fakes import FakeClient, access_denied

CERT = "arn:aws:acm:us-east-1:111122223333:certificate/"


def _cert(alg="EC-prime256v1", type_="AMAZON_ISSUED", in_use=True, cid="c1"):
    return {
        "CertificateArn": CERT + cid,
        "DomainName": "example.com",
        "Status": "ISSUED",
        "Type": type_,
        "KeyAlgorithm": alg,
        "InUse": in_use,
    }


def _p256_in_use():
    return _cert()


def _acm(certs):
    return FakeClient({"list_certificates": [{"CertificateSummaryList": certs}]})


def _ca(alg="RSA_2048", status="ACTIVE", cid="ca1"):
    return {
        "Arn": f"arn:aws:acm-pca:us-east-1:111122223333:certificate-authority/{cid}",
        "Type": "ROOT",
        "Status": status,
        "CertificateAuthorityConfiguration": {"KeyAlgorithm": alg, "SigningAlgorithm": "X"},
    }


def _pca(cas):
    return FakeClient({"list_certificate_authorities": [{"CertificateAuthorities": cas}]})


@pytest.fixture(autouse=True)
def _clock(monkeypatch):
    monkeypatch.setattr(certificates, "_now", lambda: datetime(2026, 12, 16, tzinfo=timezone.utc))


def test_p256_in_use_amazon_issued_is_a_deadline():
    inv = []
    (f,) = scan_public_cert_p256_chains("us-east-1", _acm([_p256_in_use()]), inv)
    assert f.finding_id == "qr-acm-p256-chrome-us-east-1"
    assert f.severity == "high"
    assert f.resource.type == "aws:acm:certificate"
    assert "89 day(s) from now" in f.description and "2027-03-15" in f.description
    assert "AWS has not confirmed" in f.description
    assert "likely chain" in f.title
    assert "deadline" in f.tags
    assert [(i.status, i.deadline) for i in inv] == [("deadline", "2027-03-15")]


def test_after_the_date_the_text_never_counts_negative_days(monkeypatch):
    monkeypatch.setattr(certificates, "_now", lambda: datetime(2027, 3, 25, tzinfo=timezone.utc))
    (f,) = scan_public_cert_p256_chains("us-east-1", _acm([_p256_in_use()]), [])
    assert f.severity == "critical"
    assert "since 2027-03-15, 10 day(s) ago" in f.description
    assert "-10 day" not in f.description and "from now" not in f.description


def test_on_the_date_the_text_says_today(monkeypatch):
    monkeypatch.setattr(certificates, "_now", lambda: datetime(2027, 3, 15, tzinfo=timezone.utc))
    (f,) = scan_public_cert_p256_chains("us-east-1", _acm([_p256_in_use()]), [])
    assert "today, 2027-03-15" in f.description


def test_p256_matches_in_either_spelling():
    for alg in ("EC_prime256v1", "EC-prime256v1"):
        out = scan_public_cert_p256_chains(
            "us-east-1", _acm([_cert(alg=alg, type_="AMAZON_ISSUED", in_use=True)]), []
        )
        assert [f.finding_id for f in out] == ["qr-acm-p256-chrome-us-east-1"]


def test_list_certificates_asks_for_every_key_type():
    acm = _acm([])
    scan_public_cert_p256_chains("us-east-1", acm, [])
    ((_, kw),) = acm.calls
    assert set(kw["Includes"]["keyTypes"]) == {
        "RSA_1024",
        "RSA_2048",
        "RSA_3072",
        "RSA_4096",
        "EC_prime256v1",
        "EC_secp384r1",
        "EC_secp521r1",
    }


def test_chrome_band_follows_the_clock(monkeypatch):
    monkeypatch.setattr(certificates, "_now", lambda: datetime(2027, 2, 13, tzinfo=timezone.utc))
    (f,) = scan_public_cert_p256_chains("us-east-1", _acm([_p256_in_use()]), [])
    assert f.severity == "critical"


def test_imported_p256_is_inventory():
    inv = []
    assert scan_public_cert_p256_chains("us-east-1", _acm([_cert(type_="IMPORTED")]), inv) == []
    assert [i.status for i in inv] == ["inventory"]
    assert "issuing CA" in inv[0].note


@pytest.mark.parametrize("kw", [{"type_": "PRIVATE"}, {"in_use": False}])
def test_private_or_unused_is_inventory(kw):
    inv = []
    assert scan_public_cert_p256_chains("us-east-1", _acm([_cert(**kw)]), inv) == []
    assert [i.status for i in inv] == ["inventory"]


@pytest.mark.parametrize("status", ["EXPIRED", "REVOKED", "INACTIVE", "PENDING_VALIDATION"])
def test_only_an_issued_certificate_counts_as_in_use(status):
    cert = _p256_in_use()
    cert["Status"] = status
    inv = []
    assert scan_public_cert_p256_chains("us-east-1", _acm([cert]), inv) == []
    assert [i.status for i in inv] == ["inventory"]


def test_public_cert_with_no_key_algorithm_is_inventory_not_blocked():
    cert = _p256_in_use()
    del cert["KeyAlgorithm"]
    inv = []
    assert scan_public_cert_p256_chains("us-east-1", _acm([cert]), inv) == []
    assert [(i.status, i.value, i.note) for i in inv] == [
        ("inventory", None, "Algorithm not reported.")
    ]


@pytest.mark.parametrize("alg", ["RSA-2048", "EC-secp384r1"])
def test_public_rsa_or_p384_is_blocked(alg):
    inv = []
    assert scan_public_cert_p256_chains("us-east-1", _acm([_cert(alg=alg)]), inv) == []
    assert [i.status for i in inv] == ["blocked"]
    assert "no public post-quantum certificate exists yet" in inv[0].note


def test_private_ca_ml_dsa_is_ready():
    inv = []
    assert scan_private_ca_algorithms("us-east-1", _pca([_ca("ML_DSA_65")]), inv) == []
    assert [i.status for i in inv] == ["ready"]


def test_private_ca_classical_is_a_signature_finding():
    inv = []
    (f,) = scan_private_ca_algorithms("us-east-1", _pca([_ca("RSA_2048")]), inv)
    assert f.finding_id == "qr-private-ca-classical-us-east-1"
    assert f.severity == "low"
    assert f.resource.type == "aws:acm-pca:certificate-authority"
    assert [i.status for i in inv] == ["signature"]


def test_active_private_ca_with_no_algorithm_is_inventory_not_a_finding():
    for alg in ("", None):
        inv = []
        assert scan_private_ca_algorithms("us-east-1", _pca([_ca(alg)]), inv) == []
        assert [(i.status, i.note) for i in inv] == [("inventory", "Algorithm not reported.")]


def test_private_ca_not_active_is_inventory():
    inv = []
    assert scan_private_ca_algorithms("us-east-1", _pca([_ca(status="DISABLED")]), inv) == []
    assert [i.status for i in inv] == ["inventory"]


def test_refused_list_certificates_is_recorded():
    acm = FakeClient({"list_certificates": access_denied("ListCertificates")})
    with capture_refusals() as rec:
        assert scan_public_cert_p256_chains("us-east-1", acm, []) == []
    assert rec == {"acm:ListCertificates": 1}


def test_refused_list_certificate_authorities_is_recorded():
    pca = FakeClient({"list_certificate_authorities": access_denied("ListCertificateAuthorities")})
    with capture_refusals() as rec:
        assert scan_private_ca_algorithms("us-east-1", pca, []) == []
    assert rec == {"acm-pca:ListCertificateAuthorities": 1}


def test_other_client_errors_propagate():
    err = ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, "ListCertificates")
    with pytest.raises(ClientError):
        scan_public_cert_p256_chains("us-east-1", FakeClient({"list_certificates": err}), [])
