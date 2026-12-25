# SPDX-License-Identifier: Apache-2.0
"""A recommendation names what AWS offers today, so the review has nothing to turn into a wait.

A review rewrote the KMS signing draft "Plan a move to an ML-DSA key spec" into
"track AWS KMS ML-DSA availability ... when it becomes generally available", though AWS KMS offers
ML-DSA key specs today. A draft that states the offering leaves no gap for that invention.
"""

import pytest

from quantum_scanner.scanners.certificates import scan_private_ca_algorithms
from quantum_scanner.scanners.database import scan_database_key_exchange
from quantum_scanner.scanners.kms import scan_kms_encryption_keys, scan_kms_signing_keys
from tests.test_certificates import _ca, _pca
from tests.test_database import _no_elasticache, _rds
from tests.test_kms import _key, _kms

_FUTURE = ("will ", "when it becomes", "becomes available", "generally available", "track ", "wait")


def _recs():
    return {
        "kms-signing": scan_kms_signing_keys(
            "us-east-1", _kms([_key("RSA_2048", "SIGN_VERIFY")]), []
        )[0],
        "kms-encryption": scan_kms_encryption_keys(
            "us-east-1", _kms([_key("RSA_2048", "ENCRYPT_DECRYPT")]), []
        )[0],
        "private-ca": scan_private_ca_algorithms("us-east-1", _pca([_ca("RSA_2048")]), [])[0],
        "postgres-upgrade": scan_database_key_exchange(
            "us-east-1", _rds(pg="16.4"), _no_elasticache(), []
        )[0],
    }


@pytest.mark.parametrize(
    "key, facts",
    [
        ("kms-signing", ["AWS KMS offers ML_DSA_44, ML_DSA_65 and ML_DSA_87"]),
        ("kms-encryption", ["AWS KMS offers ML_KEM_512, ML_KEM_768 and ML_KEM_1024"]),
        ("private-ca", ["AWS Private CA offers ML_DSA_44, ML_DSA_65 and ML_DSA_87"]),
        ("postgres-upgrade", ["RDS for PostgreSQL allows ML-KEM groups", "X25519MLKEM768"]),
    ],
)
def test_the_draft_states_what_aws_offers_today(key, facts):
    summary = _recs()[key].recommendation.summary
    for fact in facts:
        assert fact in summary
    lowered = summary.lower()
    assert not [w for w in _FUTURE if w in lowered], summary
    assert not lowered.startswith("plan ")
