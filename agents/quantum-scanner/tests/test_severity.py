# SPDX-License-Identifier: Apache-2.0
from quantum_scanner.severity import (
    AWS_API_CLASSICAL,
    ENDPOINT_KEY_EXCHANGE,
    PUBLIC_CERT_P256,
    SIGNATURE_KEYS,
    chrome_deadline_severity,
)


def test_public_exposure_escalates_one_level_and_stops_at_high():
    assert ENDPOINT_KEY_EXCHANGE.severity(1) == "medium"
    assert ENDPOINT_KEY_EXCHANGE.severity(1, acute=True) == "high"


def test_chrome_band():
    assert chrome_deadline_severity(31) == "high"
    assert chrome_deadline_severity(30) == "critical"
    assert chrome_deadline_severity(-5) == "critical"


def test_ceilings():
    assert SIGNATURE_KEYS.with_ceiling({})["severity_ceiling"] == "medium"
    assert PUBLIC_CERT_P256.ceiling == "critical"


def test_an_aws_api_client_gap_stops_at_its_medium_draft():
    # A sample shows a principal called AWS classically, never where it runs or what it carries.
    assert AWS_API_CLASSICAL.severity(1) == "medium"
    assert AWS_API_CLASSICAL.with_ceiling({})["severity_ceiling"] == "medium"
