# SPDX-License-Identifier: BUSL-1.1
from security_scanner.severity import (
    bump_for_phi,
    looks_phi_adjacent,
    severity_for_data_exposure,
)


def test_phi_name_pattern():
    assert looks_phi_adjacent("bw-doc-mgmt")
    assert looks_phi_adjacent("nightly-census")
    assert looks_phi_adjacent("hhs-daily-punches")
    assert looks_phi_adjacent("opsybots-archives-sa-east-1")
    assert looks_phi_adjacent("patient-data-prod")
    assert looks_phi_adjacent("hl7-staging")
    assert not looks_phi_adjacent("opsybots-bucketlogs")
    assert not looks_phi_adjacent("cdk-hnb659fds-assets-123456789012-us-east-1")
    assert not looks_phi_adjacent("aws-glue-assets-123456789012-us-east-1")


def test_phi_bump_caps_at_critical():
    assert bump_for_phi("info") == "low"
    assert bump_for_phi("low") == "medium"
    assert bump_for_phi("medium") == "high"
    assert bump_for_phi("high") == "critical"
    assert bump_for_phi("critical") == "critical"


def test_data_exposure_rubric():
    # Public + sensitive port
    assert severity_for_data_exposure(public=True, sensitive_port=True, on_phi=False) == "high"
    assert severity_for_data_exposure(public=True, sensitive_port=True, on_phi=True) == "critical"
    # Public only
    assert severity_for_data_exposure(public=True, sensitive_port=False, on_phi=False) == "medium"
    assert severity_for_data_exposure(public=True, sensitive_port=False, on_phi=True) == "high"
    # Sensitive port only (internal)
    assert severity_for_data_exposure(public=False, sensitive_port=True, on_phi=False) == "medium"
    # Neither
    assert severity_for_data_exposure(public=False, sensitive_port=False, on_phi=False) == "low"
