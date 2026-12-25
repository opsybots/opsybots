# SPDX-License-Identifier: Apache-2.0
from security_scanner.severity import looks_phi_adjacent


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
