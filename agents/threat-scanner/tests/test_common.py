# SPDX-License-Identifier: Apache-2.0
from threat_scanner.scanners._common import (
    guardduty_severity,
    inspector_severity,
    securityhub_severity,
    stable_id,
)


def test_guardduty_severity_bands():
    assert guardduty_severity(9.0) == "critical"
    assert guardduty_severity(8.9) == "high"
    assert guardduty_severity(7.0) == "high"
    assert guardduty_severity(4.0) == "medium"
    assert guardduty_severity(0.1) == "low"


def test_inspector_severity_map():
    assert inspector_severity("CRITICAL") == "critical"
    assert inspector_severity("high") == "high"
    assert inspector_severity("UNTRIAGED") == "info"
    assert inspector_severity("") == "info"


def test_securityhub_severity_map():
    assert securityhub_severity("HIGH") == "high"
    assert securityhub_severity("INFORMATIONAL") == "info"
    assert securityhub_severity("bogus") == "info"


def test_stable_id_is_deterministic_and_prefixed():
    a = stable_id("threat-gd", "Recon:EC2/Portscan", "instance:i-1", "us-east-1")
    b = stable_id("threat-gd", "Recon:EC2/Portscan", "instance:i-1", "us-east-1")
    assert a == b
    assert a.startswith("threat-gd-")
    assert stable_id("threat-gd", "x") != stable_id("threat-gd", "y")
