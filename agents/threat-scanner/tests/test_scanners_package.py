# SPDX-License-Identifier: Apache-2.0
def test_package_reexports_all_scanners():
    from threat_scanner import scanners

    for name in [
        "scan_guardduty_threats",
        "scan_inspector_vulnerabilities",
        "scan_securityhub_controls",
    ]:
        assert callable(getattr(scanners, name)), name


def test_legacy_direct_import_still_works():
    from threat_scanner.scanners import scan_guardduty_threats, scan_securityhub_controls

    assert callable(scan_guardduty_threats) and callable(scan_securityhub_controls)
