# SPDX-License-Identifier: Apache-2.0
def test_package_reexports_all_scanners():
    from security_scanner import scanners

    for name in [
        "scan_cloudtrail_posture",
        "scan_guardduty_enabled",
        "scan_guardduty_feature_coverage",
        "scan_vpc_flow_logs_coverage",
        "scan_config_recorder_status",
        "scan_access_analyzer_enabled",
        "scan_detection_coverage_map",
        "scan_sg_internet_exposure",
        "scan_ec2_imdsv1",
        "scan_elb_tls_policies",
        "scan_rds_security_posture",
        "scan_kms_no_rotation",
        "scan_s3_posture",
        "scan_ecr_posture",
        "scan_public_ebs_snapshots",
        "scan_public_rds_snapshots",
        "scan_public_amis",
        "scan_resource_policy_exposure",
        "scan_coverage_gap",
    ]:
        assert callable(getattr(scanners, name)), name


def test_legacy_direct_import_still_works():
    from security_scanner.scanners import scan_cloudtrail_posture, scan_s3_posture

    assert callable(scan_cloudtrail_posture) and callable(scan_s3_posture)
