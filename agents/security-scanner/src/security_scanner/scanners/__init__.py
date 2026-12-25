# SPDX-License-Identifier: Apache-2.0
"""Guardrail Auditor scanners package. Domain membership lives in runner._build_plan."""

from ._common import _candidate, SENSITIVE_PORTS
from .detection import (
    scan_cloudtrail_posture,
    scan_guardduty_enabled,
    scan_guardduty_feature_coverage,
    scan_vpc_flow_logs_coverage,
    scan_config_recorder_status,
    scan_access_analyzer_enabled,
    scan_detection_coverage_map,
)
from .network import (
    scan_sg_internet_exposure,
    scan_ec2_imdsv1,
    scan_elb_tls_policies,
    scan_apigateway_tls_policy,
)
from .encryption import (
    scan_rds_security_posture,
    scan_kms_no_rotation,
    scan_s3_posture,
    scan_ecr_posture,
    scan_elasticache_transit_encryption,
)
from .data_exposure import (
    scan_public_ebs_snapshots,
    scan_public_rds_snapshots,
    scan_public_amis,
    scan_resource_policy_exposure,
)
from .coverage import scan_coverage_gap

__all__ = [
    "_candidate",
    "SENSITIVE_PORTS",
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
    "scan_apigateway_tls_policy",
    "scan_rds_security_posture",
    "scan_kms_no_rotation",
    "scan_s3_posture",
    "scan_ecr_posture",
    "scan_elasticache_transit_encryption",
    "scan_public_ebs_snapshots",
    "scan_public_rds_snapshots",
    "scan_public_amis",
    "scan_resource_policy_exposure",
    "scan_coverage_gap",
]
