# SPDX-License-Identifier: Apache-2.0
"""Sunset Scanner scanners package. Family membership lives in runner._build_plan."""

from ._common import _candidate, looks_prod, looks_regulated, signals_for
from .certificate import scan_rds_ca_expiry
from .engine import (
    scan_elasticache_engine_eol,
    scan_eks_version_eol,
    scan_msk_version_eol,
    scan_opensearch_engine_eol,
    scan_rds_engine_eol,
)
from .generation import scan_ec2_prev_generation
from .maintenance import (
    scan_aws_health_deprecations,
    scan_ec2_scheduled_events,
    scan_elasticache_required_updates,
    scan_rds_pending_maintenance,
)
from .runtime import scan_lambda_runtimes

__all__ = [
    "_candidate",
    "looks_prod",
    "looks_regulated",
    "signals_for",
    "scan_lambda_runtimes",
    "scan_rds_engine_eol",
    "scan_rds_ca_expiry",
    "scan_elasticache_engine_eol",
    "scan_eks_version_eol",
    "scan_opensearch_engine_eol",
    "scan_msk_version_eol",
    "scan_ec2_prev_generation",
    "scan_rds_pending_maintenance",
    "scan_ec2_scheduled_events",
    "scan_elasticache_required_updates",
    "scan_aws_health_deprecations",
]
