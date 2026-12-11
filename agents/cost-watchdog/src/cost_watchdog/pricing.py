# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

HOURS_PER_MONTH = 730

# AWS resource pricing. Captured 2026-05-01.
# Source: https://aws.amazon.com/<service>/pricing/ for each region. Sa-east-1 generally ~30-50%
# more expensive than us-east-1/us-east-2 (which match each other for most resources here).
# Update when re-verifying pricing or when AWS publishes changes.

_EBS_GP3_GB_MO = {
    "us-east-1": 0.08,
    "us-east-2": 0.08,
    "sa-east-1": 0.108,
}

_EBS_GP2_GB_MO = {
    "us-east-1": 0.10,
    "us-east-2": 0.10,
    "sa-east-1": 0.135,
}

_EBS_SNAPSHOT_GB_MO = {
    "us-east-1": 0.05,
    "us-east-2": 0.05,
    "sa-east-1": 0.0688,
}

_EIP_IDLE_HOUR = {
    "us-east-1": 0.005,
    "us-east-2": 0.005,
    "sa-east-1": 0.005,
}

_ALB_BASE_HOUR = {
    "us-east-1": 0.0225,
    "us-east-2": 0.0225,
    "sa-east-1": 0.0270,
}

_NLB_BASE_HOUR = {
    "us-east-1": 0.0225,
    "us-east-2": 0.0225,
    "sa-east-1": 0.0288,
}

_NAT_GW_HOUR = {
    "us-east-1": 0.045,
    "us-east-2": 0.045,
    "sa-east-1": 0.054,
}

_CW_LOG_STORAGE_GB_MO = {
    "us-east-1": 0.03,
    "us-east-2": 0.03,
    "sa-east-1": 0.044,
}

_CW_ALARM_MO = {
    "us-east-1": 0.10,
    "us-east-2": 0.10,
    "sa-east-1": 0.10,
}

_TRANSFER_FAMILY_PROTOCOL_HOUR = {
    "us-east-1": 0.30,
    "us-east-2": 0.30,
    "sa-east-1": 0.39,
}

# DMS replication-instance On-Demand rates, USD/hour.
# Source: AWS Pricing API, AWSDatabaseMigrationSvc, us-east-1, queried 2026-09-11
# (rates effective 2025-11-01). Only the three classes confirmed against the live API are
# listed; an unrecognised class falls back to the t3.medium rate, the cheapest of the three,
# so an unknown future class UNDER-reports rather than over-reports.
#
# Regional variation is not modelled, because per-class rates were sourced for us-east-1 only.
# The previous table carried a sa-east-1 t3.medium premium that is no longer applied, which
# under-states that one region slightly. That is the safe direction and is preferred to
# inventing per-class regional numbers.
_DMS_INSTANCE_HOUR = {
    "dms.t3.medium": 0.0745,
    "dms.c5.large": 0.119,
    "dms.r5.xlarge": 0.353,
}
_DMS_FALLBACK_HOUR = 0.0745

# RDS provisioned gp3 storage, USD per GB-month. NOT the EC2 EBS gp3 rate: RDS bills storage
# under its own SKUs, which bundle the RDS management overhead, and Multi-AZ replicates the
# storage (twice for a Multi-AZ instance, three times for a Multi-AZ DB cluster's readable
# standbys).
# Source: AWS Pricing API, AmazonRDS, us-east-1, databaseEngine=MySQL,
# volumeType=General Purpose-GP3, queried 2026-09-11 (rates effective 2026-09-01).
# us-east-1 only; _per_region falls back to it for every other region.
_RDS_GP3_GB_MO = {
    "single_az": {"us-east-1": 0.115},
    "multi_az": {"us-east-1": 0.23},
    "multi_az_cluster": {"us-east-1": 0.345},
}

_GLOBAL_ACCELERATOR_HOUR = 0.025
# ACM Private CA monthly cost by UsageMode. ListCertificateAuthorities already returns
# UsageMode, so this needs no extra call.
# Source: https://aws.amazon.com/private-ca/pricing/ . Verified 2026-09-11.
_PRIVATE_CA_MONTHLY = {
    "GENERAL_PURPOSE": 400.00,
    "SHORT_LIVED_CERTIFICATE": 50.00,
}
_WAF_WEBACL_MONTHLY = 5.00


def _per_region(table: dict[str, float], region: str) -> float:
    return table.get(region, table["us-east-1"])


def ebs_volume_monthly(size_gb: int, volume_type: str, region: str) -> float:
    if volume_type == "gp3":
        return size_gb * _per_region(_EBS_GP3_GB_MO, region)
    if volume_type == "gp2":
        return size_gb * _per_region(_EBS_GP2_GB_MO, region)
    return size_gb * _per_region(_EBS_GP3_GB_MO, region)


def ebs_snapshot_monthly(size_gb: int, region: str) -> float:
    return size_gb * _per_region(_EBS_SNAPSHOT_GB_MO, region)


# gp3 includes 3,000 IOPS and 125 MiB/s; beyond that AWS bills $0.005 per provisioned
# IOPS-month and $0.04 per provisioned MiB/s-month. gp2 delivers 3 IOPS/GiB, capped at 16,000.
# Source: https://docs.aws.amazon.com/prescriptive-guidance/latest/optimize-costs-microsoft-workloads/ebs-migrate-gp2-gp3.html
# Verified 2026-09-11.
_GP3_FREE_IOPS = 3000
_GP3_IOPS_MO = 0.005
_GP2_IOPS_PER_GIB = 3
_GP2_MAX_IOPS = 16000


def gp2_to_gp3_savings_monthly(size_gb: int, region: str) -> float:
    """Monthly saving from migrating one gp2 volume to gp3.

    Nets out the EXTRA gp3 IOPS the volume needs to keep the performance gp2 gave it for free.
    gp2 delivers 3 IOPS/GiB (capped at 16,000) while gp3 includes 3,000, so anything over
    1,000 GiB pays the difference. The old figure counted only the GB-month capacity delta and
    overstated the saving for every large volume.

    The THROUGHPUT half of the same adjustment is deliberately NOT applied: gp2's
    throughput-by-size behaviour is documented only as a range ("128 to 250 MiB/s depending on
    volume size"), not as a table anyone can implement from, so the $0.04 per provisioned
    MiB/s-month above gp3's free 125 is not computed. That leaves this figure slightly
    optimistic for volumes between roughly 170 GiB and 1,000 GiB, which the finding's own
    description already discloses. Deferred under the release's "ship what is sourced" rule.
    """
    gp2 = _per_region(_EBS_GP2_GB_MO, region)
    gp3 = _per_region(_EBS_GP3_GB_MO, region)
    capacity_saving = size_gb * (gp2 - gp3)
    gp2_baseline_iops = min(_GP2_IOPS_PER_GIB * size_gb, _GP2_MAX_IOPS)
    extra_iops = max(gp2_baseline_iops - _GP3_FREE_IOPS, 0)
    return capacity_saving - extra_iops * _GP3_IOPS_MO


def eip_idle_monthly(region: str) -> float:
    return _per_region(_EIP_IDLE_HOUR, region) * HOURS_PER_MONTH


def alb_base_monthly(region: str) -> float:
    return _per_region(_ALB_BASE_HOUR, region) * HOURS_PER_MONTH


def nlb_base_monthly(region: str) -> float:
    return _per_region(_NLB_BASE_HOUR, region) * HOURS_PER_MONTH


def nat_gateway_base_monthly(region: str) -> float:
    return _per_region(_NAT_GW_HOUR, region) * HOURS_PER_MONTH


def cw_log_storage_monthly(stored_bytes: int, region: str) -> float:
    gb = stored_bytes / (1024**3)
    return gb * _per_region(_CW_LOG_STORAGE_GB_MO, region)


def cw_alarm_monthly(region: str) -> float:
    return _per_region(_CW_ALARM_MO, region)


def transfer_family_monthly(num_protocols: int, region: str) -> float:
    return _per_region(_TRANSFER_FAMILY_PROTOCOL_HOUR, region) * HOURS_PER_MONTH * num_protocols


def dms_replication_instance_monthly(instance_class: str, region: str) -> float:
    """Monthly cost of one DMS replication instance, by class.

    `instance_class` used to be accepted and never read, so every instance was priced at the
    t3.medium rate and an idle dms.r5.xlarge was reported as roughly 4.7x cheaper than it is.
    `region` is kept for call-site compatibility and is not read: per-class rates were sourced
    for us-east-1 only (see _DMS_INSTANCE_HOUR).
    """
    return _DMS_INSTANCE_HOUR.get(instance_class, _DMS_FALLBACK_HOUR) * HOURS_PER_MONTH


def rds_storage_monthly(
    size_gb: float, region: str, *, multi_az: bool = False, cluster_member: bool = False
) -> float:
    """Monthly cost of RDS provisioned gp3 storage.

    Three rates, because RDS replicates the storage with the deployment: a Multi-AZ instance
    keeps two copies and a Multi-AZ DB cluster three. `cluster_member` wins over `multi_az`
    when both are set, since it is the more specific deployment shape.
    """
    if cluster_member:
        table = _RDS_GP3_GB_MO["multi_az_cluster"]
    elif multi_az:
        table = _RDS_GP3_GB_MO["multi_az"]
    else:
        table = _RDS_GP3_GB_MO["single_az"]
    return size_gb * _per_region(table, region)


def global_accelerator_monthly() -> float:
    return _GLOBAL_ACCELERATOR_HOUR * HOURS_PER_MONTH


def private_ca_monthly(usage_mode: str = "GENERAL_PURPOSE") -> float:
    """Monthly cost of one ACM Private CA, by UsageMode.

    An unrecognised mode falls back to the general-purpose rate, which is the more expensive
    of the two and therefore the safe direction for an inventory figure: a future mode we do
    not know about is over-stated rather than under-stated.
    """
    return _PRIVATE_CA_MONTHLY.get(usage_mode, _PRIVATE_CA_MONTHLY["GENERAL_PURPOSE"])


def waf_webacl_monthly() -> float:
    return _WAF_WEBACL_MONTHLY


# Directory Service per-region monthly cost. Sa-east-1 ~30% premium.
_DS_COST = {
    ("MicrosoftAD", "Standard"): {"us-east-1": 73.00, "us-east-2": 73.00, "sa-east-1": 95.00},
    ("MicrosoftAD", "Enterprise"): {"us-east-1": 292.00, "us-east-2": 292.00, "sa-east-1": 379.60},
    ("SimpleAD", "Small"): {"us-east-1": 36.50, "us-east-2": 36.50, "sa-east-1": 47.45},
    ("SimpleAD", "Large"): {"us-east-1": 109.50, "us-east-2": 109.50, "sa-east-1": 142.35},
    ("ADConnector", "Small"): {"us-east-1": 36.50, "us-east-2": 36.50, "sa-east-1": 47.45},
    ("ADConnector", "Large"): {"us-east-1": 109.50, "us-east-2": 109.50, "sa-east-1": 142.35},
}


def directory_service_monthly(
    directory_type: str, edition_or_size: str | None, region: str
) -> float:
    key = (
        directory_type,
        edition_or_size or ("Standard" if directory_type == "MicrosoftAD" else "Small"),
    )
    table = _DS_COST.get(key)
    if not table:
        return 73.00
    return table.get(region, table["us-east-1"])
