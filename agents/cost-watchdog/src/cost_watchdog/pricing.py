# SPDX-License-Identifier: Apache-2.0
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

# EBS snapshot storage, USD per GB-month, as (standard tier, archive tier).
# Source: AWS Pricing API, AmazonEC2, productFamily=Storage Snapshot (EBS:SnapshotUsage and
# EBS:SnapshotArchiveStorage), queried 2026-12-22 (rates effective 2026-12-01).
_EBS_SNAPSHOT_GB_MO = {
    "af-south-1": (0.0595, 0.0148),
    "ap-east-1": (0.055, 0.01375),
    "ap-east-2": (0.045, 0.01125),
    "ap-northeast-1": (0.05, 0.0125),
    "ap-northeast-2": (0.05, 0.0125),
    "ap-northeast-3": (0.05, 0.0125),
    "ap-south-1": (0.05, 0.0125),
    "ap-south-2": (0.05, 0.0125),
    "ap-southeast-1": (0.05, 0.0125),
    "ap-southeast-2": (0.055, 0.01375),
    "ap-southeast-3": (0.05, 0.0125),
    "ap-southeast-4": (0.055, 0.01375),
    "ap-southeast-5": (0.045, 0.0113),
    "ap-southeast-6": (0.0577, 0.0144),
    "ap-southeast-7": (0.045, 0.0113),
    "ca-central-1": (0.055, 0.01375),
    "ca-west-1": (0.055, 0.01375),
    "eu-central-1": (0.054, 0.0135),
    "eu-central-2": (0.059, 0.01475),
    "eu-north-1": (0.0475, 0.011875),
    "eu-south-1": (0.0525, 0.013125),
    "eu-south-2": (0.05, 0.0125),
    "eu-west-1": (0.05, 0.0125),
    "eu-west-2": (0.053, 0.01325),
    "eu-west-3": (0.053, 0.01325),
    "il-central-1": (0.06, 0.015),
    "me-central-1": (0.055, 0.01375),
    "me-south-1": (0.055, 0.01375),
    "mx-central-1": (0.053, 0.0131),
    "sa-east-1": (0.068, 0.017),
    "sa-west-1": (0.055, 0.0137),
    "us-east-1": (0.05, 0.0125),
    "us-east-2": (0.05, 0.0125),
    "us-west-1": (0.055, 0.01375),
    "us-west-2": (0.05, 0.0125),
}
# The highest standard rate listed anywhere: snapshots kept in the Athens Local Zone.
_EBS_SNAPSHOT_HIGHEST_GB_MO = 0.081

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

# RDS On-Demand Single-AZ instance rates: USD per hour for the `large` size of each family, as
# (MySQL and MariaDB, PostgreSQL, Aurora).
# Source: AWS Pricing API, AmazonRDS, us-east-1, queried 2026-12-22 (rates effective 2026-12-01).
# Aurora is the Standard configuration. A family AWS sells no `large` in (m2 and x2iedn, and
# Aurora's r6gd, r6id, r8gd and t2) is scaled from the nearest size it does sell.
#
# One row covers a family because AWS prices a size by its normalization factor: against every size
# listed, `large` scaled by _RDS_SIZE_UNITS is within 1%, or 4.6% for the previous-generation m1, m3
# and r3. Multi-AZ costs twice Single-AZ, so turning it off saves the Single-AZ rate.
#
# Regional variation is not modelled. Against 31 other regions, us-east-1 was the cheapest or level
# for every class but four in eu-south-1 (up to 4% cheaper there), so elsewhere this UNDER-reports:
# the typical rate is 1.2 times this one in eu-central-1 and 1.6 times in sa-east-1.
#
# Every other engine uses the first column, the cheapest. Oracle, SQL Server and Db2 cost at least
# 93% of it before a license and up to several times it with one, so that nearly always under-reports
# too. A family with no row has no price here, and the findings say it is not counted.
RDS_RATES_AS_OF = "December 2026"  # Quoted in the findings, so move it with the rates.
_RDS_LARGE_HOUR: dict[str, tuple[float, float, float | None]] = {
    "m1": (0.23, 0.245, None),
    "m2": (0.165, 0.1725, None),
    "m3": (0.185, 0.195, None),
    "m4": (0.175, 0.182, None),
    "m5": (0.171, 0.178, None),
    "m5d": (0.21, 0.21, None),
    "m6g": (0.152, 0.159, None),
    "m6gd": (0.187, 0.187, None),
    "m6i": (0.171, 0.178, None),
    "m6id": (0.224, 0.224, None),
    "m6idn": (0.295, 0.295, None),
    "m6in": (0.258, 0.258, None),
    "m7g": (0.168, 0.168, None),
    "m7i": (0.178, 0.178, None),
    "m8a": (0.2149, 0.2149, None),
    "m8g": (0.168, 0.168, None),
    "m8gd": (0.1976, 0.1976, None),
    "m9g": (0.183, 0.183, None),
    "r3": (0.24, 0.25, 0.29),
    "r4": (0.24, 0.25, 0.29),
    "r5": (0.24, 0.25, 0.29),
    "r5b": (0.296, 0.296, None),
    "r5d": (0.286, 0.286, None),
    "r6g": (0.215, 0.225, 0.26),
    "r6gd": (0.257, 0.257, 0.312),
    "r6i": (0.24, 0.25, 0.29),
    "r6id": (0.298, 0.298, 0.348),
    "r6idn": (0.388, 0.388, None),
    "r6in": (0.346, 0.346, None),
    "r7g": (0.239, 0.239, 0.276),
    "r7i": (0.25, 0.25, 0.29),
    "r8a": (0.3019, 0.3019, 0.3502),
    "r8g": (0.239, 0.239, 0.276),
    "r8gd": (0.273, 0.273, 0.312),
    "r9g": (0.2402, 0.2402, 0.2774),
    "t2": (0.136, 0.145, 0.164),
    "t3": (0.136, 0.145, 0.164),
    "t4g": (0.129, 0.129, 0.146),
    "x2g": (0.326, 0.326, 0.377),
    "x2iedn": (0.951, 0.951, None),
}

# RDS normalization factors, as in the size-flexible reserved instance table.
# Source: https://docs.aws.amazon.com/AmazonRDS/latest/UserGuide/USER_WorkingWithReservedDBInstances.html
# Smallest first. Not every family sells every size.
_RDS_SIZE_UNITS = {
    "micro": 0.5,
    "small": 1,
    "medium": 2,
    "large": 4,
    "xlarge": 8,
    **{f"{n}xlarge": 8 * n for n in (2, 4, 8, 10, 12, 16, 24, 32, 48)},
}

# Backup storage beyond the free allowance, USD per GB-month, as (RDS, Aurora).
# Source: AWS Pricing API, AmazonRDS, productFamily=Storage Snapshot (ChargedBackupUsage and
# Aurora:BackupUsage), queried 2026-12-22 (rates effective 2026-12-01).
# Listed per region, unlike the instance rates, because it is only ever quoted as "at most": a
# us-east-1 fallback would come out too low, so an unlisted region takes the highest rate instead.
_RDS_BACKUP_GB_MO = {
    "af-south-1": (0.113, 0.025),
    "ap-east-1": (0.095, 0.023),
    "ap-east-2": (0.086, 0.021),
    "ap-northeast-1": (0.095, 0.023),
    "ap-northeast-2": (0.095, 0.023),
    "ap-northeast-3": (0.095, 0.023),
    "ap-south-1": (0.095, 0.023),
    "ap-south-2": (0.095, 0.023),
    "ap-southeast-1": (0.095, 0.023),
    "ap-southeast-2": (0.095, 0.023),
    "ap-southeast-3": (0.095, 0.023),
    "ap-southeast-4": (0.095, 0.023),
    "ap-southeast-5": (0.086, 0.021),
    "ap-southeast-6": (0.1, 0.024),
    "ap-southeast-7": (0.086, 0.021),
    "ca-central-1": (0.105, 0.023),
    "ca-west-1": (0.105, 0.023),
    "eu-central-1": (0.103, 0.023),
    "eu-central-2": (0.1133, 0.0253),
    "eu-north-1": (0.09, 0.02),
    "eu-south-1": (0.1, 0.022),
    "eu-south-2": (0.095, 0.021),
    "eu-west-1": (0.095, 0.021),
    "eu-west-2": (0.1, 0.022),
    "eu-west-3": (0.1, 0.022),
    "il-central-1": (0.105, 0.024),
    "me-central-1": (0.1045, 0.0231),
    "me-south-1": (0.1045, 0.0231),
    "mx-central-1": (0.1, 0.022),
    "sa-east-1": (0.095, 0.037),
    "sa-west-1": (0.1045, 0.0231),
    "us-east-1": (0.095, 0.021),
    "us-east-2": (0.095, 0.021),
    "us-west-1": (0.095, 0.024),
    "us-west-2": (0.095, 0.021),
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


def ebs_snapshot_monthly(size_gb: float, place: str) -> float:
    """The most a standard snapshot can cost a month: its whole size, sharing nothing.

    `place` is the Region or Local Zone that stores it. One with no rate here takes the highest,
    because the figure is quoted as "at most".
    """
    listed = _EBS_SNAPSHOT_GB_MO.get(place)
    return size_gb * (listed[0] if listed else _EBS_SNAPSHOT_HIGHEST_GB_MO)


def ebs_snapshot_archive_monthly(size_gb: float, region: str) -> float:
    """Monthly cost of an archived snapshot, which AWS bills in full.

    A Region with no rate here takes the lowest, because the figure is booked as a saving.
    """
    lowest = min(archive for _, archive in _EBS_SNAPSHOT_GB_MO.values())
    listed = _EBS_SNAPSHOT_GB_MO.get(region)
    return size_gb * (listed[1] if listed else lowest)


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


def _rds_family_and_size(instance_class: str) -> tuple[str, str] | None:
    """The family and size of a class like `db.r6g.2xlarge`, or None for any other shape.

    `db.serverless`, the metal classes and Oracle's `db.r5.2xlarge.tpc2.mem8x` have no size here.
    """
    parts = instance_class.split(".")
    if len(parts) != 3 or parts[2] not in _RDS_SIZE_UNITS:
        return None
    return parts[1], parts[2]


def rds_instance_monthly(instance_class: str, engine: str) -> float | None:
    """Monthly Single-AZ cost of one RDS instance at us-east-1 rates, or None without a rate.

    None and not a fallback rate, so the finding can say the instance is not counted.
    """
    parsed = _rds_family_and_size(instance_class)
    if parsed is None or parsed[0] not in _RDS_LARGE_HOUR:
        return None
    family, size = parsed
    mysql, postgres, aurora = _RDS_LARGE_HOUR[family]
    if engine.startswith("aurora"):
        hourly = aurora
    elif engine == "postgres":
        hourly = postgres
    else:
        hourly = mysql
    if hourly is None:
        return None
    return hourly * _RDS_SIZE_UNITS[size] / _RDS_SIZE_UNITS["large"] * HOURS_PER_MONTH


def rds_smaller_classes(instance_class: str) -> list[str]:
    """Every smaller size of the same family, largest first, whether or not AWS sells it."""
    parsed = _rds_family_and_size(instance_class)
    if parsed is None:
        return []
    family, size = parsed
    sizes = list(_RDS_SIZE_UNITS)
    return [f"db.{family}.{s}" for s in reversed(sizes[: sizes.index(size)])]


def rds_backup_monthly(size_gb: float, engine: str, region: str) -> float:
    """Monthly cost of RDS or Aurora backup storage, before the free allowance."""
    column = 1 if engine.startswith("aurora") else 0
    highest = max(rates[column] for rates in _RDS_BACKUP_GB_MO.values())
    rate = _RDS_BACKUP_GB_MO[region][column] if region in _RDS_BACKUP_GB_MO else highest
    return size_gb * rate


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
