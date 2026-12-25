# SPDX-License-Identifier: Apache-2.0
import pytest

from cost_watchdog import pricing


# --- ld7: RDS storage is not EC2 EBS storage ---------------------------------------------------


def test_rds_storage_is_dearer_than_the_ec2_ebs_gp3_rate():
    """RDS bills provisioned storage under its own SKUs, which bundle the RDS management
    overhead. Pricing it at the EC2 EBS rate understated real recoverable waste by 1.44x at
    the cheapest end."""
    ebs = pricing.ebs_volume_monthly(100, "gp3", "us-east-1")
    rds = pricing.rds_storage_monthly(100, "us-east-1")
    assert rds > ebs
    assert round(rds, 2) == 11.50


def test_multi_az_rds_storage_is_double_single_az():
    """Multi-AZ replicates the storage, so AWS bills it twice."""
    single = pricing.rds_storage_monthly(100, "us-east-1")
    multi = pricing.rds_storage_monthly(100, "us-east-1", multi_az=True)
    assert round(multi, 2) == 23.00
    assert multi == single * 2


def test_multi_az_cluster_storage_is_triple_single_az():
    """A Multi-AZ DB cluster has two readable standbys, so three copies."""
    cluster = pricing.rds_storage_monthly(100, "us-east-1", cluster_member=True)
    assert round(cluster, 2) == 34.50


def test_cluster_member_wins_over_multi_az():
    """A cluster member can carry both signals; the cluster rate is the specific one."""
    assert pricing.rds_storage_monthly(
        100, "us-east-1", multi_az=True, cluster_member=True
    ) == pricing.rds_storage_monthly(100, "us-east-1", cluster_member=True)


def test_an_unlisted_region_falls_back_to_the_sourced_rate():
    """Only us-east-1 was measured, and _per_region already falls back to it. Inventing a
    regional premium would be worse than a known, documented fallback."""
    assert pricing.rds_storage_monthly(100, "eu-west-1") == pricing.rds_storage_monthly(
        100, "us-east-1"
    )


# --- ld8: gp2-to-gp3 savings must net out the extra IOPS -------------------------------------


def test_a_small_gp2_volume_keeps_the_full_capacity_saving():
    """Under 1,000 GiB a gp2 volume's baseline is inside gp3's free 3,000 IOPS, so nothing is
    netted out and the figure is unchanged."""
    assert round(pricing.gp2_to_gp3_savings_monthly(500, "us-east-1"), 2) == 10.00


def test_a_large_gp2_volume_saves_less_than_the_naive_capacity_delta():
    """gp2 delivers 3 IOPS/GiB, so a 2,000 GiB volume has 6,000 baseline IOPS and needs 3,000
    provisioned on gp3 at $0.005 each to keep the same performance. The old figure counted only
    the GB-month delta and overstated the saving."""
    naive = 2000 * (0.10 - 0.08)
    actual = pricing.gp2_to_gp3_savings_monthly(2000, "us-east-1")
    assert actual < naive
    assert round(actual, 2) == round(naive - 3000 * 0.005, 2)


def test_the_gp2_iops_baseline_is_capped_at_sixteen_thousand():
    """gp2's baseline stops at 16,000 IOPS however large the volume, so the adjustment stops
    growing too."""
    huge = pricing.gp2_to_gp3_savings_monthly(20000, "us-east-1")
    naive = 20000 * (0.10 - 0.08)
    assert round(naive - huge, 2) == round((16000 - 3000) * 0.005, 2)


def test_the_saving_never_goes_negative_for_a_realistic_volume():
    for size in (1, 100, 1000, 2000, 8000, 16000, 20000):
        assert pricing.gp2_to_gp3_savings_monthly(size, "us-east-1") > 0


# --- ld13: a DMS replication instance is priced by its class ----------------------------------


def test_dms_classes_are_priced_differently():
    """instance_class was accepted and never read, so an idle dms.r5.xlarge was reported as if
    it were an idle dms.t3.medium, roughly 4.7x too low."""
    t3 = pricing.dms_replication_instance_monthly("dms.t3.medium", "us-east-1")
    r5 = pricing.dms_replication_instance_monthly("dms.r5.xlarge", "us-east-1")
    c5 = pricing.dms_replication_instance_monthly("dms.c5.large", "us-east-1")
    assert r5 > c5 > t3
    assert round(r5 / t3, 1) == 4.7


def test_an_unknown_dms_class_falls_back_to_the_cheapest_sourced_rate():
    """Under-reporting is the safe direction for an unrecognised future class."""
    unknown = pricing.dms_replication_instance_monthly("dms.x9.enormous", "us-east-1")
    assert unknown == pricing.dms_replication_instance_monthly("dms.t3.medium", "us-east-1")


# --- RDS instances: one sourced rate per family, scaled by size --------------------------------


@pytest.mark.parametrize(
    ("instance_class", "engine", "hourly"),
    [
        ("db.t4g.micro", "postgres", 0.016),
        ("db.r6g.2xlarge", "postgres", 0.899),
        ("db.r6g.2xlarge", "mysql", 0.859),
        ("db.r6g.2xlarge", "mariadb", 0.859),
        ("db.r6g.2xlarge", "aurora-postgresql", 1.038),
        ("db.r6g.2xlarge", "aurora-mysql", 1.038),
        ("db.m5.large", "postgres", 0.178),
        ("db.m8g.48xlarge", "postgres", 16.128),
    ],
)
def test_an_rds_instance_is_priced_at_its_listed_rate(instance_class, engine, hourly):
    """The Single-AZ us-east-1 rates AWS lists for these classes, December 2026."""
    monthly = pricing.rds_instance_monthly(instance_class, engine)
    assert monthly == pytest.approx(hourly * pricing.HOURS_PER_MONTH, rel=0.011)


@pytest.mark.parametrize("engine", ["oracle-ee", "sqlserver-se", "db2-ae", "docdb", "neptune"])
def test_an_engine_without_its_own_rate_gets_the_cheapest_one(engine):
    """Those engines cost at least about this much, before any license, so it under-reports."""
    assert pricing.rds_instance_monthly("db.r5.xlarge", engine) == pricing.rds_instance_monthly(
        "db.r5.xlarge", "mysql"
    )


@pytest.mark.parametrize(
    ("instance_class", "engine"),
    [
        ("db.x99.large", "postgres"),  # a family with no recorded rate
        ("db.m5.large", "aurora-mysql"),  # a family Aurora does not sell
        ("db.serverless", "aurora-mysql"),
        ("db.m7i.metal-24xl", "oracle-ee"),
        ("db.r5.2xlarge.tpc2.mem8x", "oracle-ee"),
        ("", "postgres"),
    ],
)
def test_an_rds_class_with_no_recorded_rate_has_no_price(instance_class, engine):
    """None rather than a guess: the finding says the instance is not counted."""
    assert pricing.rds_instance_monthly(instance_class, engine) is None


def test_every_family_costs_more_on_postgresql_or_the_same():
    """The first column is the fallback for every other engine, so it has to be the lowest."""
    for family, (mysql, postgres, aurora) in pricing._RDS_LARGE_HOUR.items():
        assert 0 < mysql <= postgres, family
        assert aurora is None or aurora > postgres, family


def test_smaller_rds_classes_are_listed_largest_first():
    assert pricing.rds_smaller_classes("db.r6g.2xlarge") == [
        "db.r6g.xlarge",
        "db.r6g.large",
        "db.r6g.medium",
        "db.r6g.small",
        "db.r6g.micro",
    ]
    assert pricing.rds_smaller_classes("db.m4.16xlarge")[:2] == ["db.m4.12xlarge", "db.m4.10xlarge"]


@pytest.mark.parametrize(
    "instance_class", ["db.t4g.micro", "db.serverless", "db.m7i.metal-24xl", ""]
)
def test_a_class_with_no_smaller_size_lists_none(instance_class):
    assert pricing.rds_smaller_classes(instance_class) == []


# --- RDS and Aurora backup storage: a ceiling, so it may never be low --------------------------


@pytest.mark.parametrize(
    ("engine", "region", "rate"),
    [
        ("postgres", "us-east-1", 0.095),
        ("aurora-mysql", "us-east-1", 0.021),
        ("postgres", "eu-central-1", 0.103),
        ("aurora-postgresql", "sa-east-1", 0.037),
    ],
)
def test_backup_storage_is_priced_by_engine_and_region(engine, region, rate):
    assert pricing.rds_backup_monthly(100, engine, region) == pytest.approx(100 * rate)


def test_backup_storage_in_an_unlisted_region_takes_the_highest_rate():
    """The figure is quoted as "at most", so an unknown region must not come out low."""
    for engine in ("postgres", "aurora-mysql"):
        unknown = pricing.rds_backup_monthly(100, engine, "xx-nowhere-1")
        assert all(
            unknown >= pricing.rds_backup_monthly(100, engine, region)
            for region in pricing._RDS_BACKUP_GB_MO
        )


# --- EBS snapshots: a ceiling for the standard tier, a saving for the archive tier --------------


@pytest.mark.parametrize(
    ("region", "standard", "archive"),
    [
        ("us-east-1", 0.05, 0.0125),
        ("us-west-2", 0.05, 0.0125),
        ("eu-west-1", 0.05, 0.0125),
        ("eu-central-1", 0.054, 0.0135),
        ("ap-southeast-2", 0.055, 0.01375),
        ("ap-northeast-1", 0.05, 0.0125),
        ("sa-east-1", 0.068, 0.017),
    ],
)
def test_ebs_snapshots_are_priced_at_the_regions_listed_rates(region, standard, archive):
    assert pricing.ebs_snapshot_monthly(100, region) == pytest.approx(100 * standard)
    assert pricing.ebs_snapshot_archive_monthly(100, region) == pytest.approx(100 * archive)


def test_an_unlisted_place_takes_the_safe_end_of_each_ebs_snapshot_rate():
    """The standard figure is quoted as "at most", so it must not be low. The archive figure is
    booked as a saving, so it must not be high."""
    ceiling = pricing.ebs_snapshot_monthly(100, "xx-nowhere-1")
    saving = pricing.ebs_snapshot_archive_monthly(100, "xx-nowhere-1")
    for region in pricing._EBS_SNAPSHOT_GB_MO:
        assert ceiling >= pricing.ebs_snapshot_monthly(100, region), region
        assert saving <= pricing.ebs_snapshot_archive_monthly(100, region), region


def test_every_archive_rate_is_about_a_quarter_of_the_standard_one():
    """AWS prices the two together, so a row out of line is a typing mistake."""
    for region, (standard, archive) in pricing._EBS_SNAPSHOT_GB_MO.items():
        assert archive == pytest.approx(standard / 4, rel=0.015), region
