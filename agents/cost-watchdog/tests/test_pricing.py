# SPDX-License-Identifier: BUSL-1.1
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
