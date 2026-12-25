# SPDX-License-Identifier: Apache-2.0
from sunset_scanner.scanners.generation import scan_ec2_prev_generation


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeEC2:
    def __init__(self, reservations):
        self._r = reservations

    def get_paginator(self, name):
        assert name == "describe_instances"
        return _FakePaginator([{"Reservations": self._r}])


FAMILIES = frozenset({"m3", "t1"})


def _res(instances):
    return [{"Instances": instances}]


def test_prev_gen_instance_is_low_advisory():
    ec2 = _FakeEC2(
        _res([{"InstanceId": "i-1", "InstanceType": "m3.large", "State": {"Name": "running"}}])
    )
    findings = scan_ec2_prev_generation("us-east-1", ec2, families=FAMILIES)
    assert len(findings) == 1
    f = findings[0]
    assert (
        f.severity == "low" and f.metadata["days_until"] is None and f.metadata["forced"] is False
    )
    assert f.resource.ids == ["i-1"]


def test_current_gen_instance_is_empty():
    ec2 = _FakeEC2(
        _res([{"InstanceId": "i-2", "InstanceType": "m6i.large", "State": {"Name": "running"}}])
    )
    assert scan_ec2_prev_generation("us-east-1", ec2, families=FAMILIES) == []


def test_terminated_instances_skipped():
    ec2 = _FakeEC2(
        _res([{"InstanceId": "i-3", "InstanceType": "m3.large", "State": {"Name": "terminated"}}])
    )
    assert scan_ec2_prev_generation("us-east-1", ec2, families=FAMILIES) == []


def test_groups_by_family():
    ec2 = _FakeEC2(
        _res(
            [
                {"InstanceId": "a", "InstanceType": "m3.large", "State": {"Name": "running"}},
                {"InstanceId": "b", "InstanceType": "m3.xlarge", "State": {"Name": "running"}},
                {"InstanceId": "c", "InstanceType": "t1.micro", "State": {"Name": "running"}},
            ]
        )
    )
    findings = scan_ec2_prev_generation("us-east-1", ec2, families=FAMILIES)
    assert len(findings) == 2  # one per family (m3, t1)


def test_d2_is_no_longer_flagged_against_the_real_table():
    """D2 is current generation on AWS's storage-optimized page."""
    from sunset_scanner.eol_tables import PREV_GEN_EC2_FAMILIES

    ec2 = _FakeEC2(
        _res([{"InstanceId": "i-1", "InstanceType": "d2.xlarge", "State": {"Name": "running"}}])
    )
    assert scan_ec2_prev_generation("us-east-1", ec2, families=PREV_GEN_EC2_FAMILIES) == []


def test_the_six_newly_listed_families_are_flagged_against_the_real_table():
    """c4 and r4 in particular are common on long-running reserved-instance fleets."""
    from sunset_scanner.eol_tables import PREV_GEN_EC2_FAMILIES

    for itype in ("a1.large", "c4.large", "r4.large", "g3.4xlarge", "p3.2xlarge", "p3dn.24xlarge"):
        ec2 = _FakeEC2(
            _res([{"InstanceId": "i-1", "InstanceType": itype, "State": {"Name": "running"}}])
        )
        findings = scan_ec2_prev_generation("us-east-1", ec2, families=PREV_GEN_EC2_FAMILIES)
        assert len(findings) == 1, itype
