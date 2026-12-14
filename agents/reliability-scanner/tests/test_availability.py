# SPDX-License-Identifier: BUSL-1.1
class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, instances):
        self._i = instances

    def get_paginator(self, name):
        assert name == "describe_db_instances"
        return _FakePaginator([{"DBInstances": self._i}])


def test_rds_single_az_is_medium():
    from reliability_scanner.scanners import scan_rds_multi_az

    rds = _FakeRDS([{"DBInstanceIdentifier": "prod-db", "Engine": "postgres", "MultiAZ": False}])
    findings = scan_rds_multi_az("us-east-1", rds)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["prod-db"]


def test_rds_multi_az_and_aurora_skipped():
    from reliability_scanner.scanners import scan_rds_multi_az

    rds = _FakeRDS(
        [
            {"DBInstanceIdentifier": "ok", "Engine": "postgres", "MultiAZ": True},
            {"DBInstanceIdentifier": "aur", "Engine": "aurora-mysql", "MultiAZ": False},
        ]
    )
    assert scan_rds_multi_az("us-east-1", rds) == []


def test_rds_neptune_and_docdb_instances_are_skipped():
    """DescribeDBInstances also returns Neptune and DocumentDB instances, and for both engines
    the availability posture is the cluster's. Flagging them produced a finding whose
    remediation names an RDS console page and an `aws rds` command that do not exist for
    either service."""
    from reliability_scanner.scanners import scan_rds_multi_az

    rds = _FakeRDS(
        [
            {"DBInstanceIdentifier": "graph", "Engine": "neptune", "MultiAZ": False},
            {"DBInstanceIdentifier": "docs", "Engine": "docdb", "MultiAZ": False},
        ]
    )
    assert scan_rds_multi_az("us-east-1", rds) == []


def test_rds_multi_az_db_cluster_members_are_skipped():
    """A non-Aurora Multi-AZ DB cluster's members carry Engine mysql or postgres and a
    DBClusterIdentifier. The cluster is 3-AZ by construction, so flagging its writer and two
    readers as single-AZ says the opposite of the truth, and modify-db-instance is not a valid
    operation against those identifiers."""
    from reliability_scanner.scanners import scan_rds_multi_az

    rds = _FakeRDS(
        [
            {
                "DBInstanceIdentifier": "maz-writer",
                "Engine": "postgres",
                "MultiAZ": False,
                "DBClusterIdentifier": "my-multi-az-cluster",
            }
        ]
    )
    assert scan_rds_multi_az("us-east-1", rds) == []


def test_a_standalone_single_az_instance_is_still_flagged():
    """The negative control: the check still has to do its job for the deployment shape it is
    actually about, a plain Multi-AZ DB INSTANCE."""
    from reliability_scanner.scanners import scan_rds_multi_az

    rds = _FakeRDS([{"DBInstanceIdentifier": "prod-db", "Engine": "postgres", "MultiAZ": False}])
    findings = scan_rds_multi_az("us-east-1", rds)
    assert len(findings) == 1 and findings[0].resource.ids == ["prod-db"]


class _FakeElastiCache:
    def __init__(self, groups):
        self._g = groups

    def get_paginator(self, name):
        assert name == "describe_replication_groups"
        return _FakePaginator([{"ReplicationGroups": self._g}])


def test_elasticache_no_failover_is_medium():
    from reliability_scanner.scanners import scan_elasticache_failover

    ec = _FakeElastiCache([{"ReplicationGroupId": "rg1", "AutomaticFailover": "disabled"}])
    findings = scan_elasticache_failover("us-east-1", ec)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["rg1"]


def test_elasticache_failover_enabled_is_empty():
    from reliability_scanner.scanners import scan_elasticache_failover

    ec = _FakeElastiCache([{"ReplicationGroupId": "rg1", "AutomaticFailover": "enabled"}])
    assert scan_elasticache_failover("us-east-1", ec) == []


class _FakeASG:
    def __init__(self, groups):
        self._g = groups

    def get_paginator(self, name):
        assert name == "describe_auto_scaling_groups"
        return _FakePaginator([{"AutoScalingGroups": self._g}])


def test_asg_min_size_one_is_medium():
    from reliability_scanner.scanners import scan_asg_resilience

    asg = _FakeASG(
        [
            {
                "AutoScalingGroupName": "web",
                "MinSize": 1,
                "AvailabilityZones": ["us-east-1a", "us-east-1b"],
            }
        ]
    )
    findings = scan_asg_resilience("us-east-1", asg)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["web"]


def test_asg_single_az_is_medium():
    from reliability_scanner.scanners import scan_asg_resilience

    asg = _FakeASG(
        [{"AutoScalingGroupName": "web", "MinSize": 2, "AvailabilityZones": ["us-east-1a"]}]
    )
    findings = scan_asg_resilience("us-east-1", asg)
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_asg_resilient_is_empty():
    from reliability_scanner.scanners import scan_asg_resilience

    asg = _FakeASG(
        [
            {
                "AutoScalingGroupName": "web",
                "MinSize": 2,
                "AvailabilityZones": ["us-east-1a", "us-east-1b"],
            }
        ]
    )
    assert scan_asg_resilience("us-east-1", asg) == []


class _FakeELB:
    def __init__(self, lbs):
        self._lbs = lbs

    def get_paginator(self, name):
        assert name == "describe_load_balancers"
        return _FakePaginator([{"LoadBalancers": self._lbs}])


def test_elb_single_az_is_medium():
    from reliability_scanner.scanners import scan_elb_single_az

    elbv2 = _FakeELB(
        [
            {
                "LoadBalancerName": "app",
                "LoadBalancerArn": "arn:app",
                "AvailabilityZones": [{"ZoneName": "us-east-1a"}],
            }
        ]
    )
    findings = scan_elb_single_az("us-east-1", elbv2)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["arn:app"]


def test_elb_multi_az_is_empty():
    from reliability_scanner.scanners import scan_elb_single_az

    elbv2 = _FakeELB(
        [
            {
                "LoadBalancerName": "app",
                "LoadBalancerArn": "arn:app",
                "AvailabilityZones": [{"ZoneName": "us-east-1a"}, {"ZoneName": "us-east-1b"}],
            }
        ]
    )
    assert scan_elb_single_az("us-east-1", elbv2) == []


# --- refused reads are recorded, not passed (#903) ---------------------------------------------


def _client_error(code, op="Describe"):
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code, "Message": code}}, op)


class _RaisingPaginator:
    def __init__(self, err):
        self._err = err

    def paginate(self, **kwargs):
        raise self._err


class _RaisingClient:
    def __init__(self, err):
        self._err = err

    def get_paginator(self, name):
        return _RaisingPaginator(self._err)


def test_elasticache_refused_read_is_recorded():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elasticache_failover

    client = _RaisingClient(_client_error("AccessDenied", "DescribeReplicationGroups"))
    with capture_refusals() as rec:
        assert scan_elasticache_failover("us-east-1", client) == []
    assert rec == {"elasticache:DescribeReplicationGroups": 1}


def test_elasticache_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_elasticache_failover

    client = _RaisingClient(_client_error("ThrottlingException", "DescribeReplicationGroups"))
    with pytest.raises(ClientError):
        scan_elasticache_failover("us-east-1", client)


def test_elb_single_az_refused_read_is_recorded():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elb_single_az

    client = _RaisingClient(_client_error("AccessDenied", "DescribeLoadBalancers"))
    with capture_refusals() as rec:
        assert scan_elb_single_az("us-east-1", client) == []
    assert rec == {"elasticloadbalancing:DescribeLoadBalancers": 1}


def test_elb_single_az_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_elb_single_az

    client = _RaisingClient(_client_error("ThrottlingException", "DescribeLoadBalancers"))
    with pytest.raises(ClientError):
        scan_elb_single_az("us-east-1", client)
