# SPDX-License-Identifier: BUSL-1.1
class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeRDS:
    def __init__(self, instances=None, clusters=None):
        self._i = instances or []
        self._c = clusters or []

    def get_paginator(self, name):
        if name == "describe_db_instances":
            return _FakePaginator([{"DBInstances": self._i}])
        if name == "describe_db_clusters":
            return _FakePaginator([{"DBClusters": self._c}])
        raise AssertionError(name)


def test_rds_without_deletion_protection_is_medium():
    from reliability_scanner.scanners import scan_rds_deletion_protection

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "db1", "Engine": "postgres", "DeletionProtection": False}
        ]
    )
    findings = scan_rds_deletion_protection("us-east-1", rds)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["db1"]


def test_rds_with_deletion_protection_is_empty():
    from reliability_scanner.scanners import scan_rds_deletion_protection

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "db1", "Engine": "postgres", "DeletionProtection": True}
        ]
    )
    assert scan_rds_deletion_protection("us-east-1", rds) == []


def test_rds_deletion_protection_skips_neptune_and_docdb():
    from reliability_scanner.scanners import scan_rds_deletion_protection

    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "graph", "Engine": "neptune", "DeletionProtection": False},
            {"DBInstanceIdentifier": "docs", "Engine": "docdb", "DeletionProtection": False},
        ],
        clusters=[
            {"DBClusterIdentifier": "graph-cl", "Engine": "neptune", "DeletionProtection": False},
            {"DBClusterIdentifier": "docs-cl", "Engine": "docdb", "DeletionProtection": False},
        ],
    )
    assert scan_rds_deletion_protection("us-east-1", rds) == []


def test_rds_deletion_protection_skips_multi_az_cluster_members():
    from reliability_scanner.scanners import scan_rds_deletion_protection

    rds = _FakeRDS(
        instances=[
            {
                "DBInstanceIdentifier": "maz-writer",
                "Engine": "postgres",
                "DeletionProtection": False,
                "DBClusterIdentifier": "maz",
            }
        ],
        clusters=[{"DBClusterIdentifier": "maz", "Engine": "postgres", "DeletionProtection": True}],
    )
    assert scan_rds_deletion_protection("us-east-1", rds) == []


class _FakeELB:
    def __init__(self, lbs, attrs):
        self._lbs = lbs
        self._attrs = attrs  # dict arn -> [{"Key","Value"}]

    def get_paginator(self, name):
        assert name == "describe_load_balancers"
        return _FakePaginator([{"LoadBalancers": self._lbs}])

    def describe_load_balancer_attributes(self, LoadBalancerArn):
        return {"Attributes": self._attrs.get(LoadBalancerArn, [])}


def test_elb_without_deletion_protection_is_low():
    from reliability_scanner.scanners import scan_elb_deletion_protection

    elbv2 = _FakeELB(
        [{"LoadBalancerName": "app", "LoadBalancerArn": "arn:app"}],
        {"arn:app": [{"Key": "deletion_protection.enabled", "Value": "false"}]},
    )
    findings = scan_elb_deletion_protection("us-east-1", elbv2)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["arn:app"]


def test_elb_with_deletion_protection_is_empty():
    from reliability_scanner.scanners import scan_elb_deletion_protection

    elbv2 = _FakeELB(
        [{"LoadBalancerName": "app", "LoadBalancerArn": "arn:app"}],
        {"arn:app": [{"Key": "deletion_protection.enabled", "Value": "true"}]},
    )
    assert scan_elb_deletion_protection("us-east-1", elbv2) == []


class _FakeDynamo:
    def __init__(self, tables, descs):
        self._tables = tables
        self._descs = descs  # dict name -> DeletionProtectionEnabled bool

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._tables}])

    def describe_table(self, TableName):
        return {"Table": {"DeletionProtectionEnabled": self._descs[TableName]}}


def test_dynamodb_without_deletion_protection_is_low():
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    dynamo = _FakeDynamo(["t1"], {"t1": False})
    findings = scan_dynamodb_deletion_protection("us-east-1", dynamo)
    assert len(findings) == 1 and findings[0].severity == "low"


def test_dynamodb_with_deletion_protection_is_empty():
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    dynamo = _FakeDynamo(["t1"], {"t1": True})
    assert scan_dynamodb_deletion_protection("us-east-1", dynamo) == []


class _StackDetailPaginator:
    def __init__(self, cfn):
        self._cfn = cfn

    def paginate(self, StackName=None):
        if StackName is None:
            return iter([{"Stacks": self._cfn._stacks}])
        if StackName in self._cfn._detail_pages:
            return iter(self._cfn._detail_pages[StackName])
        prot = self._cfn._prot[StackName]
        return iter([{"Stacks": [{"StackName": StackName, "EnableTerminationProtection": prot}]}])


class _FakeCFN:
    def __init__(self, stacks, prot=None, detail_pages=None):
        self._stacks = stacks
        self._prot = prot or {}  # dict name -> EnableTerminationProtection bool
        # detail_pages: stack name -> list of pages (each a dict {"Stacks": [...]}), for the
        # per-stack describe_stacks(StackName=...) detail fetch used when the list form omits
        # the field. Defaults to a single page built from _prot when a name has no entry here.
        self._detail_pages = detail_pages or {}

    def get_paginator(self, name):
        assert name == "describe_stacks"
        return _StackDetailPaginator(self)


def test_cfn_without_termination_protection_is_low():
    from reliability_scanner.scanners import scan_cfn_termination_protection

    cfn = _FakeCFN([{"StackName": "s1", "StackStatus": "CREATE_COMPLETE"}], {"s1": False})
    findings = scan_cfn_termination_protection("us-east-1", cfn)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["s1"]


def test_cfn_with_termination_protection_is_empty():
    from reliability_scanner.scanners import scan_cfn_termination_protection

    cfn = _FakeCFN([{"StackName": "s1", "StackStatus": "CREATE_COMPLETE"}], {"s1": True})
    assert scan_cfn_termination_protection("us-east-1", cfn) == []


def test_cfn_stack_detail_protection_found_on_second_page():
    # The per-stack detail fetch (StackName=...) must accumulate every page, not just the
    # first, or a genuinely protected stack gets misreported as unprotected because an empty
    # first page falls through to the "no data" default.
    from reliability_scanner.scanners import scan_cfn_termination_protection

    stacks = [
        {"StackName": "s-known-unprotected", "EnableTerminationProtection": False},
        {"StackName": "s-needs-detail"},
    ]
    cfn = _FakeCFN(
        stacks,
        detail_pages={
            "s-needs-detail": [
                {"Stacks": []},
                {"Stacks": [{"StackName": "s-needs-detail", "EnableTerminationProtection": True}]},
            ]
        },
    )
    findings = scan_cfn_termination_protection("us-east-1", cfn)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["s-known-unprotected"]
