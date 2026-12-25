# SPDX-License-Identifier: Apache-2.0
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


def test_opsybots_own_stack_is_information_and_the_customers_stack_is_a_gap():
    """CloudFormation has no template property for termination protection, so OpsyBots cannot turn
    it on for its own stack. The customer can, and the finding says how."""
    from opsybots_agents.own_resources import OwnResources
    from reliability_scanner.scanners import scan_cfn_termination_protection

    role = "arn:aws:iam::111122223333:role/ops-dashboard"
    cfn = _FakeCFN(
        [
            {
                "StackName": "my-opsybots",
                "StackStatus": "CREATE_COMPLETE",
                "Description": "OpsyBots dashboard: the web app",
                "Outputs": [{"OutputKey": "DashboardRoleArn", "OutputValue": role}],
            },
            {"StackName": "orders", "StackStatus": "CREATE_COMPLETE"},
        ],
        {"my-opsybots": False, "orders": False},
    )
    found = {
        f.finding_id: f
        for f in scan_cfn_termination_protection(
            "us-east-1", cfn, OwnResources("111122223333", "acme", role)
        )
    }
    assert found["rel-cfn-no-termination-protection-us-east-1"].resource.ids == ["orders"]
    own = found["rel-cfn-no-termination-protection-opsybots-us-east-1"]
    assert own.resource.ids == ["my-opsybots"]
    assert (own.severity, own.metadata["severity_ceiling"]) == ("info", "info")
    assert own.title == "OpsyBots' own stack has no termination protection in us-east-1"
    assert "turn on termination protection" in own.recommendation.summary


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


class _ELBWithErrors(_FakeELB):
    def __init__(self, lbs, attrs, errors):
        super().__init__(lbs, attrs)
        self._errors = errors  # dict arn -> ClientError

    def describe_load_balancer_attributes(self, LoadBalancerArn):
        err = self._errors.get(LoadBalancerArn)
        if err:
            raise err
        return super().describe_load_balancer_attributes(LoadBalancerArn)


_TWO_LBS = [
    {"LoadBalancerName": "a", "LoadBalancerArn": "arn:a"},
    {"LoadBalancerName": "b", "LoadBalancerArn": "arn:b"},
]
_OFF = [{"Key": "deletion_protection.enabled", "Value": "false"}]


def test_elb_deletion_protection_list_refused_is_recorded():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elb_deletion_protection

    client = _RaisingClient(_client_error("AccessDenied", "DescribeLoadBalancers"))
    with capture_refusals() as rec:
        assert scan_elb_deletion_protection("us-east-1", client) == []
    assert rec == {"elasticloadbalancing:DescribeLoadBalancers": 1}


def test_elb_deletion_protection_list_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_elb_deletion_protection

    client = _RaisingClient(_client_error("ThrottlingException", "DescribeLoadBalancers"))
    with pytest.raises(ClientError):
        scan_elb_deletion_protection("us-east-1", client)


def test_elb_deletion_protection_every_attribute_read_refused():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elb_deletion_protection

    err = _client_error("AccessDenied", "DescribeLoadBalancerAttributes")
    elbv2 = _ELBWithErrors(_TWO_LBS, {}, {"arn:a": err, "arn:b": err})
    with capture_refusals() as rec:
        assert scan_elb_deletion_protection("us-east-1", elbv2) == []
    assert rec == {"elasticloadbalancing:DescribeLoadBalancerAttributes": 2}


def test_elb_deletion_protection_one_refused_among_readable():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elb_deletion_protection

    err = _client_error("AccessDenied", "DescribeLoadBalancerAttributes")
    elbv2 = _ELBWithErrors(_TWO_LBS, {"arn:b": _OFF}, {"arn:a": err})
    with capture_refusals() as rec:
        findings = scan_elb_deletion_protection("us-east-1", elbv2)
    assert len(findings) == 1 and findings[0].resource.ids == ["arn:b"]
    assert rec == {"elasticloadbalancing:DescribeLoadBalancerAttributes": 1}


def test_elb_deletion_protection_deleted_balancer_is_an_answer():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_elb_deletion_protection

    err = _client_error("LoadBalancerNotFound", "DescribeLoadBalancerAttributes")
    elbv2 = _ELBWithErrors(_TWO_LBS, {"arn:b": _OFF}, {"arn:a": err})
    with capture_refusals() as rec:
        findings = scan_elb_deletion_protection("us-east-1", elbv2)
    assert [f.resource.ids for f in findings] == [["arn:b"]]
    assert rec == {}


def test_elb_deletion_protection_attribute_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_elb_deletion_protection

    err = _client_error("ThrottlingException", "DescribeLoadBalancerAttributes")
    elbv2 = _ELBWithErrors(_TWO_LBS, {}, {"arn:a": err})
    with pytest.raises(ClientError):
        scan_elb_deletion_protection("us-east-1", elbv2)


class _DynamoWithErrors(_FakeDynamo):
    def __init__(self, tables, descs, errors):
        super().__init__(tables, descs)
        self._errors = errors

    def describe_table(self, TableName):
        err = self._errors.get(TableName)
        if err:
            raise err
        return super().describe_table(TableName)


def test_dynamodb_deletion_protection_every_table_refused():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    err = _client_error("AccessDeniedException", "DescribeTable")
    dynamo = _DynamoWithErrors(["t1", "t2"], {}, {"t1": err, "t2": err})
    with capture_refusals() as rec:
        assert scan_dynamodb_deletion_protection("us-east-1", dynamo) == []
    assert rec == {"dynamodb:DescribeTable": 2}


def test_dynamodb_deletion_protection_one_refused_among_readable():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    err = _client_error("AccessDeniedException", "DescribeTable")
    dynamo = _DynamoWithErrors(["t1", "t2"], {"t2": False}, {"t1": err})
    with capture_refusals() as rec:
        findings = scan_dynamodb_deletion_protection("us-east-1", dynamo)
    assert len(findings) == 1 and findings[0].resource.ids == ["t2"]
    assert rec == {"dynamodb:DescribeTable": 1}


def test_dynamodb_deletion_protection_deleted_table_is_an_answer():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    err = _client_error("ResourceNotFoundException", "DescribeTable")
    dynamo = _DynamoWithErrors(["t1", "t2"], {"t2": False}, {"t1": err})
    with capture_refusals() as rec:
        findings = scan_dynamodb_deletion_protection("us-east-1", dynamo)
    assert [f.resource.ids for f in findings] == [["t2"]]
    assert rec == {}


def test_dynamodb_deletion_protection_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_dynamodb_deletion_protection

    err = _client_error("ThrottlingException", "DescribeTable")
    dynamo = _DynamoWithErrors(["t1"], {}, {"t1": err})
    with pytest.raises(ClientError):
        scan_dynamodb_deletion_protection("us-east-1", dynamo)


class _CFNWithDetailErrors(_FakeCFN):
    def __init__(self, stacks, prot, errors):
        super().__init__(stacks, prot)
        self._errors = errors  # dict stack name -> ClientError on the detail fetch

    def get_paginator(self, name):
        outer = self

        class _Pag:
            def paginate(self, StackName=None):
                if StackName in outer._errors:
                    raise outer._errors[StackName]
                return _StackDetailPaginator(outer).paginate(StackName=StackName)

        return _Pag()


_NO_FIELD = [{"StackName": "s1"}, {"StackName": "s2"}]


def test_cfn_termination_protection_every_detail_read_refused():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_cfn_termination_protection

    err = _client_error("AccessDenied", "DescribeStacks")
    cfn = _CFNWithDetailErrors(_NO_FIELD, {}, {"s1": err, "s2": err})
    with capture_refusals() as rec:
        assert scan_cfn_termination_protection("us-east-1", cfn) == []
    assert rec == {"cloudformation:DescribeStacks": 2}


def test_cfn_termination_protection_one_refused_among_readable():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_cfn_termination_protection

    err = _client_error("AccessDenied", "DescribeStacks")
    cfn = _CFNWithDetailErrors(_NO_FIELD, {"s2": False}, {"s1": err})
    with capture_refusals() as rec:
        findings = scan_cfn_termination_protection("us-east-1", cfn)
    assert len(findings) == 1 and findings[0].resource.ids == ["s2"]
    assert rec == {"cloudformation:DescribeStacks": 1}


def test_cfn_termination_protection_deleted_stack_is_an_answer():
    from opsybots_agents.refusals import capture_refusals
    from reliability_scanner.scanners import scan_cfn_termination_protection

    err = _client_error("ValidationError", "DescribeStacks")
    err.response["Error"]["Message"] = "Stack with id s1 does not exist"
    cfn = _CFNWithDetailErrors(_NO_FIELD, {"s2": False}, {"s1": err})
    with capture_refusals() as rec:
        findings = scan_cfn_termination_protection("us-east-1", cfn)
    assert [f.resource.ids for f in findings] == [["s2"]]
    assert rec == {}


def test_cfn_termination_protection_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_cfn_termination_protection

    err = _client_error("Throttling", "DescribeStacks")
    cfn = _CFNWithDetailErrors(_NO_FIELD, {}, {"s1": err})
    with pytest.raises(ClientError):
        scan_cfn_termination_protection("us-east-1", cfn)


def test_cfn_termination_protection_other_validation_error_raises():
    import pytest
    from botocore.exceptions import ClientError
    from reliability_scanner.scanners import scan_cfn_termination_protection

    err = _client_error("ValidationError", "DescribeStacks")
    err.response["Error"]["Message"] = "1 validation error detected"
    cfn = _CFNWithDetailErrors(_NO_FIELD, {}, {"s1": err})
    with pytest.raises(ClientError):
        scan_cfn_termination_protection("us-east-1", cfn)
