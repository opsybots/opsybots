# SPDX-License-Identifier: Apache-2.0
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


class _CW:
    """Return a fixed p95/Sum per metric name. `series[metric] = value` (or None to omit)."""

    def __init__(self, series):
        self._s = series

    def get_metric_statistics(self, **kwargs):
        v = self._s.get(kwargs["MetricName"])
        if v is None:
            return {"Datapoints": []}
        if "ExtendedStatistics" in kwargs:
            return {"Datapoints": [{"ExtendedStatistics": {kwargs["ExtendedStatistics"][0]: v}}]}
        return {"Datapoints": [{kwargs["Statistics"][0]: v}]}


def test_rds_cpu_saturation_flags_hot_instance():
    from performance_scanner.scanners import scan_rds_cpu_saturation

    rds = _FakeRDS([{"DBInstanceIdentifier": "prod-db", "DBInstanceClass": "db.r6g.large"}])
    cw = _CW({"CPUUtilization": 92.0})
    findings = scan_rds_cpu_saturation("us-east-1", rds, cw)
    assert len(findings) == 1
    # 92% is past RDS_CPU_ACUTE_PCT, so the rubric escalates off its `medium` base.
    assert findings[0].severity == "high"
    assert findings[0].resource.ids == ["prod-db"]
    assert findings[0].recommendation.estimated_impact_usd_monthly is None
    assert findings[0].metadata == {"prod_signal": True, "severity_ceiling": "high"}


def test_rds_cpu_saturation_below_acute_stays_at_base():
    """The companion to the test above: without it, an `acute` that fired unconditionally, or a
    rubric that ignored the measurement entirely, would still look correct."""
    from performance_scanner.scanners import scan_rds_cpu_saturation

    rds = _FakeRDS([{"DBInstanceIdentifier": "prod-db", "DBInstanceClass": "db.r6g.large"}])
    cw = _CW({"CPUUtilization": 82.0})  # over the detection floor, under the acute threshold
    findings = scan_rds_cpu_saturation("us-east-1", rds, cw)
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_rds_idle_instance_is_not_a_perf_finding():
    # Boundary: a low-CPU (idle) instance is cost-watchdog's, not performance's.
    from performance_scanner.scanners import scan_rds_cpu_saturation

    rds = _FakeRDS([{"DBInstanceIdentifier": "dev-db", "DBInstanceClass": "db.t3.medium"}])
    cw = _CW({"CPUUtilization": 4.0})
    assert scan_rds_cpu_saturation("us-east-1", rds, cw) == []


class _FakeDDB:
    def __init__(self, tables):
        self._t = tables

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._t}])

    def describe_table(self, TableName):
        # No GSIs on this fixture's tables: the base-scope-only behavior this describe_table
        # call now feeds must not change for a table that has none.
        return {"Table": {"GlobalSecondaryIndexes": []}}


def test_dynamodb_throttling_flags_throttled_table():
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _FakeDDB(["orders"])
    cw = _CW({"ReadThrottleEvents": 12, "WriteThrottleEvents": 0})
    findings = scan_dynamodb_throttling("us-east-1", ddb, cw)
    assert len(findings) == 1 and findings[0].severity == "medium"
    assert findings[0].resource.ids == ["orders"]


def test_dynamodb_no_throttling_is_empty():
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _FakeDDB(["orders"])
    cw = _CW({"ReadThrottleEvents": 0, "WriteThrottleEvents": 0})
    assert scan_dynamodb_throttling("us-east-1", ddb, cw) == []


class _CWByDimensions:
    """Return a per-(metric, dimension-set) value, so a table and its GSI can disagree."""

    def __init__(self, values):
        # values: dict (metric, scope) -> number, where scope is the table name or
        # "<table>/<index>".
        self._values = values

    def get_metric_statistics(self, **kwargs):
        dims = kwargs["Dimensions"]
        scope = dims[0]["Value"]
        if len(dims) > 1:
            scope = f"{scope}/{dims[1]['Value']}"
        value = self._values.get((kwargs["MetricName"], scope))
        if value is None:
            return {"Datapoints": []}
        return {"Datapoints": [{kwargs["Statistics"][0]: value}]}


class _FakeDDBTables:
    def __init__(self, tables, gsis_by_table=None):
        self._tables = tables
        self._gsis = gsis_by_table or {}

    def get_paginator(self, name):
        assert name == "list_tables"
        return _FakePaginator([{"TableNames": self._tables}])

    def describe_table(self, TableName):
        return {
            "Table": {
                "BillingModeSummary": {"BillingMode": "PROVISIONED"},
                "GlobalSecondaryIndexes": [{"IndexName": g} for g in self._gsis.get(TableName, [])],
            }
        }


def test_dynamodb_gsi_only_throttling_is_flagged():
    """A GSI is provisioned and scaled independently of its base table, so a hot index with a
    healthy base is a common DynamoDB failure mode, and a TableName-only query does not
    aggregate its throttle events at all."""
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _FakeDDBTables(["orders"], {"orders": ["by-customer"]})
    cw = _CWByDimensions({("ReadThrottleEvents", "orders/by-customer"): 42})
    findings = scan_dynamodb_throttling("us-east-1", ddb, cw)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["orders/index/by-customer"]


def test_dynamodb_table_level_throttling_is_still_flagged():
    """The negative control."""
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _FakeDDBTables(["orders"], {"orders": ["by-customer"]})
    cw = _CWByDimensions({("WriteThrottleEvents", "orders"): 7})
    findings = scan_dynamodb_throttling("us-east-1", ddb, cw)
    assert findings[0].resource.ids == ["orders"]


def test_dynamodb_healthy_table_and_gsi_is_silent():
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _FakeDDBTables(["orders"], {"orders": ["by-customer"]})
    assert scan_dynamodb_throttling("us-east-1", ddb, _CWByDimensions({})) == []


class _DenyingDDBTables(_FakeDDBTables):
    def __init__(self, tables, code, denied=None):
        super().__init__(tables)
        self._code = code
        self._denied = denied

    def describe_table(self, TableName):
        if self._denied is None or TableName in self._denied:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": self._code, "Message": "x"}}, "DescribeTable")
        return super().describe_table(TableName)


def test_every_refused_describe_table_is_recorded_and_the_table_scope_still_checked():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _DenyingDDBTables(["a", "b"], "AccessDeniedException")
    cw = _CWByDimensions({("ReadThrottleEvents", "a"): 9})
    with capture_refusals() as rec:
        findings = scan_dynamodb_throttling("us-east-1", ddb, cw)
    assert [f.resource.ids for f in findings] == [["a"]]
    assert rec == {"dynamodb:DescribeTable": 2}


def test_one_refused_describe_table_beside_readable_ones_records_one():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_dynamodb_throttling

    ddb = _DenyingDDBTables(["a", "b"], "AccessDeniedException", denied={"a"})
    cw = _CWByDimensions({("ReadThrottleEvents", "b"): 9})
    with capture_refusals() as rec:
        findings = scan_dynamodb_throttling("us-east-1", ddb, cw)
    assert [f.resource.ids for f in findings] == [["b"]]
    assert rec == {"dynamodb:DescribeTable": 1}


def test_throttled_describe_table_propagates():
    import pytest
    from botocore.exceptions import ClientError
    from performance_scanner.scanners import scan_dynamodb_throttling

    with pytest.raises(ClientError):
        scan_dynamodb_throttling(
            "us-east-1", _DenyingDDBTables(["a"], "ThrottlingException"), _CWByDimensions({})
        )
