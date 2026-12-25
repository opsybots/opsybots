# SPDX-License-Identifier: Apache-2.0
def test_prod_signal_only_no_compliance_key():
    from performance_scanner.scanners import prod_signal_for

    sig = prod_signal_for(["prod-api"], {"prod-api": []})
    assert sig == {"prod_signal": True}
    assert "compliance_signal" not in sig


def test_prod_signal_false_for_dev():
    from performance_scanner.scanners import prod_signal_for

    assert prod_signal_for(["dev-worker"]) == {"prod_signal": False}


def test_prod_signal_from_env_tag():
    from performance_scanner.scanners import prod_signal_for

    sig = prod_signal_for(["svc"], {"svc": [{"Key": "Environment", "Value": "production"}]})
    assert sig == {"prod_signal": True}


class _FakeCW:
    def __init__(self, datapoints, expect_extended=False):
        self._dp = datapoints
        self._expect_extended = expect_extended

    def get_metric_statistics(self, **kwargs):
        assert ("ExtendedStatistics" in kwargs) == self._expect_extended
        return {"Datapoints": self._dp}


def test_metric_stat_sum():
    from performance_scanner.scanners import metric_stat

    cw = _FakeCW([{"Sum": 3}, {"Sum": 4}])
    assert (
        metric_stat(
            cw, namespace="AWS/DynamoDB", metric="ReadThrottleEvents", dimensions=[], stat="Sum"
        )
        == 7
    )


def test_metric_stat_p95_takes_worst_day():
    from performance_scanner.scanners import metric_stat

    cw = _FakeCW(
        [{"ExtendedStatistics": {"p95": 40}}, {"ExtendedStatistics": {"p95": 85}}],
        expect_extended=True,
    )
    assert (
        metric_stat(
            cw,
            namespace="AWS/RDS",
            metric="CPUUtilization",
            dimensions=[],
            stat="p95",
            extended=True,
        )
        == 85
    )


def test_metric_stat_none_when_empty():
    from performance_scanner.scanners import metric_stat

    assert (
        metric_stat(
            _FakeCW([]),
            namespace="AWS/EC2",
            metric="CPUCreditBalance",
            dimensions=[],
            stat="Minimum",
        )
        is None
    )


def _cw_error(code):
    from botocore.exceptions import ClientError

    return ClientError({"Error": {"Code": code, "Message": "x"}}, "GetMetricStatistics")


class _RefusingCW:
    def __init__(self, code):
        self._code = code

    def get_metric_statistics(self, **kwargs):
        raise _cw_error(self._code)


def test_metric_stat_records_a_refused_read_and_answers_none():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import metric_stat

    with capture_refusals() as rec:
        got = metric_stat(
            _RefusingCW("AccessDenied"),
            namespace="AWS/SQS",
            metric="ApproximateAgeOfOldestMessage",
            dimensions=[],
            stat="Maximum",
        )
    assert got is None
    assert rec == {"cloudwatch:GetMetricStatistics": 1}


def test_metric_stat_reraises_throttling():
    import pytest
    from botocore.exceptions import ClientError
    from performance_scanner.scanners import metric_stat

    with pytest.raises(ClientError):
        metric_stat(
            _RefusingCW("ThrottlingException"),
            namespace="AWS/SQS",
            metric="ApproximateAgeOfOldestMessage",
            dimensions=[],
            stat="Maximum",
        )


def test_a_refused_metric_read_lands_in_the_record_of_the_scan_that_made_it():
    """metric_stat feeds five checks; each planned scan must see only its own refusals."""
    from opsybots_agents.scanning import PlannedScan, run_scan
    from performance_scanner.scanners import scan_dynamodb_throttling, scan_rds_cpu_saturation

    class _Paginator:
        def __init__(self, pages):
            self._pages = pages

        def paginate(self, **kwargs):
            return iter(self._pages)

    class _RDS:
        def get_paginator(self, name):
            return _Paginator(
                [{"DBInstances": [{"DBInstanceIdentifier": "a", "DBInstanceClass": "x"}]}]
            )

    class _DDB:
        def get_paginator(self, name):
            return _Paginator([{"TableNames": ["t1", "t2", "t3"]}])

        def describe_table(self, TableName):
            return {"Table": {}}

    cw = _RefusingCW("AccessDenied")
    rds_scan = run_scan(
        PlannedScan("rds_cpu_saturation", None, lambda: scan_rds_cpu_saturation("r", _RDS(), cw))
    )
    ddb_scan = run_scan(
        PlannedScan("dynamodb_throttling", None, lambda: scan_dynamodb_throttling("r", _DDB(), cw))
    )
    assert rds_scan.error is None and ddb_scan.error is None
    assert rds_scan.unread == {"cloudwatch:GetMetricStatistics": 1}
    # three tables, each read for reads and writes
    assert ddb_scan.unread == {"cloudwatch:GetMetricStatistics": 6}
