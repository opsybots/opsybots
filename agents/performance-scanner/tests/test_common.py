# SPDX-License-Identifier: BUSL-1.1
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


def test_is_access_denied_covers_the_three_aws_shapes():
    from botocore.exceptions import ClientError

    from performance_scanner.scanners import is_access_denied

    for code in ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation"):
        assert is_access_denied(ClientError({"Error": {"Code": code}}, "Op")) is True


def test_is_access_denied_is_false_for_throttling_and_malformed_errors():
    from botocore.exceptions import ClientError

    from performance_scanner.scanners import is_access_denied

    assert is_access_denied(ClientError({"Error": {"Code": "Throttling"}}, "Op")) is False
    assert is_access_denied(ClientError({"Error": {}}, "Op")) is False
    assert is_access_denied(ClientError({}, "Op")) is False
