# SPDX-License-Identifier: Apache-2.0
class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _CW:
    def __init__(self, series):
        self._s = series

    def get_metric_statistics(self, **kwargs):
        v = self._s.get(kwargs["MetricName"])
        if v is None:
            return {"Datapoints": []}
        if "ExtendedStatistics" in kwargs:
            return {"Datapoints": [{"ExtendedStatistics": {kwargs["ExtendedStatistics"][0]: v}}]}
        return {"Datapoints": [{kwargs["Statistics"][0]: v}]}


class _FakeLambda:
    def __init__(self, fns):
        self._f = fns

    def get_paginator(self, name):
        assert name == "list_functions"
        return _FakePaginator([{"Functions": self._f}])


def test_lambda_throttles_flagged():
    from performance_scanner.scanners import scan_lambda_throttle_and_timeout

    lam = _FakeLambda([{"FunctionName": "prod-api", "Timeout": 30}])
    cw = _CW({"Throttles": 5, "Duration": 100})  # p95 100ms well under 30000ms
    findings = scan_lambda_throttle_and_timeout("us-east-1", lam, cw)
    # An actual throttle is an invocation already dropped, so it escalates off `medium`.
    assert len(findings) == 1 and findings[0].severity == "high"
    assert findings[0].resource.ids == ["prod-api"]


def test_lambda_near_timeout_flagged():
    from performance_scanner.scanners import scan_lambda_throttle_and_timeout

    lam = _FakeLambda([{"FunctionName": "worker", "Timeout": 10}])
    cw = _CW({"Throttles": 0, "Duration": 9500})  # 9.5s p95 vs 10s timeout -> >= 0.9 ratio
    findings = scan_lambda_throttle_and_timeout("us-east-1", lam, cw)
    assert len(findings) == 1
    # Near-timeout without a throttle is a warning about an invocation that MIGHT fail, so it
    # stays at the base. This is the half of the pair that keeps `acute` meaningful: the
    # conditions this scanner merges are not the same severity.
    assert findings[0].severity == "medium"


def test_lambda_at_its_timeout_is_already_failing():
    from performance_scanner.scanners import scan_lambda_throttle_and_timeout

    lam = _FakeLambda([{"FunctionName": "worker", "Timeout": 90}])
    # p95 has REACHED the timeout, so a p95 invocation is one Lambda killed, not one at risk.
    # The detection threshold cannot tell this from the 9.5s-of-10s case above: both are past
    # near_ratio. The golden fixture holds two real functions sitting exactly here.
    cw = _CW({"Throttles": 0, "Duration": 90000})
    findings = scan_lambda_throttle_and_timeout("us-east-1", lam, cw)
    assert len(findings) == 1 and findings[0].severity == "high"


def test_lambda_healthy_is_empty():
    from performance_scanner.scanners import scan_lambda_throttle_and_timeout

    lam = _FakeLambda([{"FunctionName": "worker", "Timeout": 30}])
    cw = _CW({"Throttles": 0, "Duration": 200})
    assert scan_lambda_throttle_and_timeout("us-east-1", lam, cw) == []


class _FakeEC2:
    def __init__(self, reservations, credit_specs):
        self._res = reservations
        self._credit = credit_specs

    def get_paginator(self, name):
        if name == "describe_instances":
            return _FakePaginator([{"Reservations": self._res}])
        if name == "describe_instance_credit_specifications":
            return _FakePaginator([{"InstanceCreditSpecifications": self._credit}])
        raise AssertionError(name)


def test_ec2_burst_credit_exhaustion_flagged():
    from performance_scanner.scanners import scan_ec2_burst_credit_exhaustion

    res = [
        {
            "Instances": [
                {
                    "InstanceId": "i-1",
                    "InstanceType": "t3.small",
                    "Tags": [{"Key": "Name", "Value": "prod-web"}],
                }
            ]
        }
    ]
    credit = [{"InstanceId": "i-1", "CpuCredits": "standard"}]
    cw = _CW({"CPUCreditBalance": 0.5})
    findings = scan_ec2_burst_credit_exhaustion("us-east-1", _FakeEC2(res, credit), cw)
    assert len(findings) == 1 and findings[0].resource.ids == ["i-1"]
    # Running low but not yet at zero: flagged, and still at the rubric's base.
    assert findings[0].severity == "medium"
    assert findings[0].metadata == {"prod_signal": True, "severity_ceiling": "high"}


def test_ec2_burst_credit_fully_starved_escalates():
    from performance_scanner.scanners import scan_ec2_burst_credit_exhaustion

    res = [{"Instances": [{"InstanceId": "i-1", "InstanceType": "t3.small", "Tags": []}]}]
    credit = [{"InstanceId": "i-1", "CpuCredits": "standard"}]
    cw = _CW({"CPUCreditBalance": 0.0})  # no credits left: hard-throttled to baseline
    findings = scan_ec2_burst_credit_exhaustion("us-east-1", _FakeEC2(res, credit), cw)
    assert len(findings) == 1 and findings[0].severity == "high"


def test_ec2_unlimited_mode_skipped():
    from performance_scanner.scanners import scan_ec2_burst_credit_exhaustion

    res = [{"Instances": [{"InstanceId": "i-1", "InstanceType": "t3.small", "Tags": []}]}]
    credit = [{"InstanceId": "i-1", "CpuCredits": "unlimited"}]
    cw = _CW({"CPUCreditBalance": 0.5})
    assert scan_ec2_burst_credit_exhaustion("us-east-1", _FakeEC2(res, credit), cw) == []


def test_ec2_credit_spec_error_fails_closed():
    from botocore.exceptions import ClientError

    from performance_scanner.scanners import scan_ec2_burst_credit_exhaustion

    class _RaisingEC2:
        def __init__(self, reservations):
            self._res = reservations

        def get_paginator(self, name):
            if name == "describe_instances":
                return _FakePaginator([{"Reservations": self._res}])
            if name == "describe_instance_credit_specifications":
                raise ClientError(
                    {"Error": {"Code": "AccessDenied"}}, "DescribeInstanceCreditSpecifications"
                )
            raise AssertionError(name)

    from opsybots_agents.refusals import capture_refusals

    res = [
        {
            "Instances": [
                {"InstanceId": "i-1", "InstanceType": "t3.small", "Tags": []},
                {"InstanceId": "i-2", "InstanceType": "t3.small", "Tags": []},
            ]
        }
    ]
    cw = _CW({"CPUCreditBalance": 0.5})
    with capture_refusals() as rec:
        assert scan_ec2_burst_credit_exhaustion("us-east-1", _RaisingEC2(res), cw) == []
    # Not verified, not a pass: both instances' credit modes went unread.
    assert rec == {"ec2:DescribeInstanceCreditSpecifications": 2}


def test_ec2_credit_spec_throttling_propagates():
    import pytest
    from botocore.exceptions import ClientError

    from performance_scanner.scanners import scan_ec2_burst_credit_exhaustion

    class _ThrottledEC2:
        def get_paginator(self, name):
            if name == "describe_instances":
                return _FakePaginator(
                    [
                        {
                            "Reservations": [
                                {"Instances": [{"InstanceId": "i-1", "InstanceType": "t3.small"}]}
                            ]
                        }
                    ]
                )
            raise ClientError(
                {"Error": {"Code": "ThrottlingException"}}, "DescribeInstanceCreditSpecifications"
            )

    with pytest.raises(ClientError):
        scan_ec2_burst_credit_exhaustion("us-east-1", _ThrottledEC2(), _CW({}))


class _FakeSQS:
    def __init__(self, url_pages):
        # url_pages: list of lists, one inner list of queue URLs per page
        self._pages = url_pages

    def get_paginator(self, name):
        assert name == "list_queues"
        return _FakePaginator([{"QueueUrls": p} for p in self._pages])

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        # Real SQS always answers this call; the base fixture returns no RedrivePolicy and no
        # QueueArn, so every pre-existing test (none of which cares about DLQ exclusion) keeps
        # evaluating every queue purely off the CloudWatch metric, exactly as before L1.
        return {"Attributes": {}}


def test_sqs_backlog_flagged():
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQS([["https://sqs.us-east-1.amazonaws.com/123/prod-jobs"]])
    cw = _CW({"ApproximateAgeOfOldestMessage": 3600})
    findings = scan_sqs_backlog("us-east-1", sqs, cw)
    assert len(findings) == 1 and findings[0].resource.ids == ["prod-jobs"]


def test_sqs_drained_is_empty():
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQS([["https://sqs.us-east-1.amazonaws.com/123/prod-jobs"]])
    cw = _CW({"ApproximateAgeOfOldestMessage": 5})
    assert scan_sqs_backlog("us-east-1", sqs, cw) == []


class _CWByQueue:
    """Return a distinct ApproximateAgeOfOldestMessage per queue, keyed off the call's dimension."""

    def __init__(self, ages):
        self._ages = ages  # dict queue name -> age seconds

    def get_metric_statistics(self, **kwargs):
        name = kwargs["Dimensions"][0]["Value"]
        age = self._ages.get(name)
        if age is None:
            return {"Datapoints": []}
        return {"Datapoints": [{kwargs["Statistics"][0]: age}]}


def test_sqs_backlog_on_second_page_is_flagged():
    # A backed-up queue that only appears on page two of list_queues must still be evaluated
    # and reported, not silently dropped by reading page one only. The page-one queue is
    # healthy so it must not itself trigger a finding.
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQS(
        [
            ["https://sqs.us-east-1.amazonaws.com/123/page-one-jobs"],
            ["https://sqs.us-east-1.amazonaws.com/123/prod-jobs"],
        ]
    )
    cw = _CWByQueue({"page-one-jobs": 5, "prod-jobs": 3600})
    findings = scan_sqs_backlog("us-east-1", sqs, cw)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["prod-jobs"]


# --- dead-letter queues excluded from the backlog check (L1) ----------------------------------


class _FakeSQSWithAttributes(_FakeSQS):
    def __init__(self, url_pages, attributes=None, errors=(), error_code="AccessDeniedException"):
        super().__init__(url_pages)
        self._attributes = attributes or {}  # url -> attributes dict
        self._errors = set(errors)  # urls that raise
        self._error_code = error_code

    def get_queue_attributes(self, QueueUrl, AttributeNames):
        if QueueUrl in self._errors:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": self._error_code}}, "GetQueueAttributes")
        return {"Attributes": self._attributes.get(QueueUrl, {})}


_MAIN = "https://sqs.us-east-1.amazonaws.com/123/prod-jobs"
_DLQ = "https://sqs.us-east-1.amazonaws.com/123/prod-jobs-failures"
_DLQ_ARN = "arn:aws:sqs:us-east-1:123:prod-jobs-failures"


def test_a_dead_letter_queue_is_not_reported_as_a_backlog():
    """A DLQ holds unconsumed messages by DESIGN, and its ApproximateAgeOfOldestMessage climbs
    without bound once a message lands, so the same DLQ tripped this check on every run
    forever. Nothing in the scanner read RedrivePolicy, so a DLQ could not be identified."""
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQSWithAttributes(
        [[_MAIN, _DLQ]],
        attributes={
            _MAIN: {
                "QueueArn": "arn:aws:sqs:us-east-1:123:prod-jobs",
                "RedrivePolicy": '{"deadLetterTargetArn":"' + _DLQ_ARN + '","maxReceiveCount":5}',
            },
            _DLQ: {"QueueArn": _DLQ_ARN},
        },
    )
    cw = _CWByQueue({"prod-jobs": 5, "prod-jobs-failures": 86400})
    assert scan_sqs_backlog("us-east-1", sqs, cw) == []


def test_a_real_backlog_beside_a_dlq_is_still_reported():
    """The negative control, and the mixed case the triage asked for by name."""
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQSWithAttributes(
        [[_MAIN, _DLQ]],
        attributes={
            _MAIN: {
                "QueueArn": "arn:aws:sqs:us-east-1:123:prod-jobs",
                "RedrivePolicy": '{"deadLetterTargetArn":"' + _DLQ_ARN + '"}',
            },
            _DLQ: {"QueueArn": _DLQ_ARN},
        },
    )
    cw = _CWByQueue({"prod-jobs": 3600, "prod-jobs-failures": 86400})
    findings = scan_sqs_backlog("us-east-1", sqs, cw)
    assert len(findings) == 1 and findings[0].resource.ids == ["prod-jobs"]


def test_an_unreadable_queue_attribute_is_recorded_and_the_queue_still_reported():
    """An account that has not yet upgraded its stack has no sqs:GetQueueAttributes, so the DLQ
    set comes back empty and every backed-up queue is reported, and the refusal is recorded so
    the check reads "not verified" rather than pass."""
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQSWithAttributes([[_DLQ]], errors={_DLQ})
    cw = _CWByQueue({"prod-jobs-failures": 86400})
    with capture_refusals() as rec:
        findings = scan_sqs_backlog("us-east-1", sqs, cw)
    assert len(findings) == 1 and findings[0].resource.ids == ["prod-jobs-failures"]
    assert rec == {"sqs:GetQueueAttributes": 1}


def test_one_refused_queue_among_many_records_one():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQSWithAttributes([[_MAIN, _DLQ]], errors={_DLQ})
    cw = _CWByQueue({"prod-jobs": 3600})
    with capture_refusals() as rec:
        findings = scan_sqs_backlog("us-east-1", sqs, cw)
    assert [f.resource.ids for f in findings] == [["prod-jobs"]]
    assert rec == {"sqs:GetQueueAttributes": 1}


def test_throttled_queue_attributes_propagate():
    import pytest
    from botocore.exceptions import ClientError
    from performance_scanner.scanners import scan_sqs_backlog

    sqs = _FakeSQSWithAttributes([[_DLQ]], errors={_DLQ}, error_code="ThrottlingException")
    with pytest.raises(ClientError):
        scan_sqs_backlog("us-east-1", sqs, _CWByQueue({}))
