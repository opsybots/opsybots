# SPDX-License-Identifier: Apache-2.0
"""End-to-end checks that the rubric table actually reaches the findings (#319).

`shared/opsybots_agents/tests/test_rubric.py` covers the Rubric type itself, and the saturation
tests cover the `acute` measurements. This covers the other input: that a SCANNER hands the
rubric the real count. Before #319 every draft here was a string literal, so how many resources
tripped a check reached the customer only in the title.
"""

from performance_scanner import severity as rubrics
from performance_scanner.scanners import scan_apigw_stage_no_caching, scan_cloudfront_absent

from test_caching import _FakeAPIGW


def _stages(n: int) -> _FakeAPIGW:
    stages = [{"stageName": f"s{i}", "cacheClusterEnabled": False} for i in range(n)]
    return _FakeAPIGW([{"id": "a1", "name": "orders-api"}], {"a1": stages})


def test_one_uncached_stage_is_the_base_severity():
    findings = scan_apigw_stage_no_caching("us-east-1", _stages(1))
    assert len(findings) == 1
    assert findings[0].severity == rubrics.APIGW_NO_CACHING.base == "low"


def test_the_escalation_boundary_is_the_declared_count():
    # Pinned to the TABLE's threshold rather than to a number that happens to match today, so
    # retuning `widespread` moves this test with it instead of breaking it.
    n = rubrics.APIGW_NO_CACHING.widespread
    assert scan_apigw_stage_no_caching("us-east-1", _stages(n - 1))[0].severity == "low"
    assert scan_apigw_stage_no_caching("us-east-1", _stages(n))[0].severity == "medium"


def test_every_finding_carries_its_checks_ceiling():
    findings = scan_apigw_stage_no_caching("us-east-1", _stages(1))
    assert findings[0].metadata["severity_ceiling"] == rubrics.APIGW_NO_CACHING.ceiling


class _FakeS3:
    def __init__(self, buckets, websites):
        self._buckets = buckets
        self._websites = websites

    def get_paginator(self, name):
        assert name == "list_buckets"
        return type("P", (), {"paginate": lambda _s, **k: iter([{"Buckets": self._buckets}])})()

    def get_bucket_website(self, Bucket):
        if Bucket not in self._websites:
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "NoSuchWebsiteConfiguration"}}, "GetBucketWebsite")
        return {"IndexDocument": {"Suffix": "index.html"}}


class _FakeCloudFront:
    def get_paginator(self, name):
        assert name == "list_distributions"
        return type("P", (), {"paginate": lambda _s, **k: iter([{"DistributionList": {}}])})()


def test_advice_stays_advice_however_many_origins():
    # CLOUDFRONT_ABSENT is the tightest ceiling in either agent, and the only check in the fleet
    # that reports no defect at all: serving an origin directly is a legitimate architecture.
    # Counting more of them must not turn good advice into a problem, and the ceiling stops the
    # model doing it either.
    names = [f"site{i}" for i in range(50)]
    s3 = _FakeS3([{"Name": n} for n in names], set(names))
    findings = scan_cloudfront_absent(s3, _FakeCloudFront())
    assert len(findings) == 1
    assert findings[0].severity == "low"
    assert findings[0].metadata["severity_ceiling"] == "low"


def test_posture_checks_are_capped_below_the_measured_ones():
    # The scale argument the table exists to make readable: a prediction about load under stress
    # must not outrank a measurement of load already causing trouble.
    from opsybots_agents.severity import RANK

    for posture in (
        rubrics.ASG_NO_HEADROOM,
        rubrics.ECS_NO_AUTOSCALING,
        rubrics.DYNAMODB_NO_AUTOSCALING,
        rubrics.APIGW_NO_CACHING,
        rubrics.CLOUDFRONT_ABSENT,
    ):
        assert RANK[posture.ceiling] < RANK[rubrics.RDS_CPU_SATURATION.ceiling]


def test_every_rubric_states_why_it_stops_where_it_does():
    # why_ceiling has no runtime reader, which is exactly why it needs a test: a new entry
    # copy-pasted with an empty or duplicated rationale is the shape this table decays into.
    tables = [v for v in vars(rubrics).values() if isinstance(v, rubrics.Rubric)]
    assert len(tables) >= 11
    for r in tables:
        assert len(r.why_ceiling) > 40, r
