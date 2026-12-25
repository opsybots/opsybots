# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeTagging:
    def __init__(self, arns):
        self._arns = arns

    def get_paginator(self, name):
        assert name == "get_resources"
        return _FakePaginator(
            [{"ResourceTagMappingList": [{"ResourceARN": a} for a in self._arns]}]
        )


class _RaisingPaginator:
    def paginate(self, **kwargs):
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, "ListAnalyzers")


class _FakeAA:
    def __init__(self, analyzers=None, pages=None):
        # pages, when given, overrides the single-page wrapping of analyzers so a
        # test can put an ACTIVE analyzer past page one.
        self._pages = pages if pages is not None else [{"analyzers": analyzers or []}]

    def get_paginator(self, name):
        assert name == "list_analyzers"
        return _FakePaginator(self._pages)


_AA_ON = _FakeAA([{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}])
_AA_OFF = _FakeAA([])


def test_coverage_gap_lists_uncovered_security_relevant_services():
    from security_scanner.scanners import scan_coverage_gap

    tagging = _FakeTagging(
        [
            "arn:aws:es:us-east-1:111:domain/logs",  # OpenSearch -> uncovered, security-relevant
            "arn:aws:redshift:us-east-1:111:cluster:wh",  # Redshift -> uncovered
            "arn:aws:apigateway:us-east-1::/restapis/abc",  # API Gateway -> dedicated-covered
            "arn:aws:elasticache:us-east-1:111:cluster:c1",  # ElastiCache -> dedicated-covered
            "arn:aws:s3:::my-bucket",  # S3 -> dedicated-covered, excluded
            "arn:aws:dynamodb:us-east-1:111:table/widgets",  # DynamoDB -> uncovered
            "arn:aws:logs:us-east-1:111:log-group:/x",  # not security-relevant -> excluded
        ]
    )
    findings = scan_coverage_gap("us-east-1", tagging, _AA_ON)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "info"
    assert set(f.resource.ids) == {"es", "redshift", "dynamodb"}


def test_coverage_gap_empty_when_all_covered():
    from security_scanner.scanners import scan_coverage_gap

    tagging = _FakeTagging(["arn:aws:s3:::b", "arn:aws:rds:us-east-1:1:db:x"])
    assert scan_coverage_gap("us-east-1", tagging, _AA_ON) == []


def test_aa_dependent_services_are_covered_only_when_analyzer_active():
    from security_scanner.scanners import scan_coverage_gap

    # SNS + Lambda are covered ONLY via Access Analyzer's resource-policy scan.
    tagging = _FakeTagging(
        [
            "arn:aws:sns:us-east-1:111:my-topic",
            "arn:aws:lambda:us-east-1:111:function:fn",
        ]
    )
    # Analyzer active -> both counted as covered -> no gap finding.
    assert scan_coverage_gap("us-east-1", tagging, _AA_ON) == []
    # Analyzer OFF -> nothing actually inspected them -> reported as a coverage gap (no over-claim).
    findings = scan_coverage_gap("us-east-1", tagging, _AA_OFF)
    assert len(findings) == 1
    assert set(findings[0].resource.ids) == {"sns", "lambda"}
    assert "Access Analyzer" in findings[0].description
    assert findings[0].evidence.raw["access_analyzer_active"] is False


def test_active_analyzer_on_second_page_is_detected():
    from security_scanner.scanners import scan_coverage_gap

    # The only ACTIVE analyzer is on page two; a NOT_STARTED one occupies page one.
    aa = _FakeAA(
        pages=[
            {"analyzers": [{"arn": "a0", "status": "NOT_STARTED"}]},
            {"analyzers": [{"arn": "a1", "status": "ACTIVE", "type": "ACCOUNT"}]},
        ]
    )
    # SNS is AA-dependent-covered only when an analyzer is active, so this only
    # comes back empty if the paginator reads both pages before deciding.
    tagging = _FakeTagging(["arn:aws:sns:us-east-1:111:my-topic"])
    assert scan_coverage_gap("us-east-1", tagging, aa) == []


def test_coverage_gap_conservative_when_analyzer_check_is_refused():
    from security_scanner.scanners import scan_coverage_gap

    class _RaisingAA:
        def get_paginator(self, name):
            return _RaisingPaginator()

    tagging = _FakeTagging(["arn:aws:sqs:us-east-1:111:q"])
    # Can't confirm an analyzer -> don't claim AA-dependent coverage -> SQS is a gap.
    with capture_refusals() as rec:
        findings = scan_coverage_gap("us-east-1", tagging, _RaisingAA())
    assert len(findings) == 1 and set(findings[0].resource.ids) == {"sqs"}
    assert rec == {"access-analyzer:ListAnalyzers": 1}


def test_coverage_gap_throttled_analyzer_check_raises():
    from security_scanner.scanners import scan_coverage_gap

    class _P:
        def paginate(self, **kwargs):
            raise ClientError(
                {"Error": {"Code": "ThrottlingException", "Message": "x"}}, "ListAnalyzers"
            )

    class _ThrottlingAA:
        def get_paginator(self, name):
            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_coverage_gap("us-east-1", _FakeTagging([]), _ThrottlingAA())


class _TaggingFailing:
    def __init__(self, code):
        self._code = code

    def get_paginator(self, name):
        code = self._code

        class _P:
            def paginate(self, **kwargs):
                raise ClientError({"Error": {"Code": code, "Message": "x"}}, "GetResources")

        return _P()


def test_coverage_gap_refused_tag_read_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_coverage_gap

    with capture_refusals() as rec:
        assert (
            scan_coverage_gap("us-east-1", _TaggingFailing("AccessDeniedException"), _AA_OFF) == []
        )
    assert rec == {"tag:GetResources": 1}


def test_coverage_gap_throttled_tag_read_raises():
    from security_scanner.scanners import scan_coverage_gap

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_coverage_gap("us-east-1", _TaggingFailing("ThrottlingException"), _AA_OFF)
