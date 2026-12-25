# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


LAMBDA_URI = (
    "arn:aws:apigateway:us-east-1:lambda:path/2015-03-31/functions/"
    "arn:aws:lambda:us-east-1:111122223333:function:orders/invocations"
)
STREAM_URI = (
    "arn:aws:apigateway:us-east-1:lambda:path/2021-11-15/functions/"
    "arn:aws:lambda:us-east-1:111122223333:function:web/response-streaming-invocations"
)
S3_URI = "arn:aws:apigateway:us-east-1:s3:path/assets-bucket/_next/static/{object}"


def _method(kind, uri=None, mode="BUFFERED"):
    integration = {"type": kind, "responseTransferMode": mode}
    if uri:
        integration["uri"] = uri
    return {"methodIntegration": integration}


BUFFERED_LAMBDA = _method("AWS_PROXY", LAMBDA_URI)
STREAMED_LAMBDA = _method("AWS_PROXY", STREAM_URI, mode="STREAM")
MOCK = _method("MOCK")
S3_FILES = _method("AWS", S3_URI)


def _resource(path, **methods):
    return {"id": path, "path": path, "resourceMethods": methods}


class _FakeAPIGW:
    """`resources_by_api` maps an API id to its pages of resources. An API it does not name has
    one buffered Lambda GET, the plain case a cache can serve."""

    def __init__(self, apis, stages_by_api, resources_by_api=None, resource_errors=None):
        self._apis = apis
        self._stages = stages_by_api
        self._resources = resources_by_api or {}
        self._errors = resource_errors or {}
        self.resource_pages_read = []

    def get_paginator(self, name):
        if name == "get_resources":
            return _FakeResourcePaginator(self)
        assert name == "get_rest_apis"
        return _FakePaginator([{"items": self._apis}])

    def get_stages(self, restApiId):
        return {"item": self._stages.get(restApiId, [])}


class _FakeResourcePaginator:
    def __init__(self, api):
        self._api = api

    def paginate(self, restApiId, embed, PaginationConfig):
        # Without embed=["methods"] AWS returns the paths and no integration at all.
        assert embed == ["methods"]
        assert PaginationConfig == {"PageSize": 500}
        if restApiId in self._api._errors:
            raise self._api._errors[restApiId]
        default = [[_resource("/orders", GET=BUFFERED_LAMBDA)]]
        for page in self._api._resources.get(restApiId, default):
            self._api.resource_pages_read.append(restApiId)
            yield {"items": page}


def _uncached_stage(resources, **kwargs):
    """One API, one uncached stage, and the given resources on one page."""
    return _FakeAPIGW(
        [{"id": "a1", "name": "orders-api"}],
        {"a1": [{"stageName": "prod", "cacheClusterEnabled": False}]},
        {"a1": [resources]},
        **kwargs,
    )


def test_apigw_stage_without_caching_flagged():
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    apigw = _FakeAPIGW(
        [{"id": "a1", "name": "orders-api"}],
        {"a1": [{"stageName": "prod", "cacheClusterEnabled": False}]},
    )
    findings = scan_apigw_stage_no_caching("us-east-1", apigw)
    assert len(findings) == 1 and findings[0].severity == "low"
    assert findings[0].resource.ids == ["orders-api:prod"]


def test_apigw_stage_with_caching_is_empty():
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    apigw = _FakeAPIGW(
        [{"id": "a1", "name": "orders-api"}],
        {"a1": [{"stageName": "prod", "cacheClusterEnabled": True}]},
    )
    assert scan_apigw_stage_no_caching("us-east-1", apigw) == []


@pytest.mark.parametrize(
    "resources",
    [
        pytest.param(
            [_resource("/", ANY=STREAMED_LAMBDA), _resource("/{proxy+}", ANY=STREAMED_LAMBDA)],
            id="every method streams, which endpoint caching does not support",
        ),
        pytest.param(
            [_resource("/", ANY=MOCK), _resource("/{proxy+}", ANY=MOCK)],
            id="every method is a MOCK, which has no backend to relieve",
        ),
        pytest.param(
            [_resource("/files/{proxy+}", GET=S3_FILES)],
            id="every read is a file served straight from S3",
        ),
        pytest.param(
            [_resource("/orders", POST=BUFFERED_LAMBDA, OPTIONS=MOCK)],
            id="no GET, the only method AWS caches unless a method is overridden",
        ),
        pytest.param([_resource("/")], id="no method at all"),
    ],
)
def test_apigw_stage_a_cache_cannot_help_is_not_reported(resources):
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    assert scan_apigw_stage_no_caching("us-east-1", _uncached_stage(resources)) == []


def test_apigw_our_own_dashboard_api_is_not_reported():
    """The shape cloudformation/opsybots-dashboard.yaml deploys: every page streams and only the
    static files are buffered. Reporting it told each customer who installs the dashboard to pay
    by the hour for a cache in front of S3."""
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    resources = [
        _resource("/", ANY=STREAMED_LAMBDA),
        _resource("/{proxy+}", ANY=STREAMED_LAMBDA),
        _resource("/mcp", ANY=STREAMED_LAMBDA),
        _resource("/_next/static/{proxy+}", GET=S3_FILES),
        _resource("/brand/{proxy+}", GET=S3_FILES),
    ]
    assert scan_apigw_stage_no_caching("us-east-1", _uncached_stage(resources)) == []


@pytest.mark.parametrize(
    "readable",
    [
        pytest.param(_resource("/orders", GET=BUFFERED_LAMBDA), id="a buffered GET"),
        pytest.param(_resource("/{proxy+}", ANY=BUFFERED_LAMBDA), id="ANY answers GET too"),
        pytest.param(
            # An API nobody has set a transfer mode on: BUFFERED is AWS's default.
            _resource("/orders", GET={"methodIntegration": {"type": "HTTP_PROXY"}}),
            id="no transfer mode in the answer",
        ),
        pytest.param(
            # Another AWS service behind the same integration type as S3.
            _resource(
                "/orders",
                GET=_method("AWS", "arn:aws:apigateway:us-east-1:dynamodb:action/GetItem"),
            ),
            id="a direct DynamoDB read",
        ),
    ],
)
def test_apigw_one_method_a_cache_can_serve_keeps_the_stage_reported(readable):
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    resources = [
        _resource("/", ANY=MOCK),
        _resource("/chat", GET=STREAMED_LAMBDA),
        _resource("/files/{proxy+}", GET=S3_FILES),
        readable,
    ]
    (finding,) = scan_apigw_stage_no_caching("us-east-1", _uncached_stage(resources))
    assert finding.resource.ids == ["orders-api:prod"]


def test_apigw_a_bucket_addressed_by_subdomain_is_still_s3():
    """AWS writes the integration service as `{subdomain.service|service}`."""
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    uri = "arn:aws:apigateway:us-east-1:assets-bucket.s3:path/{object}"
    resources = [_resource("/files/{proxy+}", GET=_method("AWS", uri))]
    assert scan_apigw_stage_no_caching("us-east-1", _uncached_stage(resources)) == []


def test_apigw_reads_methods_once_per_api_and_never_for_a_cached_one():
    """GetResources is limited to 5 requests every 2 seconds per account, a quota the customer's
    own deployments share and AWS does not raise."""
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    uncached = {"cacheClusterEnabled": False}
    apigw = _FakeAPIGW(
        [{"id": "a1", "name": "orders"}, {"id": "a2", "name": "cached"}, {"id": "a3", "name": "x"}],
        {
            "a1": [{"stageName": "dev", **uncached}, {"stageName": "prod", **uncached}],
            "a2": [{"stageName": "prod", "cacheClusterEnabled": True}],
            "a3": [],
        },
    )
    (finding,) = scan_apigw_stage_no_caching("us-east-1", apigw)
    assert finding.resource.ids == ["orders:dev", "orders:prod"]
    assert apigw.resource_pages_read == ["a1"]


def test_apigw_stops_reading_pages_at_the_first_method_a_cache_can_serve():
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    apigw = _uncached_stage([])
    streamed = [_resource("/chat", GET=STREAMED_LAMBDA)]
    readable = [_resource("/orders", GET=BUFFERED_LAMBDA)]
    apigw._resources = {"a1": [streamed, readable, streamed]}
    assert len(scan_apigw_stage_no_caching("us-east-1", apigw)) == 1
    assert apigw.resource_pages_read == ["a1", "a1"]


def _get_resources_error(code):
    return ClientError({"Error": {"Code": code}}, "GetResources")


def test_apigw_refused_methods_on_one_api_still_report_the_rest():
    """Without its methods a stage might be one a cache cannot help, so it is not reported, and
    the refusal is recorded so the check cannot read as a pass."""
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    stage = [{"stageName": "prod", "cacheClusterEnabled": False}]
    apigw = _FakeAPIGW(
        [{"id": "a1", "name": "refused"}, {"id": "a2", "name": "orders"}],
        {"a1": stage, "a2": stage},
        resource_errors={"a1": _get_resources_error("AccessDeniedException")},
    )
    with capture_refusals() as rec:
        (finding,) = scan_apigw_stage_no_caching("us-east-1", apigw)
    assert finding.resource.ids == ["orders:prod"]
    assert rec == {"apigateway:GET": 1}


def test_apigw_throttled_methods_are_an_error_not_a_pass():
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    errors = {"a1": _get_resources_error("TooManyRequestsException")}
    with pytest.raises(ClientError):
        scan_apigw_stage_no_caching("us-east-1", _uncached_stage([], resource_errors=errors))


def test_apigw_finding_says_what_a_cache_leaves_out():
    """The review rewrites the recommendation and never the description, so what a reader needs
    before buying a cache for a mixed API is in the description."""
    from performance_scanner.scanners import scan_apigw_stage_no_caching

    resources = [
        _resource("/chat", GET=STREAMED_LAMBDA),
        _resource("/orders", GET=BUFFERED_LAMBDA),
    ]
    (finding,) = scan_apigw_stage_no_caching("us-east-1", _uncached_stage(resources))
    assert "only GET methods by default" in finding.description
    assert "STREAM" in finding.description and "MOCK" in finding.description


class _FakeCloudFront:
    def __init__(self, origin_domains):
        self._origins = origin_domains

    def get_paginator(self, name):
        assert name == "list_distributions"
        items = [{"Origins": {"Items": [{"DomainName": d} for d in self._origins]}}]
        return _FakePaginator([{"DistributionList": {"Items": items}}])


class _FakeS3:
    def __init__(self, buckets, website_buckets):
        # buckets: either a flat list of names (one page) or a list of pages of names
        if buckets and isinstance(buckets[0], list):
            self._pages = buckets
        else:
            self._pages = [buckets]
        self._w = set(website_buckets)

    def get_paginator(self, name):
        assert name == "list_buckets"
        return _FakePaginator([{"Buckets": [{"Name": n} for n in p]} for p in self._pages])

    def get_bucket_website(self, Bucket):
        if Bucket in self._w:
            return {"IndexDocument": {"Suffix": "index.html"}}
        raise ClientError({"Error": {"Code": "NoSuchWebsiteConfiguration"}}, "GetBucketWebsite")


def test_cloudfront_absent_flags_bare_website_bucket():
    from performance_scanner.scanners import scan_cloudfront_absent

    s3 = _FakeS3(["site-a", "data-b"], website_buckets=["site-a"])
    cf = _FakeCloudFront(origin_domains=[])  # nothing behind CloudFront
    findings = scan_cloudfront_absent(s3, cf)
    assert len(findings) == 1 and findings[0].resource.ids == ["site-a"]
    assert findings[0].resource.region is None


def test_cloudfront_absent_bucket_on_second_page_is_considered():
    # A website-enabled bucket that only shows up on page two of list_buckets must still be
    # evaluated and reported, not silently dropped by reading page one only.
    from performance_scanner.scanners import scan_cloudfront_absent

    s3 = _FakeS3([["data-b"], ["site-a"]], website_buckets=["site-a"])
    cf = _FakeCloudFront(origin_domains=[])  # nothing behind CloudFront
    findings = scan_cloudfront_absent(s3, cf)
    assert len(findings) == 1 and findings[0].resource.ids == ["site-a"]


def test_cloudfront_present_bucket_is_empty():
    from performance_scanner.scanners import scan_cloudfront_absent

    s3 = _FakeS3(["site-a"], website_buckets=["site-a"])
    cf = _FakeCloudFront(origin_domains=["site-a.s3-website-us-east-1.amazonaws.com"])
    assert scan_cloudfront_absent(s3, cf) == []


def test_cloudfront_substring_collision_still_flagged():
    from performance_scanner.scanners import scan_cloudfront_absent

    # bucket "app" is a website bucket; the only distribution origin merely CONTAINS "app"
    # ("webapp-assets...") but is not app's website domain -> app must still be flagged.
    s3 = _FakeS3(["app"], website_buckets=["app"])
    cf = _FakeCloudFront(origin_domains=["webapp-assets.example.com"])
    findings = scan_cloudfront_absent(s3, cf)
    assert len(findings) == 1 and findings[0].resource.ids == ["app"]


class _PartiallyDeniedS3:
    """One bucket the caller may not read, one healthy website bucket."""

    def __init__(self, denied_code):
        self._denied_code = denied_code

    def get_paginator(self, name):
        assert name == "list_buckets"
        return _FakePaginator([{"Buckets": [{"Name": "denied"}, {"Name": "site-a"}]}])

    def get_bucket_website(self, Bucket):
        if Bucket == "denied":
            raise ClientError({"Error": {"Code": self._denied_code}}, "GetBucketWebsite")
        return {"IndexDocument": {"Suffix": "index.html"}}


def test_cloudfront_access_denied_on_one_bucket_still_reports_the_rest():
    # A permissions boundary or a bucket policy can deny GetBucketWebsite on ONE bucket. That
    # must not cost the whole scanner: failing here reports zero findings every run, which is
    # the false all-clear shape.
    from performance_scanner.scanners import scan_cloudfront_absent

    from opsybots_agents.refusals import capture_refusals

    with capture_refusals() as rec:
        findings = scan_cloudfront_absent(
            _PartiallyDeniedS3("AccessDenied"), _FakeCloudFront(origin_domains=[])
        )
    assert len(findings) == 1 and findings[0].resource.ids == ["site-a"]
    assert rec == {"s3:GetBucketWebsite": 1}


def test_cloudfront_every_bucket_refused_is_recorded_not_a_pass():
    from opsybots_agents.refusals import capture_refusals
    from performance_scanner.scanners import scan_cloudfront_absent

    class _AllDenied(_PartiallyDeniedS3):
        def get_bucket_website(self, Bucket):
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetBucketWebsite")

    with capture_refusals() as rec:
        findings = scan_cloudfront_absent(_AllDenied("AccessDenied"), _FakeCloudFront([]))
    assert findings == []
    assert rec == {"s3:GetBucketWebsite": 2}


def test_cloudfront_non_access_errors_still_propagate():
    # Throttling is not a permissions answer: swallowing it would silently undercount.
    from performance_scanner.scanners import scan_cloudfront_absent

    with pytest.raises(ClientError):
        scan_cloudfront_absent(_PartiallyDeniedS3("Throttling"), _FakeCloudFront(origin_domains=[]))
