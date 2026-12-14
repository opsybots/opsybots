# SPDX-License-Identifier: BUSL-1.1
import pytest
from botocore.exceptions import ClientError


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeAPIGW:
    def __init__(self, apis, stages_by_api):
        self._apis = apis
        self._stages = stages_by_api

    def get_paginator(self, name):
        assert name == "get_rest_apis"
        return _FakePaginator([{"items": self._apis}])

    def get_stages(self, restApiId):
        return {"item": self._stages.get(restApiId, [])}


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
