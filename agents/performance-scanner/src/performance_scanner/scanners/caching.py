# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.schema import Finding

from ..severity import APIGW_NO_CACHING, CLOUDFRONT_ABSENT
from opsybots_agents.refusals import skip_if_refused

from ._common import _candidate, prod_signal_for


# The methods a cache can answer. AWS caches only GET unless a method is overridden, and advises
# against overriding ("Cache settings for REST APIs in API Gateway"). ANY accepts GET requests.
_CACHEABLE_METHODS = ("GET", "ANY")


def _reads_s3_directly(integration: dict) -> bool:
    """True for an integration that hands the request to S3 with no code in between.

    The URI is `arn:aws:apigateway:{region}:{subdomain.service|service}:path|action/...`.
    """
    parts = (integration.get("uri") or "").split(":")
    return integration.get("type") == "AWS" and len(parts) > 4 and parts[4].split(".")[-1] == "s3"


def _cache_could_serve(http_method: str, method: dict) -> bool:
    """Whether a stage cache could take load off this method's backend."""
    integration = method.get("methodIntegration") or {}
    if http_method not in _CACHEABLE_METHODS or not integration:
        return False
    if integration.get("type") == "MOCK":
        return False  # API Gateway answers it itself: there is no backend to relieve
    if integration.get("responseTransferMode") == "STREAM":
        return False  # endpoint caching is not supported with response streaming
    # Static files. S3 needs no relief from reads, and reading it costs far less than a cache
    # that is billed by the hour, so a cache here is a cost with nothing to show for it.
    return not _reads_s3_directly(integration)


def _cache_could_help(apigateway, api_id: str) -> bool:
    """Whether the API has any method a stage cache could serve.

    GetResources is limited to 5 requests every 2 seconds per account, a quota the customer's own
    deployments share and AWS does not raise. So this asks for the largest page (500 resources,
    more than an API holds by default) and stops at the first method that qualifies.

    It reads the API as configured now, which can be ahead of what a stage has deployed. Reading
    the deployed copy takes an export, which the role deliberately cannot do.
    """
    pages = apigateway.get_paginator("get_resources").paginate(
        restApiId=api_id, embed=["methods"], PaginationConfig={"PageSize": 500}
    )
    return any(
        _cache_could_serve(http_method, method)
        for page in pages
        for resource in page.get("items", [])
        for http_method, method in (resource.get("resourceMethods") or {}).items()
    )


def scan_apigw_stage_no_caching(region: str, apigateway) -> list[Finding]:
    """API Gateway REST API stages with no cache, on APIs where a cache could take load off a
    backend. A stage whose methods all stream, return a MOCK response, write, or serve files
    from S3 is not reported: a cache there is billed by the hour and serves nothing useful."""
    apis: list[dict] = []
    for page in apigateway.get_paginator("get_rest_apis").paginate():
        apis.extend(page.get("items", []))
    no_cache: list[str] = []
    for api in apis:
        api_id = api["id"]
        api_name = api.get("name", api_id)
        stages = apigateway.get_stages(restApiId=api_id).get("item", [])
        uncached = [st for st in stages if not st.get("cacheClusterEnabled", False)]
        if not uncached:
            continue
        try:
            could_help = _cache_could_help(apigateway, api_id)
        except ClientError as e:
            if skip_if_refused(e, "apigateway:GET"):
                continue  # not readable by this role: recorded, keep scanning the rest
            raise  # throttling / genuine API failure: per-scanner error (partial run)
        if could_help:
            no_cache.extend(f"{api_name}:{st.get('stageName')}" for st in uncached)
    if not no_cache:
        return []
    return [
        _candidate(
            finding_id=f"perf-apigw-no-caching-{region}",
            severity_str=APIGW_NO_CACHING.severity(len(no_cache)),
            title=f"{len(no_cache)} API Gateway stage(s) without caching in {region}",
            description=(
                f"{len(no_cache)} REST API stage(s) in {region} have stage caching disabled and at "
                "least one method a cache could serve, so every request to it reaches the backend "
                "integration even when the response could be reused. A stage cache serves only GET "
                "methods by default, and does nothing for a method whose response transfer mode is "
                "STREAM or whose integration is MOCK."
            ),
            resource_type="aws:apigateway:stage",
            resource_ids=no_cache,
            region=region,
            evidence_query=(
                "apigateway.get_rest_apis + get_stages filter cacheClusterEnabled==false + "
                "get_resources(embed=methods) filter any GET or ANY method that is not MOCK, "
                "STREAM or a direct S3 read"
            ),
            evidence_raw=no_cache,
            rec_summary=(
                "Enable stage caching for read-heavy GET methods whose responses can be reused "
                "(weigh the hourly cache-cluster cost against backend load)."
            ),
            rec_warning=(
                "Caching a response that differs by caller can show one caller another's data, so "
                "leave those methods uncached or make what identifies the caller part of the cache "
                "key. Every path parameter, query string or header that changes a response must be "
                "part of the cache key as well, or a request for one item can be answered with "
                "another."
            ),
            tags=["apigateway", "caching"],
            metadata=APIGW_NO_CACHING.with_ceiling(prod_signal_for(no_cache)),
        )
    ]


def scan_cloudfront_absent(s3, cloudfront) -> list[Finding]:
    """Public S3 website buckets not fronted by any CloudFront distribution (account-global).

    v1 covers S3 website buckets only; ALB-origin coverage is deferred to v2 (regional/global split).
    """
    origins: set[str] = set()
    for page in cloudfront.get_paginator("list_distributions").paginate():
        items = ((page.get("DistributionList") or {}).get("Items")) or []
        for d in items:
            for o in (d.get("Origins") or {}).get("Items") or []:
                origins.add(o.get("DomainName", ""))
    exposed: list[dict] = []
    for page in s3.get_paginator("list_buckets").paginate():
        for b in page.get("Buckets") or []:
            name = b["Name"]
            try:
                s3.get_bucket_website(Bucket=name)
            except ClientError as e:
                if e.response.get("Error", {}).get("Code") == "NoSuchWebsiteConfiguration":
                    continue  # genuinely not a website bucket
                if skip_if_refused(e, "s3:GetBucketWebsite"):
                    continue  # not readable by this role: recorded, keep scanning the rest
                raise  # throttling / genuine API failure: per-scanner error (partial run)
            # Anchored match: the bucket's website endpoint origin is "<name>.s3-website-...".
            # Substring containment would false-negative (drop) a short bucket name that appears
            # inside an unrelated origin domain.
            if not any(o == name or o.startswith(f"{name}.") for o in origins):
                exposed.append({"resource": name, "kind": "s3-website"})
    if not exposed:
        return []
    ids = [e["resource"] for e in exposed]
    return [
        _candidate(
            finding_id="perf-cloudfront-absent",
            severity_str=CLOUDFRONT_ABSENT.severity(len(exposed)),
            title=f"{len(exposed)} public origin(s) with no CloudFront in front",
            description=(
                f"{len(exposed)} S3 website bucket(s) are served directly with no CloudFront "
                "distribution, so there is no edge caching, no HTTPS (S3 website endpoints serve "
                "HTTP only), and every request travels to the bucket's region."
            ),
            resource_type="aws:s3:bucket",
            resource_ids=ids,
            region=None,
            evidence_query="s3 website buckets not present as any cloudfront distribution origin",
            evidence_raw=exposed,
            rec_summary=(
                "Consider putting a CloudFront distribution in front of public origins for edge "
                "caching and lower latency."
            ),
            tags=["cloudfront", "caching", "cdn"],
            metadata=CLOUDFRONT_ABSENT.with_ceiling(prod_signal_for(ids)),
        )
    ]
