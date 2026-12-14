# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.schema import Finding

from ..severity import APIGW_NO_CACHING, CLOUDFRONT_ABSENT
from opsybots_agents.refusals import skip_if_refused

from ._common import _candidate, prod_signal_for


def scan_apigw_stage_no_caching(region: str, apigateway) -> list[Finding]:
    """API Gateway REST API stages with stage caching disabled (every request hits the backend)."""
    apis: list[dict] = []
    for page in apigateway.get_paginator("get_rest_apis").paginate():
        apis.extend(page.get("items", []))
    no_cache: list[str] = []
    for api in apis:
        api_id = api["id"]
        api_name = api.get("name", api_id)
        stages = apigateway.get_stages(restApiId=api_id).get("item", [])
        for st in stages:
            if not st.get("cacheClusterEnabled", False):
                no_cache.append(f"{api_name}:{st.get('stageName')}")
    if not no_cache:
        return []
    return [
        _candidate(
            finding_id=f"perf-apigw-no-caching-{region}",
            severity_str=APIGW_NO_CACHING.severity(len(no_cache)),
            title=f"{len(no_cache)} API Gateway stage(s) without caching in {region}",
            description=(
                f"{len(no_cache)} REST API stage(s) in {region} have stage caching disabled, so every "
                "request hits the backend integration even for cacheable responses."
            ),
            resource_type="aws:apigateway:stage",
            resource_ids=no_cache,
            region=region,
            evidence_query="apigateway.get_rest_apis + get_stages filter cacheClusterEnabled==false",
            evidence_raw=no_cache,
            rec_summary=(
                "Enable stage caching for read-heavy cacheable endpoints (weigh the hourly "
                "cache-cluster cost against backend load)."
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
