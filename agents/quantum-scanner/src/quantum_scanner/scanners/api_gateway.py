# SPDX-License-Identifier: Apache-2.0
"""API Gateway TLS policies: REST APIs, custom domains and the HTTP/WebSocket APIs."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import ENDPOINT_KEY_EXCHANGE
from ._common import _candidate

CHECK_APIGW = "api_gateway_key_exchange"
PQ_POLICY = "SecurityPolicy_TLS13_1_2_PQ_2025_09"

# The "Supported security policies" page: a policy with PQ in its name uses a hybrid post-quantum
# key exchange, and every one of them admits TLS 1.2. Unlike the load balancers, API Gateway has
# no TLS 1.3-only post-quantum policy, so the note says so rather than leave the review to guess.
_REST_NOTE = (
    f"Move to {PQ_POLICY} with an endpoint access mode. Only API Gateway policies with PQ in "
    "their names offer a hybrid post-quantum key exchange and none of them is TLS 1.3-only, so "
    "an API or custom domain on SecurityPolicy_TLS13_1_3_2025_09 that moves to a PQ policy "
    "re-admits TLS 1.2."
)


def _item(region, surface, rid, setting, value, status, exposure, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_APIGW,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure=exposure,
        note=note,
    )


def _paged(client, name: str, key: str) -> list[dict] | None:
    """All items of a paginated read, or None when the read was refused (and recorded)."""
    try:
        return [
            i for page in client.get_paginator(name).paginate() for i in page.get(key, []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "apigateway:GET"):
            return None
        raise


def _mapped_api_ids(v2, domain: str) -> list[str] | None:
    """ApiIds mapped to a custom domain (NextToken loop, no paginator), None when refused."""
    ids: list[str] = []
    token: str | None = None
    while True:
        kw: dict = {"DomainName": domain}
        if token:
            kw["NextToken"] = token
        try:
            page = v2.get_api_mappings(**kw)
        except ClientError as e:
            if skip_if_refused(e, "apigateway:GET"):
                return None
            raise
        ids.extend(m["ApiId"] for m in page.get("Items", []) or [] if m.get("ApiId"))
        token = page.get("NextToken")
        if not token:
            return ids


def _types(item: dict) -> list[str]:
    return (item.get("endpointConfiguration") or {}).get("types") or ["REGIONAL"]


def _finding(
    *, region, finding_id, resource_type, label, gaps, evidence_query, rec_summary, description_tail
) -> Finding:
    n = len(gaps)
    acute = any(g["exposure"] == "public" for g in gaps)
    return _candidate(
        finding_id=finding_id,
        severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=acute),
        title=f"{n} API Gateway {label}(s) negotiate a classical-only key exchange",
        description=" ".join(
            part
            for part in (
                f"{n} API Gateway {label}(s) use a security policy without a hybrid post-quantum "
                "key exchange, so recorded traffic stays exposed to later decryption.",
                description_tail,
                "At least one is public." if acute else "",
            )
            if part
        ),
        resource_type=resource_type,
        resource_ids=[g["resource_id"] for g in gaps],
        region=region,
        evidence_query=evidence_query,
        evidence_raw=gaps,
        rec_summary=rec_summary,
        tags=["post-quantum", "tls", "api-gateway"],
        metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": acute}),
    )


def scan_api_gateway_key_exchange(
    region: str, apigateway, apigatewayv2, inventory: list[InventoryItem]
) -> list[Finding]:
    findings: list[Finding] = []
    prefix = f"arn:aws:apigateway:{region}::"

    # HTTP and WebSocket APIs: no post-quantum policy exists, so each is blocked inventory.
    v2_apis = _paged(apigatewayv2, "get_apis", "Items")
    v2_ids: set[str] | None = None
    if v2_apis is not None:
        v2_ids = {a["ApiId"] for a in v2_apis}
        for a in v2_apis:
            inventory.append(
                _item(
                    region,
                    "apigateway-v2-api",
                    f"{prefix}/apis/{a['ApiId']}",
                    "ProtocolType",
                    a.get("ProtocolType"),
                    "blocked",
                    "public",
                    "HTTP and WebSocket APIs have no post-quantum policy yet.",
                )
            )

    # REST APIs.
    rest = _paged(apigateway, "get_rest_apis", "items")
    rest_gaps: list[dict[str, str]] = []
    for api in rest or []:
        rid = f"{prefix}/restapis/{api['id']}"
        types = _types(api)
        policy = api.get("securityPolicy") or "TLS_1_0"
        if "EDGE" in types:
            inventory.append(
                _item(
                    region,
                    "apigateway-rest-api",
                    rid,
                    "securityPolicy",
                    policy,
                    "blocked",
                    "public",
                    "Edge-optimized REST APIs cannot take a post-quantum policy.",
                )
            )
            continue
        if api.get("disableExecuteApiEndpoint"):
            inventory.append(
                _item(
                    region,
                    "apigateway-rest-api",
                    rid,
                    "securityPolicy",
                    policy,
                    "inventory",
                    "n/a",
                    "Default endpoint disabled; served only through a custom domain.",
                )
            )
            continue
        exposure = "internal" if "PRIVATE" in types else "public"
        ready = "_PQ_" in policy
        inventory.append(
            _item(
                region,
                "apigateway-rest-api",
                rid,
                "securityPolicy",
                policy,
                "ready" if ready else "gap",
                exposure,
                "Policy offers a hybrid post-quantum key exchange." if ready else _REST_NOTE,
            )
        )
        if not ready:
            rest_gaps.append({"resource_id": rid, "policy": policy, "exposure": exposure})
    if rest_gaps:
        findings.append(
            _finding(
                region=region,
                finding_id=f"qr-apigw-rest-classical-{region}",
                resource_type="aws:apigateway:restapi",
                label="REST API",
                gaps=rest_gaps,
                evidence_query="apigateway:GET /restapis (securityPolicy)",
                rec_summary=_REST_NOTE,
                description_tail="",
            )
        )

    # Custom domains.
    domains = _paged(apigateway, "get_domain_names", "items")
    domain_gaps: list[dict[str, str]] = []
    private_unread = False
    for d in domains or []:
        name = d["domainName"]
        did = d.get("domainNameArn") or f"{prefix}/domainnames/{name}"
        policy = d.get("securityPolicy") or "TLS_1_0"
        types = _types(d)
        exposure = "internal" if "PRIVATE" in types else "public"
        if "EDGE" in types:
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "blocked",
                    "public",
                    "Edge-optimized domains cannot take a post-quantum policy.",
                )
            )
            continue
        if "_PQ_" in policy:
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "ready",
                    exposure,
                    "Policy offers a hybrid post-quantum key exchange.",
                )
            )
            continue
        if "PRIVATE" in types:
            # apigatewayv2 GetApiMappings takes a domain name and no domainNameId, which a private
            # domain needs, so it is never asked. A private domain sends traffic only to private
            # APIs, and HTTP and WebSocket APIs have no private endpoint type, so it is REST-only.
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "gap",
                    exposure,
                    f"{_REST_NOTE} Its API mappings are not read.",
                )
            )
            domain_gaps.append({"resource_id": did, "policy": policy, "exposure": exposure})
            private_unread = True
            continue
        mapped = _mapped_api_ids(apigatewayv2, name) if v2_ids is not None else None
        if mapped is None:
            continue  # a refused read: cannot tell which kind of API this domain serves
        if any(i in v2_ids for i in mapped):  # type: ignore[operator]
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "blocked",
                    "public",
                    "Serves an HTTP or WebSocket API, which has no post-quantum policy.",
                )
            )
        elif not mapped:
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "inventory",
                    "n/a",
                    "This domain has no API mapped.",
                )
            )
        else:
            inventory.append(
                _item(
                    region,
                    "apigateway-domain",
                    did,
                    "securityPolicy",
                    policy,
                    "gap",
                    "public",
                    _REST_NOTE,
                )
            )
            domain_gaps.append({"resource_id": did, "policy": policy, "exposure": "public"})
    if domain_gaps:
        findings.append(
            _finding(
                region=region,
                finding_id=f"qr-apigw-domain-classical-{region}",
                resource_type="aws:apigateway:domainname",
                label="custom domain",
                gaps=domain_gaps,
                evidence_query="apigateway:GET /domainnames + apigatewayv2 GetApiMappings",
                rec_summary=_REST_NOTE,
                description_tail="Each serves REST APIs only."
                + (" The API mappings of a private domain are not read." if private_unread else ""),
            )
        )
    return findings
