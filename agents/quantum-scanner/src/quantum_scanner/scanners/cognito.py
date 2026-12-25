# SPDX-License-Identifier: Apache-2.0
"""Cognito custom domains: does the domain's TLS policy offer a hybrid post-quantum exchange."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import ENDPOINT_KEY_EXCHANGE
from ._common import _candidate

CHECK_COGNITO = "cognito_domain_key_exchange"
# The two policies Cognito's API reference labels post-quantum-ready. AWS does not label any other
# policy that way, which is all this check reports: CloudFront serves these domains and may still
# offer a post-quantum exchange to a TLS 1.3 client, so a gap here is not a claim that it does not.
_READY_POLICIES = {"TLS_V1_2_2021", "TLS_V1_3_2025"}
_TLS_1_0_POLICY = "TLS_V1"


def _item(region, rid, value, status, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_COGNITO,
        surface="cognito-domain",
        region=region,
        resource_id=rid,
        setting="CustomDomainConfig.SecurityPolicy",
        value=value,
        status=status,
        exposure="public",
        note=note,
    )


def scan_cognito_domain_key_exchange(
    region: str, cognito, inventory: list[InventoryItem]
) -> list[Finding]:
    try:
        pools = [
            p
            for page in cognito.get_paginator("list_user_pools").paginate(MaxResults=60)
            for p in page.get("UserPools", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "cognito-idp:ListUserPools"):
            return []
        raise
    gaps: list[dict] = []
    for p in pools:
        try:
            pool = cognito.describe_user_pool(UserPoolId=p["Id"]).get("UserPool") or {}
        except ClientError as e:
            if skip_if_refused(e, "cognito-idp:DescribeUserPool"):
                continue
            raise
        rid = pool.get("Arn") or p["Id"]
        custom = pool.get("CustomDomain")
        if not custom:
            note = "AWS-managed domain." if pool.get("Domain") else "No domain configured."
            inventory.append(_item(region, rid, None, "inventory", note))
            continue
        try:
            desc = cognito.describe_user_pool_domain(Domain=custom).get("DomainDescription") or {}
        except ClientError as e:
            if skip_if_refused(e, "cognito-idp:DescribeUserPoolDomain"):
                continue
            raise
        policy = (desc.get("CustomDomainConfig") or {}).get("SecurityPolicy")
        if not policy:
            inventory.append(
                _item(region, rid, None, "inventory", "Confirm the domain's security policy.")
            )
        elif policy in _READY_POLICIES:
            inventory.append(
                _item(region, rid, policy, "ready", "Policy is post-quantum-ready per AWS.")
            )
        else:
            inventory.append(
                _item(
                    region,
                    rid,
                    policy,
                    "gap",
                    "AWS does not label this policy post-quantum-ready; move the domain to "
                    "TLS_V1_3_2025.",
                )
            )
            gaps.append({"resource_id": rid, "policy": policy})
    if not gaps:
        return []
    n = len(gaps)
    observed = sorted({g["policy"] for g in gaps})
    return [
        _candidate(
            finding_id=f"qr-cognito-domain-classical-{region}",
            # Never acute: every Cognito domain is internet-facing, so exposure does not separate
            # one from another, and the policy label is all the check reads.
            severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=False),
            title=(
                f"{n} Cognito custom domain(s) use a security policy AWS does not label "
                "post-quantum-ready"
            ),
            description=(
                f"{n} user pool custom domain(s) use a security policy AWS does not label "
                f"post-quantum-ready ({', '.join(observed)}); AWS labels TLS_V1_2_2021 and "
                "TLS_V1_3_2025 that way."
                + (
                    f" {_TLS_1_0_POLICY} also admits TLS 1.0."
                    if _TLS_1_0_POLICY in observed
                    else ""
                )
                + " Every Cognito domain is internet-facing."
            ),
            resource_type="aws:cognito-idp:userpool",
            resource_ids=[g["resource_id"] for g in gaps],
            region=region,
            evidence_query="cognito-idp:DescribeUserPoolDomain (CustomDomainConfig.SecurityPolicy)",
            evidence_raw=gaps,
            rec_summary="Set each custom domain's security policy to TLS_V1_3_2025.",
            tags=["post-quantum", "tls", "cognito"],
            metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": True}),
        )
    ]
