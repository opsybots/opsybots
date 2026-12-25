# SPDX-License-Identifier: Apache-2.0
"""Surfaces that are tracked in the inventory only: nothing here produces a finding."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem

CHECK_CLOUDFRONT = "cloudfront_key_exchange"
CHECK_SIGNER = "signing_profiles"
CHECK_IOT = "iot_domain_key_exchange"


def _item(check, surface, region, rid, setting, status, note, value=None) -> InventoryItem:
    return InventoryItem(
        check=check,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure="n/a",
        note=note,
    )


def scan_cloudfront_key_exchange(cloudfront, inventory: list[InventoryItem]) -> list[Finding]:
    try:
        dists = [
            d
            for page in cloudfront.get_paginator("list_distributions").paginate()
            for d in (page.get("DistributionList") or {}).get("Items", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "cloudfront:ListDistributions"):
            return []
        raise
    for d in dists:
        arn = d["ARN"]
        inventory.append(
            _item(
                CHECK_CLOUDFRONT,
                "cloudfront-distribution",
                "global",
                arn,
                "viewer",
                "ready",
                "CloudFront viewer connections offer post-quantum key exchange.",
            )
        )
        for o in (d.get("Origins") or {}).get("Items", []) or []:
            if o.get("CustomOriginConfig") is not None:
                inventory.append(
                    _item(
                        CHECK_CLOUDFRONT,
                        "cloudfront-origin",
                        "global",
                        f"{arn}#origin/{o['Id']}",
                        "origin",
                        "blocked",
                        "CloudFront to origin is classical.",
                    )
                )
    return []


def scan_signing_profiles(region: str, signer, inventory: list[InventoryItem]) -> list[Finding]:
    try:
        profiles = [
            p
            for page in signer.get_paginator("list_signing_profiles").paginate()
            for p in page.get("profiles", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "signer:ListSigningProfiles"):
            return []
        raise
    for p in profiles:
        inventory.append(
            _item(
                CHECK_SIGNER,
                "signer-profile",
                region,
                p["arn"],
                "platformId",
                "blocked",
                "AWS Signer offers ECDSA only.",
                value=p.get("platformId"),
            )
        )
    return []


def scan_iot_domain_key_exchange(region: str, iot, inventory: list[InventoryItem]) -> list[Finding]:
    try:
        configs = [
            c
            for page in iot.get_paginator("list_domain_configurations").paginate()
            for c in page.get("domainConfigurations", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "iot:ListDomainConfigurations"):
            return []
        raise
    for c in configs:
        inventory.append(
            _item(
                CHECK_IOT,
                "iot-domain-configuration",
                region,
                c["domainConfigurationArn"],
                "tlsConfig",
                "blocked",
                "IoT Core has no post-quantum policy.",
            )
        )
    return []
