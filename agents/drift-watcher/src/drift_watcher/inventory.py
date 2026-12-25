# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

# Global-service resources are tracked ONLY in the us-east-1 pass so they do not
# thrash every region's diff.
GLOBAL_SERVICES: frozenset[str] = frozenset(
    {
        "iam",
        "cloudfront",
        "route53",
        "route53domains",
        "waf",
        "organizations",
        "globalaccelerator",
    }
)

# Known-ephemeral/managed churn dropped before snapshotting. Starts small; grows
# only with evidence. Autoscaling-managed instances are handled by tag (below).
DENY_TYPES: frozenset[str] = frozenset(
    {
        "ec2:spot-instances-request",
    }
)

_AUTOSCALING_TAG = "aws:autoscaling:groupName"


def service_of(arn: str) -> str:
    parts = arn.split(":")
    return parts[2] if len(parts) >= 3 else ""


def resource_type_of(arn: str) -> str:
    parts = arn.split(":", 5)
    if len(parts) < 3 or not parts[2]:
        return ""
    service = parts[2]
    remainder = parts[5] if len(parts) > 5 else ""
    if "/" in remainder:
        rtype = remainder.split("/", 1)[0]
    elif ":" in remainder:
        rtype = remainder.split(":", 1)[0]
    else:
        rtype = ""
    return f"{service}:{rtype}" if rtype else service


def name_of(arn: str) -> str:
    if "/" in arn:
        return arn.rsplit("/", 1)[-1]
    return arn.rsplit(":", 1)[-1]


def is_denied(arn: str, tags: list[dict]) -> bool:
    if any(t.get("Key") == _AUTOSCALING_TAG for t in tags or []):
        return True
    return resource_type_of(arn) in DENY_TYPES


def enumerate_resources(region: str, tagging: Any) -> set[str]:
    include_global = region == "us-east-1"
    arns: set[str] = set()
    for page in tagging.get_paginator("get_resources").paginate():
        for m in page.get("ResourceTagMappingList", []):
            arn = m.get("ResourceARN", "")
            if not arn:
                continue
            if not include_global and service_of(arn) in GLOBAL_SERVICES:
                continue
            if is_denied(arn, m.get("Tags", [])):
                continue
            arns.add(arn)
    return arns
