# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from typing import Any

from opsybots_agents.own_resources import OwnResources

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
_STACK_TAG = "aws:cloudformation:stack-id"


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


def enumerate_resources(region: str, tagging: Any) -> dict[str, str | None]:
    """Each resource's ARN, to the CloudFormation stack that made it, if one did."""
    include_global = region == "us-east-1"
    resources: dict[str, str | None] = {}
    for page in tagging.get_paginator("get_resources").paginate():
        for m in page.get("ResourceTagMappingList", []):
            arn = m.get("ResourceARN", "")
            if not arn:
                continue
            if not include_global and service_of(arn) in GLOBAL_SERVICES:
                continue
            tags = m.get("Tags", [])
            if is_denied(arn, tags):
                continue
            resources[arn] = next(
                (t.get("Value") for t in tags if t.get("Key") == _STACK_TAG), None
            )
    return resources


def own_arns(resources: dict[str, str | None], own: OwnResources) -> set[str]:
    """What OpsyBots created: what its name shows, the stacks that made those, and all else in them.

    Most of what the dashboard's stack creates has a generated name (the database, the sign-in
    pool, the APIs), and only the stack says whose it is.
    """
    named = {arn for arn in resources if own.resource(arn)}
    stacks = {resources[arn] for arn in named} - {None}
    return named | {arn for arn, stack in resources.items() if stacks & {arn, stack}}
