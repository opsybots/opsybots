# SPDX-License-Identifier: Apache-2.0
"""A finding's `resource.ids` must be actionable resources, not API object identifiers (#297).

sunset-scanner shipped AWS Health **event ARNs** as the "Affected" list the dashboard renders,
on findings typed as the underlying service's resource. A customer opening that finding got a
list of identifiers for AWS's notification objects rather than the things to change. It was
fixed for sunset alone in #293, and nothing stopped any other agent doing the same.

The invariant: when an id is an ARN, the service it names must be the service the finding's
`resource.type` declares. That is exactly what the sunset defect violated, `aws:lambda:function`
carrying `arn:aws:health:...`, and it needs no knowledge of any particular scanner.

Deliberately narrow, because a false positive here would fire on healthy runs forever:

- non-ARN ids are never judged. Function names, bucket names, control ids, instance ids and
  `service/<cluster>/<name>` are all legitimate and carry no service to compare.
- a type whose service segment is SYNTHETIC is skipped entirely. Several are, and they are
  heterogeneous on purpose: drift-watcher's `aws:drift:resource` holds ARNs from every service
  in the account, and that is the whole point of the agent.
- ARN spellings that differ from the declared type by convention are aliased rather than
  reported. `aws:opensearch:domain` really does use `arn:aws:es:...`.

No module here raises. This reports, and the caller records it, because these agents run in a
customer's account where a crash is worse than a wrong label.
"""

from __future__ import annotations

import re
from typing import Any, Iterable

# `arn:<partition>:<service>:...`. Only the service segment is needed, and the partition is
# allowed to be anything so aws-us-gov and aws-cn ARNs parse the same way.
_ARN = re.compile(r"^arn:[^:]*:([^:]+):")

# Type-service segments that are not AWS services at all. Findings under these describe a
# roll-up, an inventory, or a cross-service set, so their ids are heterogeneous BY DESIGN and
# comparing them against one service would be meaningless.
_SYNTHETIC_TYPE_SERVICES = frozenset(
    {
        "meta",  # cost-explorer / region / detection-coverage roll-ups
        "drift",  # drift-watcher: every service in the account, on purpose
        "coverage",  # security-scanner's coverage-gap report
        "threat-scanner",  # threat-scanner's own cap/coverage findings
        "compute-optimizer",  # recommendations spanning EC2, EBS, Lambda, ECS
    }
)

# Where the ARN spelling and the declared type spelling differ by AWS convention rather than by
# mistake. Keyed by the TYPE segment, valued by the ARN segment it is allowed to appear as.
_ARN_SERVICE_ALIASES: dict[str, frozenset[str]] = {
    "elasticloadbalancingv2": frozenset({"elasticloadbalancing"}),
    "opensearch": frozenset({"es", "opensearch"}),
    "accessanalyzer": frozenset({"access-analyzer"}),
    "access-analyzer": frozenset({"accessanalyzer"}),
    "securityhub": frozenset({"securityhub"}),
    # An RDS reserved-instance finding names RDS resources; the coverage/utilization kinds are
    # aggregates but still RDS-scoped, so no alias is needed beyond the identity.
}


def _arn_service(value: Any) -> str | None:
    if not isinstance(value, str):
        return None
    match = _ARN.match(value)
    return match.group(1) if match else None


def _type_service(resource_type: Any) -> str | None:
    """The service segment of an `aws:<service>:<kind>` type string."""
    if not isinstance(resource_type, str):
        return None
    parts = resource_type.split(":")
    if len(parts) < 2 or parts[0] != "aws":
        return None
    return parts[1] or None


def audit_resource_ids(findings: Iterable[Any]) -> dict[str, int]:
    """Count findings whose ARN ids name a different service than their type declares.

    Returns a rule-id -> count mapping in the same shape `output_contract` produces, so a caller
    can merge it straight into a run's `contract_violations`. An empty dict means clean.
    """
    offenders = 0
    for finding in findings:
        resource = getattr(finding, "resource", None)
        if resource is None:
            continue
        declared = _type_service(getattr(resource, "type", None))
        if declared is None or declared in _SYNTHETIC_TYPE_SERVICES:
            continue
        allowed = {declared} | set(_ARN_SERVICE_ALIASES.get(declared, ()))
        ids = getattr(resource, "ids", None) or []
        if any((service := _arn_service(i)) is not None and service not in allowed for i in ids):
            offenders += 1
    return {"resource-ids-foreign-service": offenders} if offenders else {}
