# SPDX-License-Identifier: Apache-2.0
"""Load balancer TLS policies: does a listener negotiate a hybrid post-quantum key exchange."""

from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import ENDPOINT_KEY_EXCHANGE
from ._common import _candidate, is_public_scheme

CHECK_ELB = "elb_listener_key_exchange"
# Both named in the ALB and NLB security-policy tables. The 1-2 policy admits TLS 1.2; the 1-3 one
# is TLS 1.3 only, so a listener already held to TLS 1.3 is told the 1-3 policy and loses nothing.
PQ_POLICY = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
PQ_POLICY_TLS13_ONLY = "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09"
_TLS_LISTENER = {"HTTPS", "TLS"}
_CLASSIC_TLS = {"HTTPS", "SSL"}


def _exposure(scheme: str | None) -> str:
    return "public" if is_public_scheme(scheme) else "internal"


def _target(policy: str) -> str:
    """The post-quantum policy that keeps the listener's current TLS floor."""
    return PQ_POLICY_TLS13_ONLY if "TLS13-1-3" in policy else PQ_POLICY


def _read_listeners(region: str, elbv2, inventory: list[InventoryItem]) -> list[dict[str, str]]:
    """Inventory every TLS listener; return the classical ones as small evidence dicts."""
    gaps: list[dict[str, str]] = []
    try:
        lbs = [
            lb
            for page in elbv2.get_paginator("describe_load_balancers").paginate()
            for lb in page.get("LoadBalancers", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancers"):
            return gaps
        raise
    for lb in lbs:
        exposure = _exposure(lb.get("Scheme"))
        try:
            listeners = [
                lst
                for page in elbv2.get_paginator("describe_listeners").paginate(
                    LoadBalancerArn=lb["LoadBalancerArn"]
                )
                for lst in page.get("Listeners", []) or []
            ]
        except ClientError as e:
            if skip_if_refused(e, "elasticloadbalancing:DescribeListeners"):
                return gaps
            raise
        for lst in listeners:
            if lst.get("Protocol") not in _TLS_LISTENER:
                continue
            policy = lst.get("SslPolicy") or ""
            ready = "-PQ-" in policy
            arn = lst["ListenerArn"]
            inventory.append(
                InventoryItem(
                    check=CHECK_ELB,
                    surface="elbv2-listener",
                    region=region,
                    resource_id=arn,
                    setting="SslPolicy",
                    value=policy or None,
                    status="ready" if ready else "gap",
                    exposure=exposure,  # type: ignore[arg-type]
                    note=(
                        "Policy offers a hybrid post-quantum key exchange."
                        if ready
                        else f"Policy has no post-quantum key exchange; move to {_target(policy)}."
                    ),
                )
            )
            if not ready:
                gaps.append(
                    {
                        "resource_id": arn,
                        "policy": policy,
                        "exposure": exposure,
                        "target_policy": _target(policy),
                    }
                )
    return gaps


def _read_classic(region: str, elb, inventory: list[InventoryItem]) -> list[dict[str, str]]:
    gaps: list[dict[str, str]] = []
    try:
        lbs = [
            lb
            for page in elb.get_paginator("describe_load_balancers").paginate()
            for lb in page.get("LoadBalancerDescriptions", []) or []
        ]
    except ClientError as e:
        if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancers"):
            return gaps
        raise
    for lb in lbs:
        protocols = [
            (ld.get("Listener") or {}).get("Protocol") for ld in lb.get("ListenerDescriptions", [])
        ]
        tls = [p for p in protocols if p in _CLASSIC_TLS]
        if not tls:
            continue
        name = lb["LoadBalancerName"]
        exposure = _exposure(lb.get("Scheme"))
        inventory.append(
            InventoryItem(
                check=CHECK_ELB,
                surface="classic-elb",
                region=region,
                resource_id=name,
                setting="Protocol",
                value=tls[0],
                status="gap",
                exposure=exposure,  # type: ignore[arg-type]
                note=(
                    "Classic load balancers cannot offer a post-quantum key exchange; "
                    "move to ALB or NLB."
                ),
            )
        )
        gaps.append({"resource_id": name, "protocol": tls[0], "exposure": exposure})
    return gaps


def scan_elb_listener_key_exchange(
    region: str, elbv2, elb, inventory: list[InventoryItem]
) -> list[Finding]:
    findings: list[Finding] = []

    listener_gaps = _read_listeners(region, elbv2, inventory)
    if listener_gaps:
        n = len(listener_gaps)
        acute = any(g["exposure"] == "public" for g in listener_gaps)
        targets = {g["target_policy"] for g in listener_gaps}
        if targets == {PQ_POLICY_TLS13_ONLY}:
            rec = f"Move each listener to the {PQ_POLICY_TLS13_ONLY} security policy."
        elif targets == {PQ_POLICY}:
            rec = f"Move each listener to the {PQ_POLICY} security policy. It also admits TLS 1.2."
        else:
            rec = (
                f"Move each listener held to TLS 1.3 only to {PQ_POLICY_TLS13_ONLY}, and every "
                f"other listener to {PQ_POLICY}, which also admits TLS 1.2."
            )
        findings.append(
            _candidate(
                finding_id=f"qr-elb-classical-{region}",
                severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=acute),
                title=f"{n} load balancer listener(s) negotiate a classical-only key exchange",
                description=(
                    f"{n} HTTPS or TLS listener(s) use a security policy without a hybrid "
                    "post-quantum key exchange, so recorded traffic stays exposed to later "
                    "decryption by a future quantum computer."
                    + (" At least one is internet-facing." if acute else "")
                ),
                resource_type="aws:elasticloadbalancingv2:listener",
                resource_ids=[g["resource_id"] for g in listener_gaps],
                region=region,
                evidence_query="elbv2:DescribeLoadBalancers + DescribeListeners (SslPolicy)",
                evidence_raw=listener_gaps,
                rec_summary=rec,
                tags=["post-quantum", "tls", "load-balancer"],
                metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": acute}),
            )
        )

    classic_gaps = _read_classic(region, elb, inventory)
    if classic_gaps:
        n = len(classic_gaps)
        acute = any(g["exposure"] == "public" for g in classic_gaps)
        findings.append(
            _candidate(
                finding_id=f"qr-classic-elb-tls-{region}",
                severity_str=ENDPOINT_KEY_EXCHANGE.severity(n, acute=acute),
                title=f"{n} Classic Load Balancer(s) terminate TLS without a post-quantum option",
                description=(
                    f"{n} Classic Load Balancer(s) have an HTTPS or SSL listener. Classic "
                    "load balancers cannot offer a hybrid post-quantum key exchange."
                    + (" At least one is internet-facing." if acute else "")
                ),
                resource_type="aws:elasticloadbalancing:loadbalancer",
                resource_ids=[g["resource_id"] for g in classic_gaps],
                region=region,
                evidence_query="elb:DescribeLoadBalancers (ListenerDescriptions)",
                evidence_raw=classic_gaps,
                rec_summary=(
                    f"Move to an ALB or NLB and attach the {PQ_POLICY} security policy; "
                    "Classic cannot offer it."
                ),
                tags=["post-quantum", "tls", "load-balancer", "classic"],
                metadata=ENDPOINT_KEY_EXCHANGE.with_ceiling({"public": acute}),
            )
        )
    return findings
