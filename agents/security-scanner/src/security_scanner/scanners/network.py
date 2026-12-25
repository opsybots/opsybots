# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ._common import SENSITIVE_PORTS, _candidate

# ============ Tier 1: security group internet exposure (per-region) ============

# Both security group findings ask for narrower source ranges.
_NARROWED_SOURCE_WARNING = (
    "Anyone connecting from outside the new ranges is cut off, so check who uses the rule first."
)


def scan_sg_internet_exposure(region: str, ec2) -> list[Finding]:
    """Security groups that allow 0.0.0.0/0 ingress on a sensitive port."""
    sgs: list[dict] = []
    for page in ec2.get_paginator("describe_security_groups").paginate():
        sgs.extend(page.get("SecurityGroups", []))
    if not sgs:
        return []
    open_sensitive: list[dict] = []
    open_broad: list[dict] = []  # all-ports / -1
    for sg in sgs:
        for perm in sg.get("IpPermissions", []) or []:
            # Both address families. Reading IpRanges alone missed `::/0` entirely, so a
            # dual-stack VPC with SSH open to the IPv6 internet produced no finding at all
            # (#298). An all-clear on an internet-exposed admin port is the worst direction
            # this scanner can fail in, and AWS returns the two families in separate keys.
            internet = any(
                ipr.get("CidrIp") == "0.0.0.0/0" for ipr in perm.get("IpRanges", []) or []
            ) or any(ipr.get("CidrIpv6") == "::/0" for ipr in perm.get("Ipv6Ranges", []) or [])
            if not internet:
                continue
            proto = perm.get("IpProtocol")
            from_p = perm.get("FromPort")
            to_p = perm.get("ToPort")
            entry = {
                "sg_id": sg["GroupId"],
                "sg_name": sg.get("GroupName"),
                "vpc_id": sg.get("VpcId"),
                "protocol": proto,
                "from_port": from_p,
                "to_port": to_p,
            }
            broad = proto == "-1" or (from_p == 0 and to_p == 65535)
            if broad:
                open_broad.append(entry)
            # NOT elif, and that is the fix. A rule opening every protocol or the full port
            # range to the internet trivially includes 22, 3389 and every database port
            # SENSITIVE_PORTS names, so routing it only to the broad finding drafted it
            # `medium` while a rule opening ONLY port 22 drafted `high`. That inversion is the
            # wrong way round on a security agent: the wider rule is the worse one.
            if broad:
                hits = [f"{sp} ({name})" for sp, name in SENSITIVE_PORTS.items()]
            elif from_p is not None and to_p is not None:
                hits = [
                    f"{sp} ({name})" for sp, name in SENSITIVE_PORTS.items() if from_p <= sp <= to_p
                ]
            else:
                hits = []
            if hits:
                e = dict(entry)
                e["matched_ports"] = hits
                open_sensitive.append(e)
    if not (open_sensitive or open_broad):
        return []
    out: list[Finding] = []
    if open_sensitive:
        out.append(
            _candidate(
                finding_id=f"sec-sg-sensitive-ports-{region}",
                severity_str="high",
                title=f"{len(open_sensitive)} security group rule(s) opening sensitive ports to the internet",
                description=(
                    f"{len(open_sensitive)} security group rule(s) in {region} allow internet ingress on ports "
                    "commonly used by databases (5432/3306/1433/27017/6379), administrative protocols (22/3389), "
                    "or other sensitive services. Direct internet exposure of these ports is a top-tier compromise vector."
                ),
                resource_type="aws:ec2:security-group-rule",
                resource_ids=[e["sg_id"] for e in open_sensitive],
                region=region,
                evidence_query="ec2.describe_security_groups filter IpPermissions[?CidrIp==`0.0.0.0/0` || CidrIpv6==`::/0` and matches sensitive ports]",
                evidence_raw=open_sensitive,
                rec_summary="Replace 0.0.0.0/0 and ::/0 with specific source CIDRs (office IPs, peered-VPC ranges, bastion SG). Use Session Manager or VPN for admin access instead of internet-exposed SSH/RDP.",
                rec_warning=_NARROWED_SOURCE_WARNING,
                tags=["security-group", "network-exposure", "ingress"],
            )
        )
    if open_broad:
        out.append(
            _candidate(
                finding_id=f"sec-sg-broad-internet-{region}",
                severity_str="medium",
                title=f"{len(open_broad)} security group rule(s) with all-protocols / wide-port internet ingress",
                description=(
                    f"{len(open_broad)} security group rule(s) in {region} allow ALL protocols (or 0-65535) "
                    "from the internet (0.0.0.0/0 or ::/0). This can be intentional, for example on a "
                    "firewall appliance, but the agent flags it for triage; narrow scoping is preferred "
                    "where possible."
                ),
                resource_type="aws:ec2:security-group-rule",
                resource_ids=[e["sg_id"] for e in open_broad],
                region=region,
                evidence_query="ec2.describe_security_groups filter IpPermissions[?CidrIp==`0.0.0.0/0` || CidrIpv6==`::/0` and (Protocol==`-1` or full-range)]",
                evidence_raw=open_broad,
                rec_summary="Confirm each rule is intentional (firewall mgmt, public web). For non-intentional, restrict source CIDRs and protocol/port range.",
                rec_warning=_NARROWED_SOURCE_WARNING,
                tags=["security-group", "network-exposure", "ingress", "broad"],
            )
        )
    return out


# ============ Tier 2: per-resource posture ============


def scan_ec2_imdsv1(region: str, ec2) -> list[Finding]:
    """EC2 instances allowing IMDSv1 (HttpTokens=optional)."""
    instances: list[dict] = []
    for page in ec2.get_paginator("describe_instances").paginate():
        for r in page.get("Reservations", []):
            for inst in r.get("Instances", []):
                if inst.get("State", {}).get("Name") == "terminated":
                    continue
                mo = inst.get("MetadataOptions", {})
                if mo.get("HttpTokens") == "optional":
                    instances.append(
                        {
                            "instance_id": inst["InstanceId"],
                            "instance_type": inst.get("InstanceType"),
                            "name": next(
                                (t["Value"] for t in inst.get("Tags", []) if t["Key"] == "Name"),
                                None,
                            ),
                            "state": inst.get("State", {}).get("Name"),
                        }
                    )
    if not instances:
        return []
    return [
        _candidate(
            finding_id=f"sec-ec2-imdsv1-{region}",
            severity_str="high",
            title=f"{len(instances)} EC2 instance(s) allowing IMDSv1 in {region}",
            description=(
                f"{len(instances)} EC2 instance(s) in {region} have HttpTokens=`optional` (IMDSv1 allowed). "
                "IMDSv1 answers requests that carry no session token, which is what lets a server-side "
                "request forgery (SSRF) bug read the instance's role credentials; IMDSv2 adds defense in "
                "depth against it. Once IMDSv2 is required, IMDSv1 calls fail, so check that nothing "
                "still makes them before enforcing it."
            ),
            resource_type="aws:ec2:instance",
            resource_ids=[i["instance_id"] for i in instances],
            region=region,
            evidence_query="ec2.describe_instances filter MetadataOptions.HttpTokens=optional",
            evidence_raw=instances,
            rec_summary="Once each instance's MetadataNoToken CloudWatch metric reads zero (older SDKs may need updating first), run modify-instance-metadata-options --http-tokens required --http-endpoint enabled on it.",
            confidence="high",
            tags=["ec2", "imdsv1", "ssrf", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


# ============ Tier 2: ELB TLS posture (per-region) ============


def scan_elb_tls_policies(region: str, elbv2) -> list[Finding]:
    # Policies that still negotiate TLS 1.0 or 1.1. The last three are TLS-1.3-BRANDED and were
    # the gap: AWS's own "Protocols by policy" table lists TLS 1.0 and 1.1 as supported for both
    # TLS13-1-0 policies and TLS 1.1 for TLS13-1-1, and AWS routes backend connections for any
    # TLS 1.3 front end to ELBSecurityPolicy-TLS13-1-0-2021-06 by default, so a listener reaches
    # one by AWS's own routing rather than by choosing it.
    # Source: https://docs.aws.amazon.com/elasticloadbalancing/latest/application/describe-ssl-policies.html
    # Verified 2026-09-11.
    deprecated_policies = {
        "ELBSecurityPolicy-2016-08",
        "ELBSecurityPolicy-TLS-1-0-2015-04",
        "ELBSecurityPolicy-TLS-1-1-2017-01",
        "ELBSecurityPolicy-TLS13-1-1-2021-06",
        "ELBSecurityPolicy-TLS13-1-0-2021-06",
        "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    }
    lbs: list[dict] = []
    try:
        for page in elbv2.get_paginator("describe_load_balancers").paginate():
            lbs.extend(page.get("LoadBalancers", []))
    except ClientError as e:
        if skip_if_refused(e, "elasticloadbalancing:DescribeLoadBalancers"):
            return []
        raise
    if not lbs:
        return []
    issues: list[dict] = []
    for lb in lbs:
        if lb.get("Scheme") != "internet-facing":
            continue
        try:
            listeners = [
                listener
                for page in elbv2.get_paginator("describe_listeners").paginate(
                    LoadBalancerArn=lb["LoadBalancerArn"]
                )
                for listener in page.get("Listeners", [])
            ]
        except ClientError as e:
            # A balancer deleted since the listing is gone, an answer; a refusal is recorded.
            if e.response.get("Error", {}).get("Code", "") == "LoadBalancerNotFound":
                continue
            if skip_if_refused(e, "elasticloadbalancing:DescribeListeners"):
                continue
            raise
        for listener in listeners:
            if listener.get("Protocol") not in {"HTTPS", "TLS"}:
                continue
            policy = listener.get("SslPolicy")
            if policy in deprecated_policies:
                issues.append(
                    {
                        "lb_name": lb.get("LoadBalancerName"),
                        "listener_arn": listener["ListenerArn"],
                        "port": listener.get("Port"),
                        "ssl_policy": policy,
                    }
                )
    if not issues:
        return []
    return [
        _candidate(
            finding_id=f"sec-elb-deprecated-tls-{region}",
            severity_str="medium",
            title=f"{len(issues)} internet-facing ELB listener(s) using deprecated TLS policy in {region}",
            description=(
                f"{len(issues)} HTTPS/TLS listener(s) on internet-facing load balancers use a security "
                "policy that still allows TLS 1.0 or 1.1. Modern browsers and most compliance frameworks "
                "require TLS 1.2+; some require 1.3."
            ),
            resource_type="aws:elasticloadbalancingv2:listener",
            resource_ids=[i["listener_arn"] for i in issues],
            region=region,
            evidence_query="elbv2.describe_load_balancers + describe_listeners filter SslPolicy in deprecated",
            evidence_raw=issues,
            rec_summary="Update each listener to ELBSecurityPolicy-TLS13-1-2-2021-06 (or TLS13-1-3-2021-06 for TLS-1.3-only) via modify-listener.",
            rec_warning=(
                "Clients that cannot use TLS 1.2 or newer are turned away, and a TLS 1.3 only policy "
                "turns away TLS 1.2 clients too, so check who connects first."
            ),
            tags=["elb", "tls", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


# ============ API Gateway REST API TLS posture (per-region) ============
#
# TLS_1_0 is the one policy that still negotiates TLS 1.0 and 1.1, for every endpoint type, and it
# is what AWS ASSIGNS a Regional or edge-optimized REST API created without one. Private APIs and
# every custom domain type default to TLS_1_2, so only an explicit TLS_1_0 fails them. HTTP and
# WebSocket APIs (apigatewayv2) are TLS 1.2 only, so they cannot fail and are not read.
# Source: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-security-policies-list.html
# Verified 2026-12-16.
#
# PRIVATE endpoints are skipped, the same line elb_tls_policies draws at internal load balancers:
# the rubric places this finding as an internet-facing one, and a private API answers only inside
# the VPC.
#
# GetRestApis and GetDomainNames are both authorized as apigateway:GET, so the role grants it on
# exactly their two collection paths and nothing else (on "*" it would reach API key values).
#
# The recommendations follow what AWS lets each resource move to. A REST API cannot be updated from
# TLS_1_0 to TLS_1_2, so an API's fix is an enhanced SecurityPolicy_* policy, and every enhanced
# policy needs an endpoint access mode. Only Regional and private endpoints offer the PQ policies
# (hybrid post-quantum key exchange, none of them TLS 1.3-only); an edge-optimized API or domain
# takes only the *_EDGE policies, TLS_1_0, and (domains only) TLS_1_2. The PQ policy named below
# accepts TLS 1.3 and the same TLS 1.2 ciphers as TLS_1_2. An enhanced policy rules out mutual TLS
# on a domain and an HTTP API mapped to it, which leaves TLS_1_2 as the minimum fix there.
# Sources: the supported-policies page above; apigateway-security-policies.html ("You can't
# update the security policy for an API from TLS_1_0 to TLS_1_2"); and
# apigateway-custom-domain-tls-version.html. Verified 2026-12-16.
_APIGW_PQ_POLICY = "SecurityPolicy_TLS13_1_2_PQ_2025_09"
_APIGW_TLS10_POLICIES = frozenset({"TLS_1_0"})
_APIGW_API_DEFAULT_POLICY = "TLS_1_0"  # Regional and edge-optimized REST APIs
_APIGW_TLS_WARNING = (
    "Clients that cannot use TLS 1.2 or newer stop connecting, so check the TLS version in the "
    "access logs first."
)


def _endpoint_types(item: dict) -> list[str]:
    return list((item.get("endpointConfiguration") or {}).get("types") or [])


def scan_apigateway_tls_policy(region: str, apigateway) -> list[Finding]:
    """REST APIs and custom domain names whose security policy still allows TLS 1.0 and 1.1."""
    apis: list[dict] = []
    try:
        for page in apigateway.get_paginator("get_rest_apis").paginate():
            apis.extend(page.get("items", []))
    except ClientError as e:
        # Recorded, and the domains below are still judged.
        if not skip_if_refused(e, "apigateway:GET"):
            raise
    domains: list[dict] = []
    try:
        for page in apigateway.get_paginator("get_domain_names").paginate():
            domains.extend(page.get("items", []))
    except ClientError as e:
        if not skip_if_refused(e, "apigateway:GET"):
            raise

    weak_apis: list[dict] = []
    for api in apis:
        # A disabled default endpoint answers no client: the API is reached only through a
        # custom domain, whose own policy is judged below.
        if api.get("disableExecuteApiEndpoint"):
            continue
        types = _endpoint_types(api)
        if "PRIVATE" in types:
            continue
        policy = api.get("securityPolicy")
        if (policy or _APIGW_API_DEFAULT_POLICY) not in _APIGW_TLS10_POLICIES:
            continue
        weak_apis.append(
            {
                "api_id": api["id"],
                "name": api.get("name"),
                "endpoint_types": types,
                # None means the API never set one and runs on AWS's default for its type.
                "security_policy": policy,
            }
        )

    weak_domains: list[dict] = []
    for d in domains:
        types = _endpoint_types(d)
        if "PRIVATE" in types:
            continue
        policy = d.get("securityPolicy")
        if policy not in _APIGW_TLS10_POLICIES:
            continue
        weak_domains.append(
            {"domain_name": d["domainName"], "endpoint_types": types, "security_policy": policy}
        )

    out: list[Finding] = []
    if weak_apis:
        out.append(
            _candidate(
                finding_id=f"sec-apigw-api-deprecated-tls-{region}",
                severity_str="medium",
                title=(
                    f"{len(weak_apis)} API Gateway REST API(s) accepting TLS 1.0 and 1.1 in {region}"
                ),
                description=(
                    f"{len(weak_apis)} REST API(s) in {region} serve their default execute-api "
                    "endpoint under the TLS_1_0 security policy, which still negotiates TLS 1.0 "
                    "and 1.1. It is the policy AWS assigns a Regional or edge-optimized REST API "
                    "created without one, so an API nobody configured lands on it. Most compliance "
                    "frameworks require TLS 1.2 or later."
                ),
                resource_type="aws:apigateway:restapi",
                resource_ids=[a["api_id"] for a in weak_apis],
                region=region,
                evidence_query=(
                    "apigateway.get_rest_apis filter securityPolicy (unset reads as TLS_1_0) == "
                    "TLS_1_0, excluding PRIVATE endpoints and disableExecuteApiEndpoint=true"
                ),
                evidence_raw=weak_apis,
                rec_summary=(
                    "AWS does not let a REST API move from TLS_1_0 to TLS_1_2, so set an enhanced "
                    "policy: one update-rest-api call patching /securityPolicy and "
                    "/endpointAccessMode (BASIC while clients are checked, then STRICT), then "
                    "redeploy the API. For a Regional API use "
                    f"{_APIGW_PQ_POLICY}, which accepts TLS 1.3 and the same TLS 1.2 ciphers as "
                    "TLS_1_2 and offers a hybrid post-quantum key exchange. An edge-optimized API "
                    "has no post-quantum policy; use SecurityPolicy_TLS12_2018_EDGE. If clients "
                    "reach the API only through a custom domain, disable the default execute-api "
                    "endpoint instead."
                ),
                rec_warning=_APIGW_TLS_WARNING,
                tags=["apigateway", "tls", "compliance"],
                metadata={"compliance_signal": True},
            )
        )
    if weak_domains:
        out.append(
            _candidate(
                finding_id=f"sec-apigw-domain-deprecated-tls-{region}",
                severity_str="medium",
                title=(
                    f"{len(weak_domains)} API Gateway custom domain name(s) accepting TLS 1.0 "
                    f"and 1.1 in {region}"
                ),
                description=(
                    f"{len(weak_domains)} API Gateway custom domain name(s) in {region} use the "
                    "TLS_1_0 security policy, which still negotiates TLS 1.0 and 1.1 for every API "
                    "mapped to them. Most compliance frameworks require TLS 1.2 or later."
                ),
                resource_type="aws:apigateway:domainname",
                resource_ids=[d["domain_name"] for d in weak_domains],
                region=region,
                evidence_query=(
                    "apigateway.get_domain_names filter securityPolicy == TLS_1_0, excluding "
                    "PRIVATE endpoints"
                ),
                evidence_raw=weak_domains,
                rec_summary=(
                    "Set each domain's security policy with update-domain-name. For a Regional "
                    f"domain use {_APIGW_PQ_POLICY} with /endpointAccessMode (BASIC while clients "
                    "are checked, then STRICT): it accepts TLS 1.3 and the same TLS 1.2 ciphers "
                    "as TLS_1_2 and offers a hybrid post-quantum key exchange. An edge-optimized "
                    "domain has no post-quantum policy, and no enhanced policy can serve a domain "
                    "an HTTP API is mapped to or one using mutual TLS; for those, set TLS_1_2, "
                    "the minimum fix."
                ),
                rec_warning=_APIGW_TLS_WARNING,
                tags=["apigateway", "tls", "compliance"],
                metadata={"compliance_signal": True},
            )
        )
    return out
