# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals


def _err(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _ListenerPaginator:
    def __init__(self, pages_by_lb_arn):
        self._pages_by_lb_arn = pages_by_lb_arn

    def paginate(self, LoadBalancerArn):
        return iter(self._pages_by_lb_arn[LoadBalancerArn])


class _FakeELBv2:
    def __init__(self, lb_pages, listener_pages_by_lb_arn):
        self._lb_paginator = _FakePaginator(lb_pages)
        self._listener_pages_by_lb_arn = listener_pages_by_lb_arn

    def get_paginator(self, name):
        if name == "describe_load_balancers":
            return self._lb_paginator
        assert name == "describe_listeners"
        return _ListenerPaginator(self._listener_pages_by_lb_arn)


_LB_ARN = "arn:aws:elasticloadbalancing:us-east-1:111:loadbalancer/app/my-lb/abc"


def test_deprecated_tls_listener_on_second_page_is_flagged():
    from security_scanner.scanners import scan_elb_tls_policies

    # A clean HTTP listener sits on page one; the HTTPS listener with a deprecated
    # SSL policy is on page two. It is only flagged if every listener page is read.
    elbv2 = _FakeELBv2(
        lb_pages=[
            {
                "LoadBalancers": [
                    {
                        "LoadBalancerArn": _LB_ARN,
                        "LoadBalancerName": "my-lb",
                        "Scheme": "internet-facing",
                    }
                ]
            }
        ],
        listener_pages_by_lb_arn={
            _LB_ARN: [
                {
                    "Listeners": [
                        {
                            "ListenerArn": _LB_ARN + "/listener/http",
                            "Protocol": "HTTP",
                            "Port": 80,
                        }
                    ]
                },
                {
                    "Listeners": [
                        {
                            "ListenerArn": _LB_ARN + "/listener/https",
                            "Protocol": "HTTPS",
                            "Port": 443,
                            "SslPolicy": "ELBSecurityPolicy-2016-08",
                        }
                    ]
                },
            ]
        },
    )
    findings = scan_elb_tls_policies("us-east-1", elbv2)
    assert len(findings) == 1
    assert findings[0].resource.ids == [_LB_ARN + "/listener/https"]


def test_no_findings_when_only_modern_tls_policy_in_use():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _FakeELBv2(
        lb_pages=[
            {
                "LoadBalancers": [
                    {
                        "LoadBalancerArn": _LB_ARN,
                        "LoadBalancerName": "my-lb",
                        "Scheme": "internet-facing",
                    }
                ]
            }
        ],
        listener_pages_by_lb_arn={
            _LB_ARN: [
                {
                    "Listeners": [
                        {
                            "ListenerArn": _LB_ARN + "/listener/https",
                            "Protocol": "HTTPS",
                            "Port": 443,
                            "SslPolicy": "ELBSecurityPolicy-TLS13-1-2-2021-06",
                        }
                    ]
                }
            ]
        },
    )
    assert scan_elb_tls_policies("us-east-1", elbv2) == []


class _ELBFailing:
    """Serves one internet-facing LB per name in `lbs`; the listener read fails for the named
    LBs with `error`, and the LB listing itself fails with `list_error` when given."""

    def __init__(self, lbs, failing=(), error=None, list_error=None):
        self._lbs = lbs
        self._failing = set(failing)
        self._error = error
        self._list_error = list_error

    def get_paginator(self, name):
        outer = self
        if name == "describe_load_balancers":

            class _LBs:
                def paginate(self):
                    if outer._list_error is not None:
                        raise outer._list_error
                    return iter(
                        [
                            {
                                "LoadBalancers": [
                                    {
                                        "LoadBalancerArn": f"{_LB_ARN}-{n}",
                                        "LoadBalancerName": n,
                                        "Scheme": "internet-facing",
                                    }
                                    for n in outer._lbs
                                ]
                            }
                        ]
                    )

            return _LBs()

        class _Listeners:
            def paginate(self, LoadBalancerArn):
                n = LoadBalancerArn.rsplit("-", 1)[1]
                if n in outer._failing:
                    raise outer._error
                return iter(
                    [
                        {
                            "Listeners": [
                                {
                                    "ListenerArn": f"{LoadBalancerArn}/l",
                                    "Protocol": "HTTPS",
                                    "Port": 443,
                                    "SslPolicy": "ELBSecurityPolicy-2016-08",
                                }
                            ]
                        }
                    ]
                )

        return _Listeners()


def test_elb_every_listener_read_refused_records_the_count():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing(["a", "b"], failing=["a", "b"], error=_err("AccessDenied"))
    with capture_refusals() as rec:
        assert scan_elb_tls_policies("us-east-1", elbv2) == []
    assert rec == {"elasticloadbalancing:DescribeListeners": 2}


def test_elb_one_refused_load_balancer_beside_a_readable_one():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing(["a", "b"], failing=["a"], error=_err("AccessDenied"))
    with capture_refusals() as rec:
        findings = scan_elb_tls_policies("us-east-1", elbv2)
    assert [f.resource.ids for f in findings] == [[f"{_LB_ARN}-b/l"]]
    assert rec == {"elasticloadbalancing:DescribeListeners": 1}


def test_elb_a_load_balancer_deleted_mid_scan_is_skipped_not_refused():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing(["a", "b"], failing=["a"], error=_err("LoadBalancerNotFound"))
    with capture_refusals() as rec:
        findings = scan_elb_tls_policies("us-east-1", elbv2)
    assert [f.resource.ids for f in findings] == [[f"{_LB_ARN}-b/l"]]
    assert rec == {}


def test_elb_throttled_listener_read_raises():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing(["a"], failing=["a"], error=_err("Throttling"))
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_elb_tls_policies("us-east-1", elbv2)


def test_elb_refused_load_balancer_listing_records_the_action():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing([], list_error=_err("AccessDenied"))
    with capture_refusals() as rec:
        assert scan_elb_tls_policies("us-east-1", elbv2) == []
    assert rec == {"elasticloadbalancing:DescribeLoadBalancers": 1}


def test_elb_throttled_load_balancer_listing_raises():
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _ELBFailing([], list_error=_err("Throttling"))
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_elb_tls_policies("us-east-1", elbv2)


# --- scan_sg_internet_exposure: the posture logic, not just pagination (#298) -------------------
#
# This scanner runs daily in production and had no test of any kind. These pin the predicates
# that decide whether a rule is reported: what counts as "the internet", what counts as a
# sensitive port, and the sensitive/broad split.


class _FakeEC2SG:
    def __init__(self, sg_pages):
        self._pages = sg_pages

    def get_paginator(self, name):
        assert name == "describe_security_groups"
        return _FakePaginator([{"SecurityGroups": p} for p in self._pages])


def _sg(group_id, perms, name="sg", vpc="vpc-1"):
    return {"GroupId": group_id, "GroupName": name, "VpcId": vpc, "IpPermissions": perms}


def _perm(from_port, to_port, cidrs=("0.0.0.0/0",), proto="tcp", v6=()):
    return {
        "IpProtocol": proto,
        "FromPort": from_port,
        "ToPort": to_port,
        "IpRanges": [{"CidrIp": c} for c in cidrs],
        "Ipv6Ranges": [{"CidrIpv6": c} for c in v6],
    }


def _ids(findings):
    return {f.finding_id: f for f in findings}


def test_sg_sensitive_port_open_to_the_internet_is_high():
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(22, 22)])]])

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert set(by_id) == {"sec-sg-sensitive-ports-us-east-1"}
    finding = by_id["sec-sg-sensitive-ports-us-east-1"]
    assert finding.severity == "high"
    assert finding.resource.ids == ["sg-1"]
    assert finding.evidence.raw[0]["matched_ports"] == ["22 (SSH)"]


def test_sg_sensitive_port_open_only_to_a_private_cidr_is_not_flagged():
    """The whole point of the scanner is the 0.0.0.0/0 source. A locked-down SSH rule is fine."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(22, 22, cidrs=("10.0.0.0/8",))])]])

    assert scan_sg_internet_exposure("us-east-1", ec2) == []


def test_sg_non_sensitive_port_open_to_the_internet_is_not_flagged():
    """A public web port is the normal case and must not generate noise."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(443, 443)])]])

    assert scan_sg_internet_exposure("us-east-1", ec2) == []


def test_sg_port_range_spanning_a_sensitive_port_is_flagged():
    """`from_p <= sp <= to_p` is the load-bearing line: 20-30 contains SSH even though
    neither endpoint is 22."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(20, 30)])]])

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert "sec-sg-sensitive-ports-us-east-1" in by_id
    assert by_id["sec-sg-sensitive-ports-us-east-1"].evidence.raw[0]["matched_ports"] == [
        "22 (SSH)"
    ]


def test_sg_all_protocols_to_the_internet_is_reported_as_both():
    """REWRITTEN. This used to assert that only the broad medium finding fires, which codified
    the inversion: a rule opening every protocol to 0.0.0.0/0 trivially includes 22, 3389 and
    every database port SENSITIVE_PORTS names, yet it drafted medium while a rule opening only
    port 22 drafted high."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(None, None, proto="-1")])]])

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert set(by_id) == {
        "sec-sg-broad-internet-us-east-1",
        "sec-sg-sensitive-ports-us-east-1",
    }
    assert by_id["sec-sg-sensitive-ports-us-east-1"].severity == "high"
    assert by_id["sec-sg-sensitive-ports-us-east-1"].resource.ids == ["sg-1"]
    # Every sensitive port is exposed by an all-protocols rule, so all of them are named.
    assert "22 (SSH)" in by_id["sec-sg-sensitive-ports-us-east-1"].evidence.raw[0]["matched_ports"]


def test_sg_full_port_range_is_reported_as_both():
    """REWRITTEN for the same reason: 0-65535 contains every sensitive port."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(0, 65535)])]])

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert set(by_id) == {
        "sec-sg-broad-internet-us-east-1",
        "sec-sg-sensitive-ports-us-east-1",
    }


def test_sg_a_narrow_non_sensitive_rule_is_still_silent():
    """The negative control for LD7: widening the sensitive branch must not make every
    internet-facing port sensitive."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(8080, 8080)])]])
    assert scan_sg_internet_exposure("us-east-1", ec2) == []


def test_sg_a_broad_rule_not_open_to_the_internet_is_silent():
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(None, None, cidrs=("10.0.0.0/8",), proto="-1")])]])
    assert scan_sg_internet_exposure("us-east-1", ec2) == []


@pytest.mark.parametrize(
    "policy",
    [
        "ELBSecurityPolicy-TLS13-1-1-2021-06",
        "ELBSecurityPolicy-TLS13-1-0-2021-06",
        "ELBSecurityPolicy-TLS13-1-0-PQ-2025-09",
    ],
)
def test_a_tls13_named_policy_that_still_allows_tls10_or_11_is_flagged(policy):
    """AWS's own Protocols-by-policy table lists TLS 1.0 and 1.1 as supported for the two
    TLS13-1-0 policies and TLS 1.1 for TLS13-1-1. AWS also routes backend connections for any
    TLS 1.3 front end to ELBSecurityPolicy-TLS13-1-0-2021-06 by default, so these are policies
    customers land on rather than choose, and the TLS-1.3 branding is exactly what made them
    look safe."""
    from security_scanner.scanners import scan_elb_tls_policies

    elbv2 = _FakeELBv2(
        lb_pages=[
            {
                "LoadBalancers": [
                    {
                        "LoadBalancerArn": _LB_ARN,
                        "LoadBalancerName": "my-lb",
                        "Scheme": "internet-facing",
                    }
                ]
            }
        ],
        listener_pages_by_lb_arn={
            _LB_ARN: [
                {
                    "Listeners": [
                        {
                            "ListenerArn": _LB_ARN + "/listener/https",
                            "Protocol": "HTTPS",
                            "Port": 443,
                            "SslPolicy": policy,
                        }
                    ]
                }
            ]
        },
    )
    findings = scan_elb_tls_policies("us-east-1", elbv2)
    assert len(findings) == 1
    assert findings[0].evidence.raw[0]["ssl_policy"] == policy


def test_sg_sensitive_and_broad_rules_are_reported_separately():
    """UPDATED for LD7: sg-wide's broad rule trivially includes every sensitive port, so since
    the fix it is named on both findings, not just the broad one. sg-narrow only ever matched
    the sensitive-ports lens and stays there alone."""
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG(
        [
            [_sg("sg-narrow", [_perm(3389, 3389)])],
            [_sg("sg-wide", [_perm(None, None, proto="-1")])],
        ]
    )

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert set(by_id) == {"sec-sg-sensitive-ports-us-east-1", "sec-sg-broad-internet-us-east-1"}
    assert by_id["sec-sg-sensitive-ports-us-east-1"].resource.ids == ["sg-narrow", "sg-wide"]
    assert by_id["sec-sg-broad-internet-us-east-1"].resource.ids == ["sg-wide"]


def test_sg_open_to_the_ipv6_internet_is_flagged():
    """`::/0` is the internet exactly as `0.0.0.0/0` is.

    Found by writing this pass: the scanner read IpRanges only, so a dual-stack VPC with SSH
    open to ::/0 produced no finding at all. A security scanner reporting an all-clear on an
    internet-exposed SSH port is the worst failure direction it has.
    """
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(22, 22, cidrs=(), v6=("::/0",))])]])

    by_id = _ids(scan_sg_internet_exposure("us-east-1", ec2))

    assert set(by_id) == {"sec-sg-sensitive-ports-us-east-1"}
    assert by_id["sec-sg-sensitive-ports-us-east-1"].resource.ids == ["sg-1"]


def test_sg_open_to_a_specific_ipv6_prefix_is_not_flagged():
    from security_scanner.scanners import scan_sg_internet_exposure

    ec2 = _FakeEC2SG([[_sg("sg-1", [_perm(22, 22, cidrs=(), v6=("2001:db8::/32",))])]])

    assert scan_sg_internet_exposure("us-east-1", ec2) == []


# --- scan_ec2_imdsv1 ---------------------------------------------------------------------------


class _FakeEC2Instances:
    def __init__(self, reservation_pages):
        self._pages = reservation_pages

    def get_paginator(self, name):
        assert name == "describe_instances"
        return _FakePaginator([{"Reservations": p} for p in self._pages])


def _instance(instance_id, http_tokens="optional", state="running", tags=None):
    return {
        "InstanceId": instance_id,
        "InstanceType": "t3.micro",
        "State": {"Name": state},
        "MetadataOptions": {"HttpTokens": http_tokens},
        "Tags": tags or [],
    }


def test_imdsv1_optional_instance_is_flagged_high():
    from security_scanner.scanners import scan_ec2_imdsv1

    ec2 = _FakeEC2Instances([[{"Instances": [_instance("i-1")]}]])

    findings = scan_ec2_imdsv1("us-east-1", ec2)

    assert len(findings) == 1
    assert findings[0].severity == "high"
    assert findings[0].resource.ids == ["i-1"]
    assert findings[0].metadata["compliance_signal"] is True


def test_imdsv1_required_instance_is_not_flagged():
    from security_scanner.scanners import scan_ec2_imdsv1

    ec2 = _FakeEC2Instances([[{"Instances": [_instance("i-1", http_tokens="required")]}]])

    assert scan_ec2_imdsv1("us-east-1", ec2) == []


def test_imdsv1_ignores_terminated_instances():
    """A terminated instance cannot be remediated and is not a live exposure."""
    from security_scanner.scanners import scan_ec2_imdsv1

    ec2 = _FakeEC2Instances([[{"Instances": [_instance("i-dead", state="terminated")]}]])

    assert scan_ec2_imdsv1("us-east-1", ec2) == []


def test_imdsv1_reads_instances_across_pages_and_reservations():
    from security_scanner.scanners import scan_ec2_imdsv1

    ec2 = _FakeEC2Instances(
        [
            [{"Instances": [_instance("i-1", http_tokens="required")]}],
            [{"Instances": [_instance("i-2")]}, {"Instances": [_instance("i-3")]}],
        ]
    )

    findings = scan_ec2_imdsv1("us-east-1", ec2)

    assert findings[0].resource.ids == ["i-2", "i-3"]


def test_imdsv1_carries_the_name_tag_into_evidence():
    from security_scanner.scanners import scan_ec2_imdsv1

    ec2 = _FakeEC2Instances(
        [[{"Instances": [_instance("i-1", tags=[{"Key": "Name", "Value": "bastion"}])]}]]
    )

    findings = scan_ec2_imdsv1("us-east-1", ec2)

    assert findings[0].evidence.raw[0]["name"] == "bastion"
