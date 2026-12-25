# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.load_balancers import scan_elb_listener_key_exchange
from tests.fakes import FakeClient, access_denied

PQ = "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09"
CLASSICAL = "ELBSecurityPolicy-TLS13-1-2-2021-06"
LB_ARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:loadbalancer/app/a/1"
LST_ARN = "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/a/1/2"


def _alb(scheme="internet-facing"):
    return {"LoadBalancerArn": LB_ARN, "Scheme": scheme, "Type": "application"}


def _elbv2_with(scheme="internet-facing", policy=CLASSICAL, protocol="HTTPS"):
    listener = {"ListenerArn": LST_ARN, "Protocol": protocol}
    if policy:
        listener["SslPolicy"] = policy
    return FakeClient(
        {
            "describe_load_balancers": [{"LoadBalancers": [_alb(scheme)]}],
            "describe_listeners": [{"Listeners": [listener]}],
        }
    )


def _empty_elb():
    return FakeClient({"describe_load_balancers": [{"LoadBalancerDescriptions": []}]})


def _classic(protocols=("HTTPS",), scheme="internet-facing"):
    return FakeClient(
        {
            "describe_load_balancers": [
                {
                    "LoadBalancerDescriptions": [
                        {
                            "LoadBalancerName": "legacy",
                            "Scheme": scheme,
                            "ListenerDescriptions": [
                                {"Listener": {"Protocol": p}} for p in protocols
                            ],
                        }
                    ]
                }
            ]
        }
    )


def _empty_elbv2():
    return FakeClient({"describe_load_balancers": [{"LoadBalancers": []}]})


def test_pq_listener_is_ready_with_exposure_from_scheme():
    inv: list[InventoryItem] = []
    out = scan_elb_listener_key_exchange(
        "us-east-1", _elbv2_with(scheme="internal", policy=PQ), _empty_elb(), inv
    )
    assert out == []
    (i,) = inv
    assert (i.surface, i.status, i.exposure, i.resource_id) == (
        "elbv2-listener",
        "ready",
        "internal",
        LST_ARN,
    )
    assert (i.setting, i.value) == ("SslPolicy", PQ)


def test_classical_tls_listener_is_a_gap_and_tcp_listener_is_ignored():
    inv: list[InventoryItem] = []
    out = scan_elb_listener_key_exchange(
        "us-east-1", _elbv2_with(policy=CLASSICAL, protocol="TLS"), _empty_elb(), inv
    )
    assert [i.status for i in inv] == ["gap"]
    (f,) = out
    assert f.resource.type == "aws:elasticloadbalancingv2:listener"
    assert f.resource.ids == [LST_ARN]
    inv2: list[InventoryItem] = []
    assert (
        scan_elb_listener_key_exchange(
            "us-east-1", _elbv2_with(policy=None, protocol="TCP"), _empty_elb(), inv2
        )
        == []
    )
    assert inv2 == []


def test_public_listener_gap_drafts_high_and_ids_name_only_the_check():
    out = scan_elb_listener_key_exchange(
        "us-east-1", _elbv2_with(scheme="internet-facing", policy=CLASSICAL), _empty_elb(), []
    )
    (f,) = out
    assert f.finding_id == "qr-elb-classical-us-east-1" and f.severity == "high"
    assert f.metadata["severity_ceiling"] == "high"
    assert PQ in f.recommendation.summary
    assert "1" in f.title


def test_internal_listener_gap_drafts_medium():
    (f,) = scan_elb_listener_key_exchange(
        "us-east-1", _elbv2_with(scheme="internal"), _empty_elb(), []
    )
    assert f.severity == "medium"


def test_classic_elb_with_https_is_a_gap_to_move_to_alb_or_nlb():
    inv: list[InventoryItem] = []
    out = scan_elb_listener_key_exchange(
        "us-east-1", _empty_elbv2(), _classic(("HTTP", "SSL")), inv
    )
    (i,) = inv
    assert (i.surface, i.status, i.resource_id, i.setting, i.value) == (
        "classic-elb",
        "gap",
        "legacy",
        "Protocol",
        "SSL",
    )
    assert "ALB or NLB" in i.note
    (f,) = out
    assert f.finding_id == "qr-classic-elb-tls-us-east-1"
    assert f.resource.type == "aws:elasticloadbalancing:loadbalancer"
    assert f.severity == "high"


def test_classic_elb_without_tls_listener_is_not_recorded():
    inv: list[InventoryItem] = []
    assert (
        scan_elb_listener_key_exchange("us-east-1", _empty_elbv2(), _classic(("HTTP",)), inv) == []
    )
    assert inv == []


def test_refused_listener_read_records_the_refusal_and_returns_no_finding():
    elbv2 = FakeClient(
        {
            "describe_load_balancers": [{"LoadBalancers": [_alb()]}],
            "describe_listeners": access_denied("DescribeListeners"),
        }
    )
    with capture_refusals() as rec:
        assert scan_elb_listener_key_exchange("us-east-1", elbv2, _empty_elb(), []) == []
    assert rec == {"elasticloadbalancing:DescribeListeners": 1}


def test_refused_elbv2_list_still_scans_classic():
    elbv2 = FakeClient({"describe_load_balancers": access_denied("DescribeLoadBalancers")})
    with capture_refusals() as rec:
        out = scan_elb_listener_key_exchange("us-east-1", elbv2, _classic(), [])
    assert rec == {"elasticloadbalancing:DescribeLoadBalancers": 1}
    assert len(out) == 1


def test_a_tls13_only_listener_is_told_the_tls13_only_pq_policy():
    inv: list[InventoryItem] = []
    elbv2 = _elbv2_with(policy="ELBSecurityPolicy-TLS13-1-3-2021-06")
    (f,) = scan_elb_listener_key_exchange("us-east-1", elbv2, _empty_elb(), inv)
    assert f.recommendation.summary == (
        "Move each listener to the ELBSecurityPolicy-TLS13-1-3-PQ-2025-09 security policy."
    )
    assert "TLS 1.2" not in f.recommendation.summary
    assert inv[0].note.endswith("move to ELBSecurityPolicy-TLS13-1-3-PQ-2025-09.")


def test_every_other_listener_keeps_the_tls12_pq_policy_and_its_note():
    (f,) = scan_elb_listener_key_exchange("us-east-1", _elbv2_with(), _empty_elb(), [])
    assert f.recommendation.summary == (
        "Move each listener to the ELBSecurityPolicy-TLS13-1-2-PQ-2025-09 security policy. "
        "It also admits TLS 1.2."
    )


def test_mixed_listeners_are_each_told_their_own_policy():
    elbv2 = _elbv2_with()
    elbv2.responses["describe_listeners"] = [
        {
            "Listeners": [
                {"ListenerArn": LST_ARN, "Protocol": "HTTPS", "SslPolicy": CLASSICAL},
                {
                    "ListenerArn": LST_ARN + "3",
                    "Protocol": "TLS",
                    "SslPolicy": "ELBSecurityPolicy-TLS13-1-3-2021-06",
                },
            ]
        }
    ]
    (f,) = scan_elb_listener_key_exchange("us-east-1", elbv2, _empty_elb(), [])
    assert [g["target_policy"] for g in f.evidence.raw] == [
        "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09",
        "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09",
    ]
    assert "ELBSecurityPolicy-TLS13-1-3-PQ-2025-09" in f.recommendation.summary
    assert "ELBSecurityPolicy-TLS13-1-2-PQ-2025-09, which also admits TLS 1.2" in (
        f.recommendation.summary
    )
