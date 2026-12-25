# SPDX-License-Identifier: Apache-2.0
import json
from dataclasses import asdict

from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.vpn import scan_vpn_key_exchange
from tests.fakes import FakeClient, access_denied


def _rounds(*methods):
    return [
        {
            "AdditionalKeyExchangeRound": i + 1,
            "KeyExchangeMethods": [{"Value": m}],
            "Requirement": "optional",
        }
        for i, m in enumerate(methods)
    ]


def _tunnel(p1=(36,), p2=(36,), psk="x"):
    return {
        "Phase1AdditionalKeyExchanges": _rounds(*p1),
        "Phase2AdditionalKeyExchanges": _rounds(*p2),
        "IkeVersions": [{"Value": "ikev2"}],
        "PreSharedKey": psk,
    }


def _ec2_vpn(tunnels=None, state="available", psk="x", cgw_config="<xml/>", client_vpn=()):
    tunnels = tunnels if tunnels is not None else [_tunnel(psk=psk), _tunnel(psk=psk)]
    return FakeClient(
        {
            "describe_vpn_connections": {
                "VpnConnections": [
                    {
                        "VpnConnectionId": "vpn-1",
                        "State": state,
                        "Category": "VPN",
                        "CustomerGatewayConfiguration": cgw_config,
                        "Options": {"TunnelOptions": tunnels},
                    }
                ]
            },
            "describe_client_vpn_endpoints": [
                {"ClientVpnEndpoints": [{"ClientVpnEndpointId": c} for c in client_vpn]}
            ],
        }
    )


def test_every_tunnel_with_mlkem_in_both_phases_is_ready():
    inv: list[InventoryItem] = []
    assert scan_vpn_key_exchange("us-east-1", _ec2_vpn(), inv) == []
    assert [(i.surface, i.status, i.exposure) for i in inv] == [("vpn-connection", "ready", "n/a")]


def test_one_tunnel_missing_phase2_is_a_gap_and_never_acute():
    inv: list[InventoryItem] = []
    tunnels = [_tunnel(), _tunnel(p2=())]
    (f,) = scan_vpn_key_exchange("us-east-1", _ec2_vpn(tunnels), inv)
    assert f.finding_id == "qr-vpn-classical-us-east-1"
    assert f.resource.type == "aws:ec2:vpn-connection"
    assert f.resource.ids == ["vpn-1"]
    assert f.severity == "medium"
    assert [i.status for i in inv] == ["gap"]


def test_non_mlkem_method_is_a_gap():
    inv: list[InventoryItem] = []
    out = scan_vpn_key_exchange("us-east-1", _ec2_vpn([_tunnel(p1=(5,))]), inv)
    assert len(out) == 1


def test_deleted_and_deleting_connections_are_skipped():
    for state in ("deleting", "deleted"):
        inv: list[InventoryItem] = []
        assert scan_vpn_key_exchange("us-east-1", _ec2_vpn(state=state), inv) == []
        assert inv == []


def test_client_vpn_endpoint_is_inventory():
    inv: list[InventoryItem] = []
    scan_vpn_key_exchange("us-east-1", _ec2_vpn(client_vpn=["cvpn-endpoint-1"]), inv)
    (c,) = [i for i in inv if i.surface == "client-vpn-endpoint"]
    assert (c.resource_id, c.status) == ("cvpn-endpoint-1", "inventory")
    assert "6.0.0" in c.note


def test_vpn_never_carries_the_pre_shared_key_anywhere():
    inv: list[InventoryItem] = []
    ec2 = _ec2_vpn(
        [_tunnel(p2=(), psk="s3cr3t-psk")], psk="s3cr3t-psk", cgw_config="<xml>s3cr3t-psk</xml>"
    )
    out = scan_vpn_key_exchange("us-east-1", ec2, inv)
    assert out
    blob = json.dumps([f.model_dump(mode="json") for f in out]) + json.dumps(
        [asdict(i) for i in inv]
    )
    assert "s3cr3t-psk" not in blob


def test_refused_describe_vpn_connections_is_recorded():
    ec2 = FakeClient(
        {
            "describe_vpn_connections": access_denied("DescribeVpnConnections"),
            "describe_client_vpn_endpoints": [{"ClientVpnEndpoints": []}],
        }
    )
    with capture_refusals() as rec:
        assert scan_vpn_key_exchange("us-east-1", ec2, []) == []
    assert rec == {"ec2:DescribeVpnConnections": 1}
