# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.transfer import scan_transfer_key_exchange
from tests.fakes import FakeClient, access_denied

ARN = "arn:aws:transfer:us-east-1:111122223333:server/s-1"
KEX_PQ = ["mlkem768x25519-sha256", "curve25519-sha256"]
KEX_OLD = ["diffie-hellman-group14-sha256"]


def _transfer(kexs=KEX_OLD, protocols=("SFTP",), etype="VPC", alloc=None):
    details = {"AddressAllocationIds": alloc} if alloc else {}
    return FakeClient(
        {
            "list_servers": [{"Servers": [{"ServerId": "s-1", "Arn": ARN}]}],
            "describe_server": {
                "Server": {
                    "Arn": ARN,
                    "ServerId": "s-1",
                    "SecurityPolicyName": "P",
                    "Protocols": list(protocols),
                    "EndpointType": etype,
                    "EndpointDetails": details,
                }
            },
            "describe_security_policy": {"SecurityPolicy": {"SshKexs": kexs}},
        }
    )


def test_sftp_with_mlkem_is_ready():
    inv: list[InventoryItem] = []
    assert scan_transfer_key_exchange("us-east-1", _transfer(KEX_PQ), inv) == []
    assert [(i.status, i.exposure) for i in inv] == [("ready", "internal")]


def test_sftp_without_mlkem_is_a_gap_and_public_endpoint_is_acute():
    inv: list[InventoryItem] = []
    (f,) = scan_transfer_key_exchange("us-east-1", _transfer(etype="PUBLIC"), inv)
    assert f.finding_id == "qr-transfer-classical-us-east-1"
    assert f.resource.type == "aws:transfer:server"
    assert [(i.status, i.exposure) for i in inv] == [("gap", "public")]
    assert f.metadata["public"] is True


def test_elastic_ip_makes_a_vpc_server_public():
    inv: list[InventoryItem] = []
    scan_transfer_key_exchange("us-east-1", _transfer(alloc=["eipalloc-1"]), inv)
    assert inv[0].exposure == "public"


def test_server_without_sftp_is_inventory():
    inv: list[InventoryItem] = []
    assert scan_transfer_key_exchange("us-east-1", _transfer(protocols=("FTPS",)), inv) == []
    assert [i.status for i in inv] == ["inventory"]


def test_refused_list_servers_is_recorded():
    t = FakeClient({"list_servers": access_denied("ListServers")})
    with capture_refusals() as rec:
        assert scan_transfer_key_exchange("us-east-1", t, []) == []
    assert rec == {"transfer:ListServers": 1}


def test_inventory_setting_names_what_it_holds():
    inv: list[InventoryItem] = []
    scan_transfer_key_exchange("us-east-1", _transfer(KEX_PQ), inv)
    assert (inv[0].setting, inv[0].value) == ("SecurityPolicyName", "P")


def test_sftp_server_with_no_policy_name_is_inventory_and_never_reads_an_empty_policy():
    for missing in ("", None):
        t = _transfer()
        t.responses["describe_server"]["Server"]["SecurityPolicyName"] = missing
        inv: list[InventoryItem] = []
        assert scan_transfer_key_exchange("us-east-1", t, inv) == []
        assert [(i.status, i.value) for i in inv] == [("inventory", None)]
        assert "not reported" in inv[0].note
        assert not any(n == "describe_security_policy" for n, _ in t.calls)


def test_refused_security_policy_read_is_recorded_once_and_not_retried():
    def server(ServerId):
        return {
            "Server": {
                "Arn": f"arn:aws:transfer:us-east-1:111122223333:server/{ServerId}",
                "ServerId": ServerId,
                "SecurityPolicyName": f"P-{ServerId}",
                "Protocols": ["SFTP"],
                "EndpointType": "VPC",
            }
        }

    t = FakeClient(
        {
            "list_servers": [{"Servers": [{"ServerId": "s-1"}, {"ServerId": "s-2"}]}],
            "describe_server": server,
            "describe_security_policy": access_denied("DescribeSecurityPolicy"),
        }
    )
    with capture_refusals() as rec:
        assert scan_transfer_key_exchange("us-east-1", t, []) == []
    assert rec == {"transfer:DescribeSecurityPolicy": 1}
    assert [n for n, _ in t.calls].count("describe_security_policy") == 1
