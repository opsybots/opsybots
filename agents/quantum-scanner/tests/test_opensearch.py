# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.opensearch import scan_opensearch_key_exchange
from tests.fakes import FakeClient, access_denied

PQ = "Policy-Min-TLS-1-2-PQ-2025-09"
OLD = "Policy-Min-TLS-1-2-2019-07"


def _os(policy=PQ, vpc=False):
    def describe(DomainNames):
        return {
            "DomainStatusList": [
                {
                    "ARN": f"arn:aws:es:us-east-1:111122223333:domain/{n}",
                    "DomainName": n,
                    "DomainEndpointOptions": {"TLSSecurityPolicy": policy},
                    **({"VPCOptions": {"SubnetIds": ["subnet-1"]}} if vpc else {}),
                }
                for n in DomainNames
            ]
        }

    return FakeClient(
        {
            "list_domain_names": {"DomainNames": [{"DomainName": "d1"}]},
            "describe_domains": describe,
        }
    )


def test_pq_policy_is_ready_and_no_vpc_means_public():
    inv: list[InventoryItem] = []
    assert scan_opensearch_key_exchange("us-east-1", _os(PQ), inv) == []
    assert [(i.status, i.exposure) for i in inv] == [("ready", "public")]


def test_classical_policy_is_a_gap_acute_when_public():
    inv: list[InventoryItem] = []
    (f,) = scan_opensearch_key_exchange("us-east-1", _os(OLD), inv)
    assert f.finding_id == "qr-opensearch-classical-us-east-1"
    assert f.resource.type == "aws:opensearch:domain"
    assert f.severity == "high"


def test_vpc_domain_is_internal_and_not_acute():
    inv: list[InventoryItem] = []
    (f,) = scan_opensearch_key_exchange("us-east-1", _os(OLD, vpc=True), inv)
    assert inv[0].exposure == "internal"
    assert f.severity == "medium"


def test_domains_are_described_five_at_a_time():
    names = [f"d{i}" for i in range(7)]
    os_ = _os(PQ)
    os_.responses["list_domain_names"] = {"DomainNames": [{"DomainName": n} for n in names]}
    inv: list[InventoryItem] = []
    scan_opensearch_key_exchange("us-east-1", os_, inv)
    sizes = [len(kw["DomainNames"]) for n, kw in os_.calls if n == "describe_domains"]
    assert sizes == [5, 2]
    assert len(inv) == 7


def test_refused_list_domain_names_is_recorded():
    os_ = FakeClient({"list_domain_names": access_denied("ListDomainNames")})
    with capture_refusals() as rec:
        assert scan_opensearch_key_exchange("us-east-1", os_, []) == []
    assert rec == {"es:ListDomainNames": 1}
