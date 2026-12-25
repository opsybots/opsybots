# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.api_gateway import scan_api_gateway_key_exchange
from tests.fakes import FakeClient, access_denied

R = "us-east-1"
REST = f"arn:aws:apigateway:{R}::/restapis/"
DOM = f"arn:aws:apigateway:{R}::/domainnames/"


def _rest(id_="a1", types=("REGIONAL",), policy="SecurityPolicy_TLS13_1_2_PQ_2025_09", **kw):
    item = {"id": id_, "name": "n", "endpointConfiguration": {"types": list(types)}}
    if policy is not None:
        item["securityPolicy"] = policy
    return {**item, **kw}


def _regional_domain(policy="TLS_1_2", name="api.example.com", types=("REGIONAL",)):
    return {
        "domainName": name,
        "endpointConfiguration": {"types": list(types)},
        "securityPolicy": policy,
    }


def _apigw(rest=(), domains=()):
    return FakeClient(
        {
            "get_rest_apis": [{"items": list(rest)}],
            "get_domain_names": [{"items": list(domains)}],
        }
    )


def _v2(apis=(), mappings=None):
    mappings = mappings or {}

    def get_api_mappings(DomainName, **kw):
        return {"Items": mappings.get(DomainName, [])}

    return FakeClient({"get_apis": [{"Items": list(apis)}], "get_api_mappings": get_api_mappings})


def _run(apigw, v2):
    inv: list[InventoryItem] = []
    out = scan_api_gateway_key_exchange(R, apigw, v2, inv)
    return out, inv


def _only(inv, surface):
    return [i for i in inv if i.surface == surface]


def test_edge_rest_api_is_blocked_public():
    out, inv = _run(_apigw(rest=[_rest(types=("EDGE",), policy=None)]), _v2())
    assert out == []
    (i,) = inv
    assert (i.status, i.exposure, i.resource_id) == ("blocked", "public", REST + "a1")


def test_rest_api_with_execute_api_disabled_is_inventory():
    out, inv = _run(_apigw(rest=[_rest(disableExecuteApiEndpoint=True, policy="TLS_1_0")]), _v2())
    assert out == []
    (i,) = inv
    assert (i.status, i.exposure) == ("inventory", "n/a")
    assert "custom domain" in i.note


def test_regional_rest_pq_is_ready_public_and_private_is_internal():
    out, inv = _run(
        _apigw(rest=[_rest("a1"), _rest("a2", types=("PRIVATE",))]),
        _v2(),
    )
    assert out == []
    assert [(i.status, i.exposure) for i in inv] == [("ready", "public"), ("ready", "internal")]


def test_regional_rest_classical_is_a_gap_and_absent_policy_reads_tls_1_0():
    out, inv = _run(_apigw(rest=[_rest(policy=None)]), _v2())
    (i,) = inv
    assert (i.status, i.setting, i.value) == ("gap", "securityPolicy", "TLS_1_0")
    (f,) = out
    assert f.finding_id == "qr-apigw-rest-classical-us-east-1"
    assert f.resource.type == "aws:apigateway:restapi"
    assert f.severity == "high"
    assert "SecurityPolicy_TLS13_1_2_PQ_2025_09" in f.recommendation.summary
    assert "TLS 1.2" in f.recommendation.summary
    assert "SecurityPolicy_TLS13_1_3_2025_09" in f.recommendation.summary
    assert f.metadata["severity_ceiling"] == "high"


def test_the_note_says_no_tls_1_3_only_post_quantum_policy_exists():
    # A review read the old note as saying SecurityPolicy_TLS13_1_3_2025_09 also offers a
    # post-quantum key exchange. API Gateway has no TLS 1.3-only post-quantum policy.
    out, _ = _run(_apigw(rest=[_rest(policy="SecurityPolicy_TLS13_1_3_2025_09")]), _v2())
    (f,) = out
    summary = f.recommendation.summary
    assert "Only API Gateway policies with PQ in their names offer a hybrid post-quantum" in summary
    assert "none of them is TLS 1.3-only" in summary
    assert "re-admits TLS 1.2" in summary


def test_private_rest_gap_is_internal_and_medium():
    out, inv = _run(_apigw(rest=[_rest(types=("PRIVATE",), policy="TLS_1_2")]), _v2())
    assert inv[0].exposure == "internal"
    assert out[0].severity == "medium"


def test_edge_domain_is_blocked():
    out, inv = _run(_apigw(domains=[_regional_domain(types=("EDGE",))]), _v2())
    assert out == []
    assert [(i.status, i.exposure) for i in _only(inv, "apigateway-domain")] == [
        ("blocked", "public")
    ]


def test_regional_pq_domain_is_ready():
    out, inv = _run(
        _apigw(domains=[_regional_domain("SecurityPolicy_TLS13_1_2_PQ_2025_09")]), _v2()
    )
    assert out == []
    (i,) = inv
    assert (i.status, i.exposure, i.resource_id) == ("ready", "public", DOM + "api.example.com")


def test_domain_arn_is_used_when_present():
    d = _regional_domain("SecurityPolicy_TLS13_1_2_PQ_2025_09")
    d["domainNameArn"] = "arn:aws:apigateway:us-east-1:111122223333:/domainnames/api.example.com"
    _, inv = _run(_apigw(domains=[d]), _v2())
    assert inv[0].resource_id == d["domainNameArn"]


def test_domain_serving_an_http_api_is_blocked_not_a_gap():
    inv: list[InventoryItem] = []
    out = scan_api_gateway_key_exchange(
        "us-east-1",
        _apigw(domains=[_regional_domain("TLS_1_2")]),
        _v2(
            apis=[{"ApiId": "h1", "ProtocolType": "HTTP"}],
            mappings={"api.example.com": [{"ApiId": "h1"}]},
        ),
        inv,
    )
    assert out == []
    assert [i.status for i in inv if i.surface == "apigateway-domain"] == ["blocked"]
    assert "no post-quantum policy" in _only(inv, "apigateway-domain")[0].note


def test_domain_with_no_mappings_is_inventory():
    out, inv = _run(_apigw(domains=[_regional_domain()]), _v2())
    assert out == []
    (i,) = _only(inv, "apigateway-domain")
    assert (i.status, i.exposure) == ("inventory", "n/a")
    assert "no API mapped" in i.note


def test_domain_with_rest_mappings_only_is_a_gap():
    out, inv = _run(
        _apigw(domains=[_regional_domain()]),
        _v2(mappings={"api.example.com": [{"ApiId": "r1"}]}),
    )
    (f,) = out
    assert f.finding_id == "qr-apigw-domain-classical-us-east-1"
    assert f.resource.type == "aws:apigateway:domainname"
    assert f.severity == "high"
    assert _only(inv, "apigateway-domain")[0].status == "gap"


def test_http_and_websocket_apis_are_blocked_public():
    out, inv = _run(
        _apigw(),
        _v2(
            apis=[
                {"ApiId": "h1", "ProtocolType": "HTTP"},
                {"ApiId": "w1", "ProtocolType": "WEBSOCKET"},
            ]
        ),
    )
    assert out == []
    assert [(i.surface, i.status, i.exposure, i.resource_id) for i in inv] == [
        ("apigateway-v2-api", "blocked", "public", f"arn:aws:apigateway:{R}::/apis/h1"),
        ("apigateway-v2-api", "blocked", "public", f"arn:aws:apigateway:{R}::/apis/w1"),
    ]


def test_mappings_are_paged_by_next_token():
    pages = {
        None: {"Items": [{"ApiId": "r1"}], "NextToken": "t"},
        "t": {"Items": [{"ApiId": "h1"}]},
    }

    def get_api_mappings(DomainName, NextToken=None, **kw):
        return pages[NextToken]

    v2 = FakeClient(
        {
            "get_apis": [{"Items": [{"ApiId": "h1", "ProtocolType": "HTTP"}]}],
            "get_api_mappings": get_api_mappings,
        }
    )
    out, inv = _run(_apigw(domains=[_regional_domain()]), v2)
    assert out == []
    assert _only(inv, "apigateway-domain")[0].status == "blocked"


def test_refused_rest_read_records_and_domains_still_scan():
    apigw = FakeClient(
        {
            "get_rest_apis": access_denied("GetRestApis"),
            "get_domain_names": [
                {"items": [_regional_domain("SecurityPolicy_TLS13_1_2_PQ_2025_09")]}
            ],
        }
    )
    inv: list[InventoryItem] = []
    with capture_refusals() as rec:
        out = scan_api_gateway_key_exchange(R, apigw, _v2(), inv)
    assert out == []
    assert rec == {"apigateway:GET": 1}
    assert [i.surface for i in inv] == ["apigateway-domain"]


def test_refused_mappings_skip_only_that_domain_classification():
    v2 = FakeClient(
        {"get_apis": [{"Items": []}], "get_api_mappings": access_denied("GetApiMappings")}
    )
    inv: list[InventoryItem] = []
    with capture_refusals() as rec:
        out = scan_api_gateway_key_exchange(
            R,
            _apigw(
                rest=[_rest(policy="TLS_1_2")],
                domains=[
                    _regional_domain(),
                    _regional_domain("SecurityPolicy_TLS13_1_2_PQ_2025_09", "ok.example.com"),
                ],
            ),
            v2,
            inv,
        )
    assert rec == {"apigateway:GET": 1}
    assert [f.finding_id for f in out] == ["qr-apigw-rest-classical-us-east-1"]
    assert [i.resource_id for i in _only(inv, "apigateway-domain")] == [DOM + "ok.example.com"]


def test_private_domain_is_internal_and_its_mappings_are_never_asked_for():
    v2 = _v2(mappings={"internal.example.com": [{"ApiId": "r1"}]})
    out, inv = _run(
        _apigw(domains=[_regional_domain("TLS_1_2", "internal.example.com", ("PRIVATE",))]), v2
    )
    (i,) = _only(inv, "apigateway-domain")
    assert (i.status, i.exposure) == ("gap", "internal")
    assert i.note.endswith("Its API mappings are not read.")
    assert not any(n == "get_api_mappings" for n, _ in v2.calls)
    (f,) = out
    assert f.severity == "medium" and f.metadata["public"] is False
    assert "At least one is public" not in f.description
    assert f.description.endswith("The API mappings of a private domain are not read.")


def test_private_pq_domain_is_ready_and_internal():
    out, inv = _run(
        _apigw(
            domains=[_regional_domain("SecurityPolicy_TLS13_1_2_PQ_2025_09", types=("PRIVATE",))]
        ),
        _v2(),
    )
    assert out == []
    assert [(i.status, i.exposure) for i in inv] == [("ready", "internal")]


def test_a_finding_with_no_tail_has_no_stray_space():
    (f,) = _run(_apigw(rest=[_rest(types=("PRIVATE",), policy="TLS_1_2")]), _v2())[0]
    assert f.description == f.description.strip() and "  " not in f.description
    (g,) = _run(_apigw(rest=[_rest(policy="TLS_1_2")]), _v2())[0]
    assert "  " not in g.description and g.description.endswith(
        "decryption. At least one is public."
    )


def test_a_non_refusal_mapping_error_still_propagates():
    import pytest
    from botocore.exceptions import ClientError

    err = ClientError({"Error": {"Code": "TooManyRequestsException", "Message": "x"}}, "Get")
    v2 = FakeClient({"get_apis": [{"Items": []}], "get_api_mappings": err})
    with pytest.raises(ClientError):
        scan_api_gateway_key_exchange(R, _apigw(domains=[_regional_domain()]), v2, [])
