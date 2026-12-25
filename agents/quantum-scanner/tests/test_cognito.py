# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners.cognito import scan_cognito_domain_key_exchange
from tests.fakes import FakeClient, access_denied

ARN = "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_abc"


def _cog(custom="auth.example.com", policy="TLS_V1_3_2025", domain="prefix"):
    pool = {"Arn": ARN, "Domain": domain}
    if custom:
        pool["CustomDomain"] = custom
    cfg = {"CustomDomainConfig": {"SecurityPolicy": policy}} if policy else {}
    return FakeClient(
        {
            "list_user_pools": [{"UserPools": [{"Id": "us-east-1_abc"}]}],
            "describe_user_pool": {"UserPool": pool},
            "describe_user_pool_domain": {"DomainDescription": cfg},
        }
    )


def test_modern_policies_are_ready():
    for pol in ("TLS_V1_2_2021", "TLS_V1_3_2025"):
        inv: list[InventoryItem] = []
        assert scan_cognito_domain_key_exchange("us-east-1", _cog(policy=pol), inv) == []
        assert [(i.status, i.exposure, i.resource_id) for i in inv] == [("ready", "public", ARN)]


def test_tls_v1_is_a_gap_at_the_base_severity_and_never_acute():
    inv: list[InventoryItem] = []
    (f,) = scan_cognito_domain_key_exchange("us-east-1", _cog(policy="TLS_V1"), inv)
    assert f.finding_id == "qr-cognito-domain-classical-us-east-1"
    assert f.resource.type == "aws:cognito-idp:userpool"
    assert f.severity == "medium"
    assert [i.status for i in inv] == ["gap"]
    assert "AWS does not label post-quantum-ready" in f.title
    assert "(TLS_V1)" in f.description
    assert "also admits TLS 1.0" in f.description


def test_the_finding_names_the_policy_it_observed_and_claims_no_missing_exchange():
    inv: list[InventoryItem] = []
    (f,) = scan_cognito_domain_key_exchange("us-east-1", _cog(policy="TLS_V1_FUTURE"), inv)
    assert "(TLS_V1_FUTURE)" in f.description
    assert "TLS 1.0" not in f.description
    text = f"{f.title} {f.description}".lower()
    assert "without post-quantum" not in text and "decryption" not in text


def test_custom_domain_with_no_policy_is_inventory():
    inv: list[InventoryItem] = []
    assert scan_cognito_domain_key_exchange("us-east-1", _cog(policy=None), inv) == []
    assert [i.status for i in inv] == ["inventory"]
    assert "confirm" in inv[0].note.lower()


def test_prefix_domain_only_is_inventory_and_skips_the_domain_read():
    cog = _cog(custom=None)
    inv: list[InventoryItem] = []
    assert scan_cognito_domain_key_exchange("us-east-1", cog, inv) == []
    assert [i.status for i in inv] == ["inventory"]
    assert "AWS-managed" in inv[0].note
    assert not any(n == "describe_user_pool_domain" for n, _ in cog.calls)


def test_pool_with_no_domain_at_all_says_so():
    cog = _cog(custom=None, domain=None)
    cog.responses["describe_user_pool"] = {"UserPool": {"Arn": ARN}}
    inv: list[InventoryItem] = []
    assert scan_cognito_domain_key_exchange("us-east-1", cog, inv) == []
    assert [(i.status, i.note) for i in inv] == [("inventory", "No domain configured.")]


def test_list_user_pools_passes_max_results_and_refusal_is_recorded():
    cog = FakeClient({"list_user_pools": access_denied("ListUserPools")})
    with capture_refusals() as rec:
        assert scan_cognito_domain_key_exchange("us-east-1", cog, []) == []
    assert rec == {"cognito-idp:ListUserPools": 1}
    assert cog.calls == [("list_user_pools", {"MaxResults": 60})]
