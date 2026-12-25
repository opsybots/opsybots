# SPDX-License-Identifier: Apache-2.0
"""scan_apigateway_tls_policy: REST APIs and custom domains still accepting TLS 1.0 and 1.1."""

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

from security_scanner.scanners import scan_apigateway_tls_policy


def _err(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _Paginator:
    def __init__(self, pages, error=None):
        self._pages = pages
        self._error = error

    def paginate(self, **kwargs):
        if self._error is not None:
            raise self._error
        return iter(self._pages)


class _FakeApiGateway:
    def __init__(
        self,
        apis=(),
        domains=(),
        api_pages=None,
        domain_pages=None,
        apis_error=None,
        domains_error=None,
    ):
        self._api_pages = api_pages or [{"items": list(apis)}]
        self._domain_pages = domain_pages or [{"items": list(domains)}]
        self._apis_error = apis_error
        self._domains_error = domains_error

    def get_paginator(self, name):
        if name == "get_rest_apis":
            return _Paginator(self._api_pages, self._apis_error)
        assert name == "get_domain_names", name
        return _Paginator(self._domain_pages, self._domains_error)


def _api(api_id, policy=None, types=("REGIONAL",), disabled=False, name="orders"):
    a = {
        "id": api_id,
        "name": name,
        "endpointConfiguration": {"types": list(types)},
        "disableExecuteApiEndpoint": disabled,
    }
    if policy is not None:
        a["securityPolicy"] = policy
    return a


def _domain(name, policy="TLS_1_2", types=("REGIONAL",)):
    d = {"domainName": name, "endpointConfiguration": {"types": list(types)}}
    if policy is not None:
        d["securityPolicy"] = policy
    return d


def _by_id(findings):
    return {f.finding_id: f for f in findings}


_API_ID = "sec-apigw-api-deprecated-tls-us-east-1"
_DOMAIN_ID = "sec-apigw-domain-deprecated-tls-us-east-1"


# --- REST APIs -------------------------------------------------------------------------------


@pytest.mark.parametrize("types", [("REGIONAL",), ("EDGE",), ()])
def test_an_api_that_never_set_a_policy_runs_on_tls_1_0_and_is_flagged(types):
    """AWS assigns TLS_1_0 to a Regional or edge-optimized REST API created without one."""
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5", types=types)])

    by_id = _by_id(scan_apigateway_tls_policy("us-east-1", gw))

    assert set(by_id) == {_API_ID}
    f = by_id[_API_ID]
    assert f.resource.type == "aws:apigateway:restapi"
    assert f.resource.ids == ["a1b2c3d4e5"]
    assert f.severity == "medium"
    assert f.metadata == {"compliance_signal": True}
    assert f.evidence.raw[0]["security_policy"] is None


def test_an_api_explicitly_on_tls_1_0_is_flagged():
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5", policy="TLS_1_0", types=("EDGE",))])

    (f,) = scan_apigateway_tls_policy("us-east-1", gw)

    assert f.evidence.raw[0]["security_policy"] == "TLS_1_0"


@pytest.mark.parametrize(
    "policy",
    [
        "TLS_1_2",
        "SecurityPolicy_TLS13_1_3_2025_09",
        "SecurityPolicy_TLS13_1_2_PQ_2025_09",
        "SecurityPolicy_TLS12_2018_EDGE",
    ],
)
def test_an_api_on_a_tls_1_2_or_later_policy_is_clean(policy):
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5", policy=policy)])

    assert scan_apigateway_tls_policy("us-east-1", gw) == []


def test_an_api_with_its_default_endpoint_disabled_is_skipped():
    """It answers only through a custom domain, and the domain's policy is what applies."""
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5", policy="TLS_1_0", disabled=True)])

    assert scan_apigateway_tls_policy("us-east-1", gw) == []


@pytest.mark.parametrize("policy", [None, "TLS_1_0"])
def test_a_private_api_is_skipped_like_an_internal_load_balancer(policy):
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5", policy=policy, types=("PRIVATE",))])

    assert scan_apigateway_tls_policy("us-east-1", gw) == []


def test_apis_on_a_later_page_are_read():
    gw = _FakeApiGateway(
        api_pages=[
            {"items": [_api("ok00000001", policy="TLS_1_2")]},
            {"items": [_api("a1b2c3d4e5")]},
        ]
    )

    (f,) = scan_apigateway_tls_policy("us-east-1", gw)

    assert f.resource.ids == ["a1b2c3d4e5"]


# --- custom domain names ---------------------------------------------------------------------


@pytest.mark.parametrize("types", [("REGIONAL",), ("EDGE",)])
def test_a_domain_on_tls_1_0_is_flagged(types):
    gw = _FakeApiGateway(domains=[_domain("api.example.com", policy="TLS_1_0", types=types)])

    by_id = _by_id(scan_apigateway_tls_policy("us-east-1", gw))

    assert set(by_id) == {_DOMAIN_ID}
    f = by_id[_DOMAIN_ID]
    assert f.resource.type == "aws:apigateway:domainname"
    assert f.resource.ids == ["api.example.com"]
    assert f.severity == "medium"
    assert f.metadata == {"compliance_signal": True}


@pytest.mark.parametrize("policy", ["TLS_1_2", "SecurityPolicy_TLS13_1_3_2025_09", None])
def test_a_domain_on_tls_1_2_or_with_no_policy_is_clean(policy):
    """Every custom domain type defaults to TLS_1_2, so an unset policy is not TLS 1.0."""
    gw = _FakeApiGateway(domains=[_domain("api.example.com", policy=policy)])

    assert scan_apigateway_tls_policy("us-east-1", gw) == []


def test_a_private_domain_is_skipped():
    gw = _FakeApiGateway(domains=[_domain("api.internal", policy="TLS_1_0", types=("PRIVATE",))])

    assert scan_apigateway_tls_policy("us-east-1", gw) == []


def test_domains_on_a_later_page_are_read():
    gw = _FakeApiGateway(
        domain_pages=[
            {"items": [_domain("ok.example.com")]},
            {"items": [_domain("api.example.com", policy="TLS_1_0")]},
        ]
    )

    (f,) = scan_apigateway_tls_policy("us-east-1", gw)

    assert f.resource.ids == ["api.example.com"]


def test_an_api_and_a_domain_give_two_findings():
    gw = _FakeApiGateway(
        apis=[_api("a1b2c3d4e5")], domains=[_domain("api.example.com", policy="TLS_1_0")]
    )

    assert set(_by_id(scan_apigateway_tls_policy("us-east-1", gw))) == {_API_ID, _DOMAIN_ID}


def test_a_clean_region_reports_nothing():
    assert scan_apigateway_tls_policy("us-east-1", _FakeApiGateway()) == []


# --- refusals (#903) -------------------------------------------------------------------------


def test_a_refused_api_listing_is_recorded_and_domains_are_still_judged():
    gw = _FakeApiGateway(
        domains=[_domain("api.example.com", policy="TLS_1_0")],
        apis_error=_err("AccessDeniedException"),
    )

    with capture_refusals() as rec:
        (f,) = scan_apigateway_tls_policy("us-east-1", gw)

    assert f.finding_id == _DOMAIN_ID
    assert rec == {"apigateway:GET": 1}


def test_a_refused_domain_listing_is_recorded_and_apis_are_still_judged():
    gw = _FakeApiGateway(apis=[_api("a1b2c3d4e5")], domains_error=_err("AccessDeniedException"))

    with capture_refusals() as rec:
        (f,) = scan_apigateway_tls_policy("us-east-1", gw)

    assert f.finding_id == _API_ID
    assert rec == {"apigateway:GET": 1}


def test_both_listings_refused_records_both_and_reports_nothing():
    gw = _FakeApiGateway(
        apis_error=_err("AccessDeniedException"), domains_error=_err("AccessDeniedException")
    )

    with capture_refusals() as rec:
        assert scan_apigateway_tls_policy("us-east-1", gw) == []

    assert rec == {"apigateway:GET": 2}


@pytest.mark.parametrize("which", ["apis_error", "domains_error"])
def test_throttling_raises(which):
    gw = _FakeApiGateway(**{which: _err("TooManyRequestsException")})

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_apigateway_tls_policy("us-east-1", gw)
