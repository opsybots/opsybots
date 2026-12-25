# SPDX-License-Identifier: Apache-2.0
import json
from dataclasses import asdict

import pytest
from opsybots_agents.output_contract import apply_review
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.agent import AgentReview, FindingReview
from quantum_scanner.inventory import InventoryItem
from quantum_scanner.scanners import api_clients
from quantum_scanner.scanners.api_clients import scan_aws_api_client_key_exchange
from tests.fakes import FakeClient, access_denied

ROLE = "arn:aws:iam::111122223333:role/app"
USER = "arn:aws:iam::111122223333:user/ci"


def _ev(identity, kex, agent="aws-sdk-go-v2/1.30.0 os/linux"):
    detail = {
        "userIdentity": identity,
        "userAgent": agent,
        "sourceIPAddress": "203.0.113.9",
        "requestParameters": {"secret": "do-not-copy"},
    }
    if kex is not None:
        detail["tlsDetails"] = {"keyExchange": kex}
    return {"CloudTrailEvent": json.dumps(detail)}


def _assumed_role_event(role, session, kex):
    return _ev(
        {
            "type": "AssumedRole",
            "arn": f"arn:aws:sts::111122223333:assumed-role/app/{session}",
            "accessKeyId": "ASIAEXAMPLE",
            "sessionContext": {"sessionIssuer": {"arn": role}, "attributes": {}},
        },
        kex,
    )


def _user_event(kex):
    return _ev({"type": "IAMUser", "arn": USER}, kex, agent="[Boto3/1.40 md/Botocore]")


def _service_event():
    return _ev({"type": "AWSService", "invokedBy": "cloudtrail.amazonaws.com"}, "x25519")


def _console_event(kex):
    return _ev(
        {
            "type": "AssumedRole",
            "arn": "arn:aws:sts::111122223333:assumed-role/admin/me",
            "sessionContext": {
                "sessionIssuer": {"arn": "arn:aws:iam::111122223333:role/admin"},
                "attributes": {"sessionCredentialFromConsole": "true"},
            },
        },
        kex,
    )


def _ct(events):
    """CloudTrail whose first window holds `events` and whose other windows are empty."""
    pending = [events]

    def lookup(**kw):
        return [{"Events": pending.pop()}] if pending else [{}]

    return FakeClient({"lookup_events": lookup})


@pytest.fixture(autouse=True)
def _no_sleep(monkeypatch):
    monkeypatch.setattr(api_clients, "_pause", lambda: None)


def test_session_names_never_reach_the_output():
    ev = _assumed_role_event(role=ROLE, session="jane.doe@example.com", kex="x25519")
    inv: list[InventoryItem] = []
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct([ev]), inv)
    assert f.resource.ids == [ROLE]
    out = json.dumps(f.model_dump(mode="json")) + json.dumps([asdict(i) for i in inv])
    for planted in ("jane.doe", "ASIAEXAMPLE", "203.0.113.9", "do-not-copy"):
        assert planted not in out


def test_service_and_console_calls_are_dropped():
    evs = [_service_event(), _console_event(kex="x25519")]
    assert scan_aws_api_client_key_exchange("us-east-1", _ct(evs), []) == []


def test_mlkem_only_principal_is_ready_and_not_recorded_is_counted():
    inv: list[InventoryItem] = []
    scan_aws_api_client_key_exchange(
        "us-east-1", _ct([_user_event(kex="X25519MLKEM768"), _user_event(kex=None)]), inv
    )
    assert {i.status for i in inv if i.surface == "aws-api-client"} == {"ready"}
    sample = next(i.value for i in inv if i.resource_id == "cloudtrail-sample")
    assert "of 2 attributed events, 1 had no TLS details" in sample


def test_tls_details_share_one_denominator_with_unattributed_events_read():
    evs = [_service_event(), _user_event(kex="x25519"), _user_event(kex=None)]
    inv: list[InventoryItem] = []
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), inv)
    sample = next(i.value for i in inv if i.resource_id == "cloudtrail-sample")
    assert sample == "3 events read; of 2 attributed events, 1 had no TLS details"
    raw = f.evidence.raw
    assert (raw["events_sampled"], raw["events_attributed"], raw["not_recorded"]) == (3, 2, 1)
    assert raw["tls_details"] == "of 2 attributed events, 1 had no TLS details"


def _raw(detail) -> dict:
    return {"CloudTrailEvent": json.dumps(detail)}


_IAM_USER = {"type": "IAMUser", "arn": USER}


@pytest.mark.parametrize(
    "bad,counted",
    [
        ({"CloudTrailEvent": "not json"}, 1),
        ({}, 1),
        (_raw(["a list"]), 1),
        (_raw("a string"), 1),
        (_raw({"userIdentity": "a string"}), 1),
        (_raw({"tlsDetails": {"keyExchange": "x25519"}}), 1),
        (_raw({"userIdentity": _IAM_USER, "tlsDetails": "x25519"}), 1),
        (_raw({"userIdentity": _IAM_USER, "tlsDetails": {"keyExchange": 7}}), 1),
        # Well-formed enough to read, but names no principal: dropped like a service call.
        (
            _raw(
                {
                    "userIdentity": {"type": "AssumedRole", "sessionContext": "x"},
                    "tlsDetails": {"keyExchange": "x25519"},
                }
            ),
            0,
        ),
    ],
)
def test_a_malformed_event_is_skipped_and_counted_never_fatal(bad, counted):
    inv: list[InventoryItem] = []
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct([bad, _user_event(kex="x25519")]), inv)
    assert f.resource.ids == [USER]
    assert f.evidence.raw["malformed_skipped"] == counted
    sample = next(i.value for i in inv if i.resource_id == "cloudtrail-sample")
    assert sample.endswith("; 1 malformed events skipped") is bool(counted)


OWN = "arn:aws:iam::111122223333:role/acme-quantum-scanner"
LOOKALIKE = "arn:aws:iam::111122223333:role/acmex-app"


def test_own_prefix_role_is_blocked_inventory_never_a_finding():
    evs = [_assumed_role_event(role=OWN, session="s", kex="x25519")]
    inv: list[InventoryItem] = []
    assert (
        scan_aws_api_client_key_exchange("us-east-1", _ct(evs), inv, resource_prefix="acme") == []
    )
    (own,) = [i for i in inv if i.surface == "aws-api-client"]
    assert (own.resource_id, own.status) == (OWN, "blocked")
    assert own.note == "OpsyBots' own role; its TLS library is updated by an OpsyBots release."


def test_a_similar_but_different_prefix_is_still_reported():
    evs = [
        _assumed_role_event(role=OWN, session="s", kex="x25519"),
        _assumed_role_event(role=LOOKALIKE, session="s", kex="x25519"),
    ]
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), [], resource_prefix="acme")
    assert f.resource.ids == [LOOKALIKE]


def test_unset_prefix_reports_every_classical_role():
    evs = [
        _assumed_role_event(role=OWN, session="s", kex="x25519"),
        _assumed_role_event(role=LOOKALIKE, session="s", kex="x25519"),
    ]
    for prefix in (None, ""):
        (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), [], resource_prefix=prefix)
        assert f.resource.ids == sorted([OWN, LOOKALIKE])


# The dashboard stack's prefix need not be the agents': a hub can run its agents as `acme-*` and its
# dashboard as `ops-dashboard`, so the prefix rule alone misses the dashboard's own roles.
DASH = "arn:aws:iam::111122223333:role/ops-dashboard"
DASH_INSTALL = "arn:aws:iam::111122223333:role/ops-dashboard-install"


def test_an_agents_role_name_in_another_account_is_still_reported():
    foreign = "arn:aws:iam::444455556666:role/acme-quantum-scanner"
    blocked, reported = _own_scan([foreign, OWN], resource_prefix="acme", account_id="111122223333")
    assert blocked == [OWN] and reported == [foreign]


def _own_scan(roles, **kw):
    evs = [_assumed_role_event(role=r, session="s", kex="x25519") for r in roles]
    inv: list[InventoryItem] = []
    findings = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), inv, **kw)
    blocked = sorted(i.resource_id for i in inv if i.status == "blocked")
    reported = findings[0].resource.ids if findings else []
    return blocked, reported


def test_the_dashboard_role_under_another_prefix_is_own():
    blocked, reported = _own_scan([DASH, OWN], resource_prefix="acme", dashboard_principal_arn=DASH)
    assert blocked == sorted([DASH, OWN]) and reported == []


def test_the_dashboard_roles_install_sibling_is_own():
    blocked, reported = _own_scan([DASH_INSTALL], dashboard_principal_arn=DASH)
    assert blocked == [DASH_INSTALL] and reported == []


def test_a_same_named_role_in_another_account_is_still_reported():
    foreign = "arn:aws:iam::444455556666:role/ops-dashboard-install"
    blocked, reported = _own_scan([foreign], dashboard_principal_arn=DASH)
    assert blocked == [] and reported == [foreign]


@pytest.mark.parametrize(
    "name", ["ops-dashboardx", "ops-dashboardboard", "ops-dash", "xops-dashboard"]
)
def test_a_lookalike_of_the_dashboard_role_is_still_reported(name):
    role = f"arn:aws:iam::111122223333:role/{name}"
    blocked, reported = _own_scan([role], dashboard_principal_arn=DASH)
    assert blocked == [] and reported == [role]


def test_an_exact_dashboard_principal_is_own_even_when_it_is_not_named_dashboard():
    user = "arn:aws:iam::111122223333:user/dashboard-operator"
    sibling = "arn:aws:iam::111122223333:user/dashboard-operator-2"
    evs = [
        _ev({"type": "IAMUser", "arn": user}, "x25519"),
        _ev({"type": "IAMUser", "arn": sibling}, "x25519"),
    ]
    inv: list[InventoryItem] = []
    (f,) = scan_aws_api_client_key_exchange(
        "us-east-1", _ct(evs), inv, dashboard_principal_arn=user
    )
    assert f.resource.ids == [sibling]
    assert [i.resource_id for i in inv if i.status == "blocked"] == [user]


def test_an_unset_dashboard_arn_changes_nothing():
    for arn in (None, ""):
        blocked, reported = _own_scan([DASH, DASH_INSTALL], dashboard_principal_arn=arn)
        assert blocked == [] and reported == sorted([DASH, DASH_INSTALL])


def test_a_mixed_principal_is_reported_with_both_counts():
    worker = "arn:aws:iam::111122223333:role/orders-worker"
    evs = [
        _user_event("X25519MLKEM768"),
        _user_event("X25519MLKEM768"),
        _user_event("x25519"),
        _assumed_role_event(role=worker, session="s", kex="x25519"),
    ]
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), [])
    assert f.resource.ids == sorted([USER, worker])
    assert f.severity == "medium"  # unchanged: two principals, as with no mixed one
    assert (
        "1 of them also made calls with a hybrid post-quantum exchange, so another client or "
        "runtime of theirs is still classical." in f.description
    )
    groups = {g["principal"]: g for g in f.evidence.raw["groups"]}
    assert (groups[USER]["classical_calls"], groups[USER]["hybrid_calls"]) == (1, 2)
    assert (groups[worker]["classical_calls"], groups[worker]["hybrid_calls"]) == (1, 0)


def test_a_principal_whose_hybrid_calls_come_from_another_sdk_is_mixed_too():
    evs = [
        _user_event("x25519"),
        _ev({"type": "IAMUser", "arn": USER}, "X25519MLKEM768", agent="aws-sdk-java/2.30"),
    ]
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), [])
    assert "1 of them also made calls with a hybrid post-quantum exchange" in f.description


def test_no_mixed_sentence_when_no_reported_principal_made_hybrid_calls():
    evs = [_assumed_role_event(role=ROLE, session="s", kex="x25519")]
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct(evs), [])
    assert "also made calls" not in f.description
    (g,) = f.evidence.raw["groups"]
    assert (g["classical_calls"], g["hybrid_calls"]) == (1, 0)


def test_sample_spans_eight_windows_and_pauses_between_them(monkeypatch):
    pauses = []
    monkeypatch.setattr(api_clients, "_pause", lambda: pauses.append(1))
    ct = _ct([])
    scan_aws_api_client_key_exchange("us-east-1", ct, [])
    windows = [kw for name, kw in ct.calls if name == "lookup_events"]
    assert len(windows) == 8 and len(pauses) == 7
    assert all(kw["PaginationConfig"]["MaxItems"] == 125 for kw in windows)


def test_refused_lookup_is_recorded_once_and_sampling_stops(monkeypatch):
    monkeypatch.setattr(api_clients, "_pause", lambda: None)
    ct = FakeClient({"lookup_events": access_denied("LookupEvents")})
    inv: list[InventoryItem] = []
    with capture_refusals() as rec:
        assert scan_aws_api_client_key_exchange("us-east-1", ct, inv) == []
    assert rec == {"cloudtrail:LookupEvents": 1}
    assert len([1 for n, _ in ct.calls if n == "lookup_events"]) == 1
    assert [i.resource_id for i in inv] == ["cloudtrail-sample"]


def test_a_model_high_on_the_client_finding_ends_at_medium():
    # The golden run raised this finding to high under both org contexts. The rubric's ceiling
    # holds it at the medium draft, since a sample shows neither exposure nor data.
    (f,) = scan_aws_api_client_key_exchange("us-east-1", _ct([_user_event(kex="x25519")]), [])
    assert (f.severity, f.metadata["severity_ceiling"]) == ("medium", "medium")
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id=f.finding_id,
                severity="high",
                recommendation_summary=f.recommendation.summary,
                tags=f.tags,
                rationale="regulated data",
            )
        ],
    )
    assert apply_review("quantum-scanner", [f], review).findings[0].severity == "medium"
