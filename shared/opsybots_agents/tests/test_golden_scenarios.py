# SPDX-License-Identifier: Apache-2.0
"""Golden scenarios (#455): scenario answers served through real botocore clients, and the
capture that runs an agent's plan over them and writes or checks `golden.json`.

Every test uses the real `iam`, `s3`, `rds` and `kms` service models; no request leaves the
process, and no credential, profile or AWS config of the caller is read. The capture tests use a
fake adapter written into `tmp_path`, whose plan has two scans over the `iam` client.
"""

import json
import re
import sys
from datetime import UTC, datetime

import boto3
import boto3.session
import botocore
import pytest
from botocore.client import BaseClient
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError
from botocore.httpsession import URLLib3Session
from botocore.monitoring import SocketPublisher

from opsybots_agents import golden_scenarios
from opsybots_agents.golden_scenarios import (
    _SERVE_ID,
    GOLDEN_EPOCH,
    SYNTHETIC_ACCOUNT,
    Scenario,
    ScenarioError,
    ScenarioSession,
    UnansweredOperation,
    capture,
    load_baseline,
    load_scenario,
    main,
    stale_accounts,
    write_fixture,
)
from opsybots_agents.schema import Scope


def _user(name: str) -> dict:
    return {
        "Path": "/",
        "UserName": name,
        "UserId": f"AIDAGOLDEN{name.upper():0<12}",
        "Arn": f"arn:aws:iam::{SYNTHETIC_ACCOUNT}:user/{name}",
        "CreateDate": "2026-01-15T09:30:00Z",
    }


def _key(key_id: str) -> dict:
    return {"KeyId": key_id, "KeyArn": f"arn:aws:kms:us-east-1:{SYNTHETIC_ACCOUNT}:key/{key_id}"}


def _write(path, responses: dict, **fields):
    doc = {
        "account": "identity",
        "region": "us-east-1",
        "checks": ["users"],
        "why": "A test scenario.",
        "responses": responses,
    }
    doc.update(fields)
    path.write_text(json.dumps(doc))
    return path


def _session(tmp_path, responses: dict, baseline: dict | None = None) -> ScenarioSession:
    base = None
    if baseline is not None:
        path = tmp_path / "_baseline.json"
        path.write_text(json.dumps({"why": "A clean account.", "responses": baseline}))
        base = load_baseline(path)
    return ScenarioSession(load_scenario(_write(tmp_path / "scenario.json", responses)), base)


USERS = {"iam": {"list_users": {"response": {"Users": [_user("alice")]}}}}
ERROR = {"Code": "NoSuchEntity", "Message": "The Password Policy cannot be found."}


def test_a_scenario_loads_with_its_file_stem_as_its_name(tmp_path):
    path = _write(tmp_path / "root-mfa-off.json", USERS, checks=["users", "roles"])
    assert load_scenario(path) == Scenario(
        name="root-mfa-off",
        account="identity",
        region="us-east-1",
        checks=("users", "roles"),
        why="A test scenario.",
        responses=USERS,
    )


@pytest.mark.parametrize(
    ("fields", "named"),
    [({"checks": None}, "checks"), ({"region": None}, "region"), ({"extra": "x"}, "extra")],
    ids=["missing-checks", "missing-region", "unknown-field"],
)
def test_a_scenario_missing_a_field_or_carrying_an_unknown_one_is_refused(tmp_path, fields, named):
    path = _write(tmp_path / "s.json", USERS, **fields)
    doc = {k: v for k, v in json.loads(path.read_text()).items() if v is not None}
    path.write_text(json.dumps(doc))
    with pytest.raises(ScenarioError, match=rf"s\.json.*{named}"):
        load_scenario(path)


def test_a_response_is_served_through_a_real_client(tmp_path):
    iam = _session(tmp_path, USERS).client("iam")
    assert isinstance(iam, BaseClient)
    assert iam.list_users()["Users"][0]["UserName"] == "alice"


def test_timestamps_become_aware_datetimes_and_blobs_become_bytes(tmp_path):
    report = {
        "Content": "user,arn\nalice,arn:aws:iam::111122223333:user/alice\n",
        "ReportFormat": "text/csv",
        "GeneratedTime": "2026-11-30T12:00:00Z",
    }
    session = _session(
        tmp_path, {"iam": {**USERS["iam"], "get_credential_report": {"response": report}}}
    )
    iam = session.client("iam")
    r = iam.get_credential_report()
    assert isinstance(r["Content"], bytes) and r["GeneratedTime"].tzinfo is not None
    assert r["Content"] == report["Content"].encode("utf-8")
    assert r["GeneratedTime"] == datetime(2026, 11, 30, 12, 0, tzinfo=UTC)
    # A timestamp nested in a list of structures is coerced too.
    assert iam.list_users()["Users"][0]["CreateDate"] == datetime(2026, 1, 15, 9, 30, tzinfo=UTC)


def test_pages_are_walked_by_the_real_paginator(tmp_path):
    pages = [{"Users": [_user("alice")]}, {"Users": [_user("bob")]}]
    session = _session(tmp_path, {"iam": {"list_users": {"pages": pages}}})
    served = list(session.client("iam").get_paginator("list_users").paginate())
    assert [[u["UserName"] for u in p["Users"]] for p in served] == [["alice"], ["bob"]]
    assert served[0]["IsTruncated"] is True and served[0]["Marker"] == "golden-page-1"
    # AWS sends IsTruncated on every page, false on the last.
    assert served[1]["IsTruncated"] is False and "Marker" not in served[1]
    assert session.unused() == []


NO_USERS_BY_MATCH = {"match": [{"params": {}, "response": {"Users": []}}]}


@pytest.mark.parametrize(
    ("service", "method", "answer", "flag"),
    [
        ("iam", "list_users", {"response": {"Users": [_user("alice")]}}, "IsTruncated"),
        ("iam", "list_users", NO_USERS_BY_MATCH, "IsTruncated"),
        ("kms", "list_keys", {"response": {"Keys": [_key("k-1")]}}, "Truncated"),
        ("s3", "list_objects", {"response": {"Contents": []}}, "IsTruncated"),
    ],
    ids=["iam", "match-entry", "kms", "s3"],
)
def test_a_response_to_a_paginated_operation_says_there_are_no_more_results(
    tmp_path, service, method, answer, flag
):
    # A `response` is the only page there is, so it is the last, and AWS sends the boolean
    # "more results" member on it as false.
    client = _session(tmp_path, {service: {method: answer}}).client(service)
    params = {"Bucket": "b1"} if service == "s3" else {}
    assert getattr(client, method)(**params)[flag] is False


def test_a_nested_more_results_member_is_left_as_authored(tmp_path):
    # CloudFront's paginator reads `DistributionList.IsTruncated`, which is content, not a
    # top-level member the serving layer owns.
    listing = {"Marker": "", "MaxItems": 100, "IsTruncated": False, "Quantity": 0}
    answer = {"response": {"DistributionList": listing}}
    session = _session(tmp_path, {"cloudfront": {"list_distributions": answer}})
    served = session.client("cloudfront").list_distributions()
    assert {k: v for k, v in served.items() if k != "ResponseMetadata"} == {
        "DistributionList": listing
    }


def test_pages_work_for_an_operation_whose_output_token_differs_from_its_input_token(tmp_path):
    pages = [{"Keys": [_key("k-1")]}, {"Keys": [_key("k-2")]}, {"Keys": [_key("k-3")]}]
    session = _session(tmp_path, {"kms": {"list_keys": {"pages": pages}}})
    served = list(session.client("kms").get_paginator("list_keys").paginate())
    assert [p["Keys"][0]["KeyId"] for p in served] == ["k-1", "k-2", "k-3"]
    assert [(p.get("NextMarker"), p.get("Truncated")) for p in served] == [
        ("golden-page-1", True),
        ("golden-page-2", True),
        (None, False),
    ]
    assert session.unused() == []


def test_a_match_entry_is_chosen_by_a_subset_of_the_call_params(tmp_path):
    match = [
        {"params": {"Bucket": "b1"}, "response": {"Policy": '{"Statement": "b1"}'}},
        {"params": {"Bucket": "b2"}, "error": {"Code": "NoSuchBucketPolicy", "Message": "none"}},
        {"params": {}, "response": {"Policy": '{"Statement": "any"}'}},
    ]
    s3 = _session(tmp_path, {"s3": {"get_bucket_policy": {"match": match}}}).client("s3")
    owner = SYNTHETIC_ACCOUNT
    assert s3.get_bucket_policy(Bucket="b1", ExpectedBucketOwner=owner)["Policy"] == (
        '{"Statement": "b1"}'
    )
    with pytest.raises(ClientError, match="NoSuchBucketPolicy"):
        s3.get_bucket_policy(Bucket="b2")
    # The first entry that fits wins, so the empty-params entry answers only what is left.
    assert s3.get_bucket_policy(Bucket="b9")["Policy"] == '{"Statement": "any"}'


def test_a_call_no_match_entry_fits_raises_naming_service_operation_and_params(tmp_path):
    match = [
        {"params": {"Bucket": "b1"}, "response": {"Policy": "{}"}},
        {"params": {"Bucket": "b2"}, "error": {"Code": "NoSuchBucketPolicy", "Message": "none"}},
    ]
    session = _session(tmp_path, {"s3": {"get_bucket_policy": {"match": match}}})
    with pytest.raises(UnansweredOperation, match=r"s3\.get_bucket_policy.*b3"):
        session.client("s3").get_bucket_policy(Bucket="b3")
    assert session.unanswered == ['s3.get_bucket_policy({"Bucket": "b3"})']


def test_an_error_answer_raises_the_modelled_client_error(tmp_path):
    session = _session(tmp_path, {"iam": {"get_account_password_policy": {"error": ERROR}}})
    iam = session.client("iam")
    with pytest.raises(iam.exceptions.NoSuchEntityException) as raised:
        iam.get_account_password_policy()
    assert raised.value.response["Error"] == ERROR
    assert raised.value.response["ResponseMetadata"]["HTTPStatusCode"] == 400


def test_an_unanswered_operation_raises_UnansweredOperation_not_ClientError(tmp_path):
    rds = _session(tmp_path, {"rds": {"describe_db_instances": {"response": {}}}}).client("rds")
    assert not issubclass(UnansweredOperation, (ClientError, BotoCoreError))
    with pytest.raises(UnansweredOperation, match=r"rds\.describe_db_clusters\(\{\}\)"):
        try:
            rds.describe_db_clusters()
        except (ClientError, BotoCoreError):
            pytest.fail("a scanner's `except ClientError` caught an unanswered call")


def test_an_unanswered_call_is_recorded_even_when_the_caller_swallows_it(tmp_path):
    session = _session(tmp_path, USERS)
    rds = session.client("rds")
    try:
        rds.describe_db_instances()
    except Exception:
        pass
    assert session.unanswered == ["rds.describe_db_instances({})"]


def test_the_params_recorded_are_the_callers_before_botocore_rewrites_them(tmp_path):
    session = _session(tmp_path, USERS)
    with pytest.raises(UnansweredOperation):
        session.client("s3").list_objects(Bucket="b1")  # botocore adds EncodingType=url itself
    assert session.unanswered == ['s3.list_objects({"Bucket": "b1"})']


def test_a_scenario_answer_never_served_is_reported_unused(tmp_path):
    roles = {"list_roles": {"response": {"Roles": []}}}
    session = _session(tmp_path, {"iam": {**USERS["iam"], **roles}})
    session.client("iam").list_users()
    assert session.unused() == ["iam.list_roles"]


def test_an_unserved_match_entry_is_reported_unused_by_its_params(tmp_path):
    match = [
        {"params": {"Bucket": "b1"}, "response": {"Policy": "{}"}},
        {"params": {"Bucket": "b2"}, "error": {"Code": "NoSuchBucketPolicy", "Message": "none"}},
    ]
    session = _session(tmp_path, {"s3": {"get_bucket_policy": {"match": match}}})
    session.client("s3").get_bucket_policy(Bucket="b1")
    assert session.unused() == ['s3.get_bucket_policy({"Bucket": "b2"})']


def test_a_page_never_requested_is_reported_unused(tmp_path):
    pages = [{"Users": [_user("alice")]}, {"Users": [_user("bob")]}]
    session = _session(tmp_path, {"iam": {"list_users": {"pages": pages}}})
    session.client("iam").list_users()  # one call, no paginator: page 1 is never asked for
    assert session.unused() == ["iam.list_users page 1"]


def test_a_baseline_answer_never_served_is_not_reported_unused(tmp_path):
    baseline = {"iam": {"list_roles": {"response": {"Roles": []}}}}
    session = _session(tmp_path, USERS, baseline=baseline)
    session.client("iam").list_users()
    assert session.unused() == []


def test_a_scenario_answer_overrides_the_baseline_for_that_operation(tmp_path):
    baseline = {
        "iam": {
            "list_users": {"pages": [{"Users": [_user("bob")]}, {"Users": [_user("carol")]}]},
            "list_roles": {"response": {"Roles": []}},
        }
    }
    session = _session(tmp_path, USERS, baseline=baseline)
    iam = session.client("iam")
    # Replaced entirely: the baseline's two pages are gone, not merged with the scenario's answer.
    served = list(iam.get_paginator("list_users").paginate())
    assert [[u["UserName"] for u in p["Users"]] for p in served] == [["alice"]]
    # An operation the scenario does not answer still comes from the baseline.
    assert iam.list_roles()["Roles"] == []


@pytest.mark.parametrize(
    "answer",
    [
        {"response": {"Users": [], "NotAField": 1}},
        {"pages": [{"Users": []}, {"Users": [], "NotAField": 1}]},
        {"match": [{"params": {"PathPrefix": "/"}, "response": {"Users": [], "NotAField": 1}}]},
    ],
    ids=["response", "pages", "match"],
)
def test_an_unknown_response_field_is_refused_naming_it_and_the_botocore_version(tmp_path, answer):
    path = _write(tmp_path / "s.json", {"iam": {"list_users": answer}})
    with pytest.raises(ScenarioError, match=rf"NotAField.*botocore {botocore.__version__}"):
        load_scenario(path)


@pytest.mark.parametrize(
    ("responses", "named"),
    [
        ({"notaservice": {"list_things": {"response": {}}}}, "notaservice"),
        ({"rds": {"describe_nothing": {"response": {}}}}, r"rds.*describe_nothing"),
    ],
    ids=["service", "method"],
)
def test_an_unknown_service_or_method_is_refused_at_load(tmp_path, responses, named):
    with pytest.raises(ScenarioError, match=named):
        load_scenario(_write(tmp_path / "s.json", responses))


@pytest.mark.parametrize(
    "answer",
    [
        {"response": {"Users": []}, "error": ERROR},
        {},
        {"match": [{"params": {}, "response": {"Users": []}, "pages": [{"Users": []}]}]},
        {"match": [{"params": {}}]},
    ],
    ids=["two-kinds", "none", "match-entry-two-kinds", "match-entry-none"],
)
def test_an_answer_with_two_kinds_or_none_is_refused_at_load(tmp_path, answer):
    with pytest.raises(ScenarioError, match=r"iam\.list_users"):
        load_scenario(_write(tmp_path / "s.json", {"iam": {"list_users": answer}}))


@pytest.mark.parametrize(
    ("service", "method", "page"),
    [
        ("s3", "list_objects", {"Contents": []}),  # output token "NextMarker || Contents[-1].Key"
        ("iam", "get_account_summary", {"SummaryMap": {}}),  # no paginator at all
    ],
    ids=["expression-token", "not-pageable"],
)
def test_pages_the_paginator_model_cannot_walk_are_refused_at_load(tmp_path, service, method, page):
    responses = {service: {method: {"pages": [page, page]}}}
    with pytest.raises(ScenarioError, match=rf"{service}\.{method}"):
        load_scenario(_write(tmp_path / "s.json", responses))


def test_no_request_can_leave_the_process(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(URLLib3Session, "send", lambda self, request: sent.append(request))
    iam = _session(tmp_path, USERS).client("iam")
    # Break the serving path on purpose: with no answer handler, botocore would send.
    iam.meta.events.unregister("before-call.*.*", unique_id=_SERVE_ID)
    with pytest.raises(UnansweredOperation, match=r"iam\.list_users reached the network layer"):
        iam.list_users()
    assert sent == []


def test_the_client_ignores_the_region_it_was_built_for(tmp_path):
    db = {"DBInstances": [{"DBInstanceIdentifier": "orders"}]}
    session = _session(tmp_path, {"rds": {"describe_db_instances": {"response": db}}})
    for region in ("eu-west-3", "ap-southeast-2", None):
        rds = session.client("rds", region_name=region, config=Config(retries={"max_attempts": 1}))
        assert rds.describe_db_instances()["DBInstances"][0]["DBInstanceIdentifier"] == "orders"
        assert rds.meta.region_name == "us-east-1"  # the scenario's region, whatever was asked


def test_the_callers_aws_profile_is_never_read(tmp_path, monkeypatch):
    monkeypatch.setenv("AWS_PROFILE", "golden-no-such-profile")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-such-config"))
    assert _session(tmp_path, USERS).client("iam").list_users()["Users"][0]["UserName"] == "alice"


def test_aws_defaults_mode_auto_makes_no_request_when_a_client_is_built(tmp_path, monkeypatch):
    # "auto" with no AWS_EXECUTION_ENV asks the instance metadata service for the region, an
    # HTTP request to 169.254.169.254, every time a client is built.
    sent = []
    monkeypatch.setattr(URLLib3Session, "send", lambda self, request: sent.append(request.url))
    monkeypatch.setenv("AWS_DEFAULTS_MODE", "auto")
    monkeypatch.delenv("AWS_EXECUTION_ENV", raising=False)
    monkeypatch.delenv("AWS_EC2_METADATA_DISABLED", raising=False)
    assert _session(tmp_path, USERS).client("iam").list_users()["Users"][0]["UserName"] == "alice"
    assert sent == []


@pytest.fixture
def fresh_botocore_session():
    # The private session builds its client-side monitor once, with its first client, so a test
    # of what that monitor reads needs a session of its own (and leaves none behind).
    golden_scenarios._session.cache_clear()
    yield
    golden_scenarios._session.cache_clear()


def test_client_side_monitoring_never_sends_a_datagram(
    tmp_path, monkeypatch, fresh_botocore_session
):
    published = []
    monkeypatch.setattr(SocketPublisher, "publish", lambda self, event: published.append(event))
    monkeypatch.setenv("AWS_CSM_ENABLED", "true")
    assert _session(tmp_path, USERS).client("iam").list_users()["Users"][0]["UserName"] == "alice"
    assert published == []


@pytest.mark.parametrize(
    "error",
    [
        {"Code": "NoSuchEntity"},
        {"Code": "NoSuchEntity", "Message": "none", "Type": "Sender"},
        {"Code": "", "Message": "none"},
        {"Code": "NoSuchEntity", "Message": 404},
        "NoSuchEntity",
    ],
    ids=["no-message", "extra-key", "empty-code", "non-string", "not-an-object"],
)
def test_an_error_that_is_not_exactly_a_non_empty_code_and_message_is_refused_at_load(
    tmp_path, error
):
    responses = {"iam": {"get_account_password_policy": {"error": error}}}
    with pytest.raises(ScenarioError, match=r"iam\.get_account_password_policy.*Code and Message"):
        load_scenario(_write(tmp_path / "s.json", responses))


@pytest.mark.parametrize("marker", ["not-ours", "golden-page-7", "golden-page-0", "golden-page-01"])
def test_a_call_carrying_a_page_token_never_issued_is_unanswered(tmp_path, marker):
    pages = [{"Users": [_user("alice")]}, {"Users": [_user("bob")]}]
    session = _session(tmp_path, {"iam": {"list_users": {"pages": pages}}})
    with pytest.raises(UnansweredOperation, match="never issued"):
        session.client("iam").list_users(Marker=marker)
    assert session.unanswered == [f'iam.list_users({{"Marker": "{marker}"}})']


def _attached(name: str) -> dict:
    return {"PolicyName": name, "PolicyArn": f"arn:aws:iam::{SYNTHETIC_ACCOUNT}:policy/{name}"}


ROLE_POLICY_PAGES = [{"AttachedPolicies": [_attached("a")]}, {"AttachedPolicies": [_attached("b")]}]


def test_pages_inside_a_match_entry_are_served_page_by_page(tmp_path):
    match = [
        {"params": {"RoleName": "app"}, "pages": ROLE_POLICY_PAGES},
        {"params": {"RoleName": "ops"}, "response": {"AttachedPolicies": []}},
    ]
    session = _session(tmp_path, {"iam": {"list_attached_role_policies": {"match": match}}})
    paginator = session.client("iam").get_paginator("list_attached_role_policies")
    served = list(paginator.paginate(RoleName="app"))
    names = [[p["PolicyName"] for p in page["AttachedPolicies"]] for page in served]
    assert names == [["a"], ["b"]]
    assert [page["AttachedPolicies"] for page in paginator.paginate(RoleName="ops")] == [[]]
    assert session.unused() == []


def test_an_unrequested_page_of_a_match_entry_is_reported_unused(tmp_path):
    match = [{"params": {"RoleName": "app"}, "pages": ROLE_POLICY_PAGES}]
    session = _session(tmp_path, {"iam": {"list_attached_role_policies": {"match": match}}})
    session.client("iam").list_attached_role_policies(RoleName="app")  # one call: page 1 unasked
    assert session.unused() == ['iam.list_attached_role_policies({"RoleName": "app"}) page 1']


LAST_PAGE = {"Users": [], "IsTruncated": False}


@pytest.mark.parametrize(
    ("service", "method", "answer"),
    [
        ("iam", "list_users", {"response": {"Users": [], "Marker": "m", "IsTruncated": True}}),
        ("iam", "list_users", {"response": {"Users": [], "IsTruncated": False}}),
        ("iam", "list_users", {"pages": [{"Users": [], "Marker": "m"}, {"Users": []}]}),
        ("iam", "list_users", {"match": [{"params": {}, "pages": [{"Users": []}, LAST_PAGE]}]}),
        ("kms", "list_keys", {"response": {"Keys": [], "NextMarker": "m"}}),
        ("s3", "list_objects", {"response": {"Contents": [], "IsTruncated": False}}),
    ],
    ids=["response-token", "response-more", "page-token", "match-page-more", "kms", "s3-expr"],
)
def test_an_authored_page_token_or_more_results_member_is_refused_at_load(
    tmp_path, service, method, answer
):
    # A `response` is served on every call, so an authored token there sends a manual
    # pagination loop round the same page; in `pages` it would be silently overwritten.
    with pytest.raises(ScenarioError, match=rf"{service}\.{method}.*content only"):
        load_scenario(_write(tmp_path / "s.json", {service: {method: answer}}))


def test_a_request_that_reaches_the_network_layer_is_recorded_even_when_swallowed(
    tmp_path, monkeypatch
):
    sent = []
    monkeypatch.setattr(URLLib3Session, "send", lambda self, request: sent.append(request))
    session = _session(tmp_path, USERS)
    iam = session.client("iam")
    iam.meta.events.unregister("before-call.*.*", unique_id=_SERVE_ID)
    try:
        iam.list_users()
    except Exception:  # a scanner that swallows everything
        pass
    assert session.unanswered == ["iam.list_users: reached the network layer"]
    assert sent == []


# Capture, write and check. The fake adapter's two scans list IAM users and roles and emit one
# finding per principal, `principal-<name>`, carrying the principal's CreateDate (a datetime) and
# the clock read when the plan was built and when the scan ran.

ADAPTER = """\
import pkgutil

from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource


def _now():
    return pkgutil.resolve_name(CLOCK_TARGETS[0])() if CLOCK_TARGETS else None


def _finding(name, raw):
    return Finding(
        finding_id=f"principal-{name}",
        severity="medium",
        title=f"{name} needs a look",
        description="A test finding.",
        resource=Resource.capped(type="aws:iam:principal", ids=[name]),
        evidence=Evidence(query="iam", raw=raw),
        recommendation=Recommendation(
            summary="Look at it.", confidence="high", action_type="manual_review"
        ),
        metadata={"phi_signal": name.startswith("patient")},
    )


def plan_for(scenario, session):
    iam = session.client("iam", region_name=scenario.region)
    built = _now()

    def users():
        return [
            _finding(u["UserName"], {"created": u["CreateDate"], "built": built, "ran": _now()})
            for page in iam.get_paginator("list_users").paginate()
            for u in page["Users"]
        ]

    def roles():
        try:
            found = iam.list_roles()["Roles"]
        except Exception:  # a scanner that swallows everything
            found = []
        return [_finding(r["RoleName"], {"created": r["CreateDate"]}) for r in found]

    return [PlannedScan("users", "identity", users), PlannedScan("roles", "identity", roles)]
"""


def _role(name: str) -> dict:
    return {
        "Path": "/",
        "RoleName": name,
        "RoleId": f"AROAGOLDEN{name.upper():0<12}",
        "Arn": f"arn:aws:iam::{SYNTHETIC_ACCOUNT}:role/{name}",
        "CreateDate": "2026-02-01T08:00:00Z",
    }


def _users(*names: str) -> dict:
    return {"iam": {"list_users": {"response": {"Users": [_user(n) for n in names]}}}}


def _roles(*names: str) -> dict:
    return {"iam": {"list_roles": {"response": {"Roles": [_role(n) for n in names]}}}}


def _tests(tmp_path, adapter: str = ADAPTER, agent_id: str = "security-scanner", clock=()):
    tests = tmp_path / "tests"
    (tests / "golden_scenarios").mkdir(parents=True)
    (tests / "golden_capture.py").write_text(
        f"{adapter}\nAGENT_ID = {agent_id!r}\nCLOCK_TARGETS = {tuple(clock)!r}\n"
    )
    return tests


def _scenario(tests, name, responses, account="identity", region="us-east-1", checks=("users",)):
    doc = {
        "account": account,
        "region": region,
        "checks": list(checks),
        "why": "A test scenario.",
        "responses": responses,
    }
    (tests / "golden_scenarios" / f"{name}.json").write_text(json.dumps(doc))


def _ids(account) -> list[str]:
    return [f.finding_id for f in account.candidates]


def _fixture(tests) -> dict:
    return json.loads((tests / "golden.json").read_text())


def test_capture_runs_only_the_named_checks_and_tags_them_like_production(tmp_path):
    tests = _tests(tmp_path)
    # The plan has two scans and the scenario names only `users`. Had `roles` run, its call to
    # the unanswered `list_roles` would be recorded and the capture would fail.
    _scenario(tests, "alice", _users("alice"))
    [acct] = capture(tests)
    assert _ids(acct) == ["principal-alice"]
    assert {t for t in acct.candidates[0].tags if t.startswith(("check:", "domain:"))} == {
        "check:users",
        "domain:identity",
    }


def test_scenarios_of_one_account_are_concatenated_in_file_name_order(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "b-users", _users("bob", "alice"))
    _scenario(tests, "a-roles", _roles("deployer"), checks=("roles",))
    _scenario(tests, "c-other", _users("carol"), account="other")
    accounts = capture(tests)
    assert [a.name for a in accounts] == ["identity", "other"]
    assert _ids(accounts[0]) == ["principal-deployer", "principal-bob", "principal-alice"]
    assert _ids(accounts[1]) == ["principal-carol"]


def test_the_scope_is_the_synthetic_account_in_the_scenarios_region(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"), region="eu-west-3")
    [acct] = capture(tests)
    assert acct.scope == Scope(
        aws_account_id=SYNTHETIC_ACCOUNT, aws_region="eu-west-3", environment="prod"
    )


def test_a_check_missing_from_the_plan_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"), checks=("users", "groups"))
    with pytest.raises(ScenarioError, match=r"alice.*'groups'.*not in the plan"):
        capture(tests)


def test_a_check_named_by_two_scenarios_of_one_account_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "bob", _users("bob"))
    with pytest.raises(ScenarioError, match=r"identity.*'users'.*alice, bob"):
        capture(tests)


def test_scenarios_of_one_account_in_two_regions_fail_the_capture(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "deployer", _roles("deployer"), region="eu-west-3", checks=("roles",))
    with pytest.raises(ScenarioError, match=r"identity.*eu-west-3.*us-east-1"):
        capture(tests)


def test_a_scan_that_errored_fails_the_capture_naming_the_scenario(tmp_path):
    tests = _tests(tmp_path)
    error = {"Code": "ServiceFailure", "Message": "The request failed."}
    _scenario(tests, "broken", {"iam": {"list_users": {"error": error}}})
    with pytest.raises(ScenarioError, match=r"scenario broken: .*users.*ServiceFailure"):
        capture(tests)


def test_a_scan_that_recorded_a_refused_read_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    error = {"Code": "AccessDenied", "Message": "not authorized to perform: iam:ListUsers"}
    _scenario(tests, "denied", {"iam": {"list_users": {"error": error}}})
    with pytest.raises(ScenarioError, match=r"scenario denied: .*users.*refused.*iam:ListUsers"):
        capture(tests)


def test_a_swallowed_unanswered_call_still_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    # `roles` swallows the UnansweredOperation and reports a clean account; `users` still finds.
    _scenario(tests, "alice", _users("alice"), checks=("users", "roles"))
    with pytest.raises(
        ScenarioError, match=r"scenario alice: .*unanswered.*iam\.list_roles\(\{\}\)"
    ):
        capture(tests)


def test_an_unused_scenario_answer_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    responses = {"iam": {**_users("alice")["iam"], **_roles("deployer")["iam"]}}
    _scenario(tests, "alice", responses)
    with pytest.raises(ScenarioError, match=r"scenario alice: .*unused.*iam\.list_roles"):
        capture(tests)


def test_a_scenario_with_no_findings_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "clean", _users())
    with pytest.raises(ScenarioError, match=r"scenario clean: .*no finding"):
        capture(tests)


def test_a_duplicate_finding_id_within_an_account_fails_the_capture(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "a-users", _users("deployer"))
    _scenario(tests, "b-roles", _roles("deployer"), checks=("roles",))
    with pytest.raises(ScenarioError, match=r"identity.*principal-deployer.*a-users, b-roles"):
        capture(tests)


def test_the_same_finding_id_in_two_accounts_is_fine(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "a-users", _users("deployer"))
    _scenario(tests, "b-roles", _roles("deployer"), account="other", checks=("roles",))
    assert [_ids(a) for a in capture(tests)] == [["principal-deployer"], ["principal-deployer"]]


def test_clock_targets_read_the_golden_epoch_during_the_capture(tmp_path, monkeypatch):
    (tmp_path / "golden_fake_clock.py").write_text(
        "from datetime import UTC, datetime\n\n\ndef now():\n    return datetime.now(UTC)\n"
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "golden_fake_clock", raising=False)
    tests = _tests(tmp_path, clock=["golden_fake_clock.now"])
    _scenario(tests, "alice", _users("alice"))
    [acct] = capture(tests)
    raw = acct.candidates[0].evidence.raw
    assert (raw["built"], raw["ran"]) == (GOLDEN_EPOCH, GOLDEN_EPOCH)  # plan build included
    import golden_fake_clock

    assert golden_fake_clock.now() != GOLDEN_EPOCH  # restored after the capture


def test_an_exception_from_the_adapter_fails_the_capture_naming_the_scenario(tmp_path):
    adapter = "def plan_for(scenario, session):\n    raise RuntimeError('no plan today')\n"
    tests = _tests(tmp_path, adapter=adapter)
    _scenario(tests, "alice", _users("alice"))
    with pytest.raises(ScenarioError, match=r"scenario alice: .*RuntimeError: no plan today"):
        capture(tests)


def test_a_clock_target_that_does_not_resolve_fails_the_capture_naming_the_scenario(tmp_path):
    tests = _tests(tmp_path, clock=["opsybots_agents.golden_scenarios.no_such_clock"])
    _scenario(tests, "alice", _users("alice"))
    with pytest.raises(ScenarioError, match=r"scenario alice: .*no_such_clock"):
        capture(tests)


# A scan that reaches past the scenario session for a client of its own, the way a scanner's
# `client or boto3.client(...)` fallback would if an adapter stopped passing one, and swallows
# whatever that raises.
AMBIENT_ADAPTER = (
    ADAPTER
    + """

import boto3


def plan_for(scenario, session):
    iam = session.client("iam", region_name=scenario.region)

    def users():
        try:
            AMBIENT_CALL
        except Exception:
            pass
        return [_finding(u["UserName"], {}) for u in iam.list_users()["Users"]]

    return [PlannedScan("users", "identity", users)]
"""
)


@pytest.mark.parametrize(
    ("call", "named"),
    [
        ('boto3.client("sts").get_caller_identity()', 'boto3.client("sts")'),
        ('list(boto3.resource("s3").buckets.all())', 'boto3.resource("s3")'),
    ],
    ids=["client", "resource"],
)
def test_an_ambient_boto3_client_fails_the_capture_and_sends_nothing(
    tmp_path, monkeypatch, call, named
):
    # Were the call let through, it would build from the default credential chain and answer
    # from a real account. Dummy credentials and no config file keep this test from reading the
    # caller's; a fresh default session keeps it from reusing one built elsewhere.
    for var in ("AWS_PROFILE", "AWS_DEFAULTS_MODE", "AWS_CSM_ENABLED"):
        monkeypatch.delenv(var, raising=False)
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "golden-test")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "golden-test")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-such-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-such-credentials"))
    monkeypatch.setattr(boto3, "DEFAULT_SESSION", None)
    sent = []
    monkeypatch.setattr(URLLib3Session, "send", lambda self, request: sent.append(request.url))
    # The scenario session is not a boto3 Session, so refusing every boto3 Session spares it.
    assert not issubclass(ScenarioSession, boto3.session.Session)
    originals = (boto3.session.Session.client, boto3.session.Session.resource)
    tests = _tests(tmp_path, adapter=AMBIENT_ADAPTER.replace("AMBIENT_CALL", call))
    _scenario(tests, "alice", _users("alice"))

    with pytest.raises(ScenarioError, match=rf"scenario alice: .*unanswered.*{re.escape(named)}"):
        capture(tests)

    assert sent == []
    # Restored after the capture: a client built outside one is not refused.
    assert (boto3.session.Session.client, boto3.session.Session.resource) == originals
    assert isinstance(boto3.client("sts"), BaseClient)


@pytest.mark.parametrize("account", ["captured", "data/stores"])
def test_an_account_name_that_would_make_a_label_ambiguous_fails_the_capture(tmp_path, account):
    # Results are labelled `<account>/<finding_id>`, and the captured account keeps bare ids.
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"), account=account)
    with pytest.raises(ScenarioError, match=rf"scenario alice: account {account!r}"):
        capture(tests)


LEGACY = {
    "scope": {
        "aws_account_id": SYNTHETIC_ACCOUNT,
        "aws_region": "us-east-1",
        "environment": "prod",
    },
    # Written without the keys `Finding` defaults (tags, metadata, s3_ref and the rest), so a
    # round trip through the model would show.
    "candidates": [
        {
            "finding_id": "sec-old",
            "severity": "low",
            "title": "An old captured finding",
            "description": "Captured from a real account.",
            "resource": {"type": "aws:s3:bucket", "ids": ["bucket-001"]},
            "evidence": {"raw": ["bucket-001"]},
            "recommendation": {
                "summary": "Fix it.",
                "confidence": "high",
                "action_type": "manual_review",
            },
        }
    ],
    "expectations": [
        {"finding_id": "sec-old", "expect_min": "low", "expect_max": "medium", "why": "A reason."}
    ],
}


def _legacy(tests) -> None:
    (tests / "golden.json").write_text(json.dumps(LEGACY, indent=2) + "\n")


def test_write_converts_a_legacy_fixture_keeping_the_captured_account_exactly(tmp_path):
    tests = _tests(tmp_path)
    _legacy(tests)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    accounts = _fixture(tests)["accounts"]
    assert accounts[0] == {"name": "captured", "source": "captured", **LEGACY}
    keys = ["name", "source", "scope", "candidates", "expectations"]
    assert [list(a) for a in accounts] == [keys, keys]
    assert [(a["name"], a["source"]) for a in accounts] == [
        ("captured", "captured"),
        ("identity", "scenarios"),
    ]


def test_write_keeps_a_scenario_accounts_expectations_and_starts_a_new_one_empty(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    doc = _fixture(tests)
    expectation = {
        "finding_id": "principal-alice",
        "expect_min": "medium",
        "expect_max": "high",
        "why": "Written by hand, from the rubric.",
    }
    doc["accounts"][0]["expectations"] = [expectation]
    (tests / "golden.json").write_text(json.dumps(doc, indent=2) + "\n")
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    write_fixture(tests)
    accounts = _fixture(tests)["accounts"]
    assert [(a["name"], a["expectations"]) for a in accounts] == [
        ("build", []),
        ("identity", [expectation]),
    ]


def test_write_drops_a_scenario_account_that_no_longer_has_scenarios(tmp_path):
    tests = _tests(tmp_path)
    _legacy(tests)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    write_fixture(tests)
    (tests / "golden_scenarios" / "deployer.json").unlink()
    write_fixture(tests)
    assert [a["name"] for a in _fixture(tests)["accounts"]] == ["captured", "identity"]


def test_write_formats_as_indent_2_with_a_trailing_newline(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    text = (tests / "golden.json").read_text()
    assert text == json.dumps(json.loads(text), indent=2) + "\n"


def test_write_prints_each_candidates_draft_reachable_set_and_signals(tmp_path, capsys):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice", "patient-portal"))
    write_fixture(tests)
    # First, before the file it wrote and its to-do list.
    assert capsys.readouterr().out.splitlines()[:2] == [
        "identity/principal-alice draft=medium reachable=info,low,medium,high,critical "
        "signals=none",
        "identity/principal-patient-portal draft=medium reachable=low,medium,high,critical "
        "signals=phi_signal",
    ]


def _expect(tests, account: str, *finding_ids: str) -> None:
    """Give a stored account an expectation for each finding id, the way a maintainer would."""
    doc = _fixture(tests)
    [stored] = [a for a in doc["accounts"] if a["name"] == account]
    stored["expectations"] += [
        {"finding_id": f, "expect_min": "low", "expect_max": "high", "why": "By hand."}
        for f in finding_ids
    ]
    (tests / "golden.json").write_text(json.dumps(doc, indent=2) + "\n")


def _items(todo: list[str]) -> list[str]:
    """Each to-do item up to its first colon: what it is and where."""
    return [item.split(":")[0] for item in todo]


def test_write_lists_each_candidate_with_no_expectation(tmp_path, capsys):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice", "bob"))
    write_fixture(tests)
    _expect(tests, "identity", "principal-alice")
    capsys.readouterr()
    todo = write_fixture(tests)
    assert _items(todo) == ["no expectation for identity/principal-bob"]
    assert f"  {todo[0]}" in capsys.readouterr().out.splitlines()


def test_write_lists_an_orphaned_expectation_and_still_writes_the_file(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    _expect(tests, "identity", "principal-alice")
    _scenario(tests, "alice", _users("bob"))  # the scenario now yields another candidate
    todo = write_fixture(tests)
    assert _items(todo) == [
        "orphaned expectation identity/principal-alice",
        "no expectation for identity/principal-bob",
    ]
    # Written all the same, the new candidate beside the expectation still to be placed.
    [stored] = _fixture(tests)["accounts"]
    assert [c["finding_id"] for c in stored["candidates"]] == ["principal-bob"]
    assert [e["finding_id"] for e in stored["expectations"]] == ["principal-alice"]


def test_write_lists_an_account_that_disappeared_with_expectations(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    write_fixture(tests)
    _expect(tests, "identity", "principal-alice")
    _expect(tests, "build", "principal-deployer")
    _scenario(tests, "deployer", _roles("deployer"), account="ci", checks=("roles",))  # renamed
    todo = write_fixture(tests)
    assert _items(todo) == ["account build is gone", "no expectation for ci/principal-deployer"]
    assert "principal-deployer" in todo[0]


def test_write_lists_nothing_once_every_candidate_has_its_expectation(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    _expect(tests, "identity", "principal-alice")
    assert write_fixture(tests) == []


def test_a_candidate_with_a_datetime_in_its_evidence_round_trips_as_current(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    [acct] = capture(tests)
    assert acct.candidates[0].evidence.raw["created"] == datetime(2026, 1, 15, 9, 30, tzinfo=UTC)
    write_fixture(tests)
    stored = _fixture(tests)["accounts"][0]["candidates"][0]
    assert stored["evidence"]["raw"]["created"] == "2026-01-15T09:30:00Z"
    assert stale_accounts(tests) == []


def test_stale_accounts_is_empty_right_after_a_write(tmp_path):
    tests = _tests(tmp_path)
    _legacy(tests)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    write_fixture(tests)
    assert stale_accounts(tests) == []


def test_stale_accounts_names_an_account_whose_candidates_changed(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    write_fixture(tests)
    _scenario(tests, "alice", _users("alice", "bob"))
    assert stale_accounts(tests) == ["identity"]


def test_stale_accounts_names_an_account_added_or_removed_since_the_write(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    (tests / "golden_scenarios" / "alice.json").unlink()
    _scenario(tests, "deployer", _roles("deployer"), account="build", checks=("roles",))
    assert stale_accounts(tests) == ["build", "identity"]


def test_stale_accounts_names_an_account_whose_scope_changed(tmp_path):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    doc = _fixture(tests)
    doc["accounts"][0]["scope"]["environment"] = "dev"
    (tests / "golden.json").write_text(json.dumps(doc, indent=2) + "\n")
    assert stale_accounts(tests) == ["identity"]


def test_stale_accounts_ignores_captured_accounts(tmp_path):
    tests = _tests(tmp_path)
    _legacy(tests)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    doc = _fixture(tests)
    doc["accounts"][0]["candidates"][0]["title"] = "Edited by hand, matching no scenario"
    (tests / "golden.json").write_text(json.dumps(doc, indent=2) + "\n")
    assert stale_accounts(tests) == []


def test_write_refuses_a_scenario_account_named_like_a_captured_one(tmp_path):
    tests = _tests(tmp_path)
    doc = {"accounts": [{"name": "identity", "source": "captured", **LEGACY}]}
    (tests / "golden.json").write_text(json.dumps(doc, indent=2) + "\n")
    _scenario(tests, "alice", _users("alice"))
    with pytest.raises(ScenarioError, match=r"'identity'.*captured"):
        write_fixture(tests)
    assert json.loads((tests / "golden.json").read_text()) == doc  # nothing was written


def test_check_exits_1_and_prints_the_stale_accounts(tmp_path, capsys):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    assert main(["check", str(tests)]) == 0
    capsys.readouterr()
    _scenario(tests, "alice", _users("alice", "bob"))
    assert main(["check", str(tests)]) == 1
    assert "identity" in capsys.readouterr().out


def test_capture_exits_1_until_every_candidate_has_an_expectation(tmp_path, capsys):
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    assert main(["capture", str(tests)]) == 1
    out = capsys.readouterr().out
    assert f"wrote {tests / 'golden.json'}" in out
    assert "no expectation for identity/principal-alice" in out
    _expect(tests, "identity", "principal-alice")
    assert main(["capture", str(tests)]) == 0


def test_a_capture_error_exits_1_with_its_message(tmp_path, capsys):
    tests = _tests(tmp_path)
    _scenario(tests, "clean", _users())
    assert main(["check", str(tests)]) == 1
    assert "scenario clean" in capsys.readouterr().err


@pytest.mark.parametrize("command", ["capture", "check"])
def test_a_golden_json_that_does_not_load_exits_1_with_its_message(tmp_path, capsys, command):
    # The state a capture leaves behind when it lists an orphaned expectation: `load_fixture`
    # refuses the file with a ValueError, which is a message to read, not a traceback.
    tests = _tests(tmp_path)
    _scenario(tests, "alice", _users("alice"))
    write_fixture(tests)
    _expect(tests, "identity", "principal-gone")
    before = (tests / "golden.json").read_text()
    capsys.readouterr()
    assert main([command, str(tests)]) == 1
    err = capsys.readouterr().err
    assert "no candidate" in err and "principal-gone" in err
    assert (tests / "golden.json").read_text() == before  # nothing was written


@pytest.mark.parametrize("argv", [[], ["capture"], ["rewrite", "tests"], ["check", "a", "b"]])
def test_a_bad_command_line_exits_2_with_the_usage(argv, capsys):
    assert main(argv) == 2
    assert "usage" in capsys.readouterr().err
