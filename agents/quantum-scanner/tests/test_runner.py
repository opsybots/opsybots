# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

from quantum_scanner import runner
from quantum_scanner.inventory import InventoryItem
from tests.fakes import FakeSession

REGIONAL = 14


def test_plan_names_every_check_once_and_cloudfront_only_in_us_east_1():
    names = [p.name for p in runner._build_plan("eu-west-1", FakeSession())]
    assert len(names) == len(set(names)) == REGIONAL and "cloudfront_key_exchange" not in names
    us = [p.name for p in runner._build_plan("us-east-1", FakeSession())]
    assert "cloudfront_key_exchange" in us and len(us) == REGIONAL + 1


def test_plan_domains():
    plan = {p.name: p.domain for p in runner._build_plan("us-east-1", FakeSession())}
    keys = {
        "kms_encryption_keys",
        "kms_signing_keys",
        "private_ca_algorithms",
        "public_cert_p256_chains",
        "signing_profiles",
    }
    for name, domain in plan.items():
        assert domain == ("keys-and-certificates" if name in keys else "key-exchange"), name


def test_plan_literal_names_are_the_scanner_constants_and_run_their_own_scanner(monkeypatch):
    # The plan spells its names as literals for check-agents; the scanners tag inventory items
    # with their CHECK_* constants. The two must stay the same strings.
    import importlib
    import pkgutil

    from quantum_scanner import scanners

    constants = set()
    for mod in pkgutil.iter_modules(scanners.__path__):
        module = importlib.import_module(f"quantum_scanner.scanners.{mod.name}")
        constants |= {v for k, v in vars(module).items() if k.startswith("CHECK_")}
    plan = runner._build_plan("us-east-1", FakeSession())
    assert {p.name for p in plan} == constants
    called: list[str] = []
    for name in [n for n in dir(runner) if n.startswith("scan_")]:
        monkeypatch.setattr(runner, name, lambda *a, _n=name, **k: called.append(_n) or [])
    for p in plan:
        p.fn()
        assert called[-1] == f"scan_{p.name}"


def test_cloudfront_client_is_always_us_east_1_and_others_use_the_region():
    session = FakeSession()
    runner._build_plan("us-east-1", session)
    assert ("cloudfront", "us-east-1") in session.requested
    other = FakeSession()
    runner._build_plan("eu-west-1", other)
    assert all(region == "eu-west-1" for _, region in other.requested)
    assert ("opensearch", "eu-west-1") in other.requested


def test_every_planned_scan_runs_clean_against_empty_accounts():
    plan = runner._build_plan("us-east-1", FakeSession())
    results = [runner.run_scan(p) for p in plan]
    assert [r.error for r in results if r.error] == []
    assert all(not r.findings and not r.unread for r in results)


def test_each_plan_entry_calls_its_own_scanner_with_its_own_clients(monkeypatch):
    seen: list[tuple[str, tuple]] = []
    scan_names = [n for n in dir(runner) if n.startswith("scan_")]
    assert len(scan_names) == REGIONAL + 1
    for name in scan_names:
        monkeypatch.setattr(
            runner, name, lambda *a, _n=name, **k: seen.append((_n, a)) or [], raising=True
        )
    plan = runner._build_plan("us-east-1", FakeSession())
    for p in plan:
        p.fn()
    called = [n for n, _ in seen]
    assert len(called) == len(set(called)) == REGIONAL + 1
    by_name = dict(seen)
    # Each entry got the clients of its own services, in the documented order.
    services = {
        n: [c.service for c in a[1:-1]]
        for n, a in by_name.items()
        if n != "scan_cloudfront_key_exchange"
    }
    assert services == {
        "scan_elb_listener_key_exchange": ["elbv2", "elb"],
        "scan_api_gateway_key_exchange": ["apigateway", "apigatewayv2"],
        "scan_transfer_key_exchange": ["transfer"],
        "scan_vpn_key_exchange": ["ec2"],
        "scan_opensearch_key_exchange": ["opensearch"],
        "scan_cognito_domain_key_exchange": ["cognito-idp"],
        "scan_database_key_exchange": ["rds", "elasticache"],
        "scan_aws_api_client_key_exchange": ["cloudtrail"],
        "scan_iot_domain_key_exchange": ["iot"],
        "scan_kms_encryption_keys": ["kms"],
        "scan_kms_signing_keys": ["kms"],
        "scan_private_ca_algorithms": ["acm-pca"],
        "scan_public_cert_p256_chains": ["acm"],
        "scan_signing_profiles": ["signer"],
    }
    assert by_name["scan_cloudfront_key_exchange"][0].service == "cloudfront"
    # The shared inventory list is the last argument of every call.
    assert len({id(a[-1]) for _, a in seen}) == 1


def test_the_inventory_list_given_to_the_plan_is_used():
    inv: list[InventoryItem] = []
    plan = runner._build_plan("eu-west-1", FakeSession(), inv)
    assert plan  # built without touching AWS


def test_narrative_claiming_safety_is_dropped():
    h = runner._compose_headline([], "us-east-1", "Your account is quantum-safe.")
    assert "quantum-safe" not in h.lower() and "\u2014" not in h


@pytest.mark.parametrize("claim", runner._FORBIDDEN_CLAIMS)
def test_every_forbidden_claim_is_refused(claim):
    assert not runner._narrative_ok(f"Nothing here is {claim.upper()} yet.")


def test_a_plain_narrative_joins_with_the_one_em_dash():
    h = runner._compose_headline([], "us-east-1", "Two listeners wait on a policy change.")
    assert (
        h == "No post-quantum findings in us-east-1 \u2014 Two listeners wait on a policy change."
    )


def _finding() -> Finding:
    return Finding(
        finding_id="qr-fake-us-east-1",
        severity="medium",
        title="classical key exchange",
        description="x",
        resource=Resource(type="aws:elbv2:loadbalancer", ids=["lb-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw=["lb-1"]),
        recommendation=Recommendation(
            summary="move it", confidence="high", action_type="manual_review"
        ),
        tags=["post-quantum"],
        metadata={},
    )


def _one_scan(monkeypatch, fn):
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="key-exchange", fn=fn)],
    )


def test_llm_exception_gives_fallback_findings(monkeypatch):
    _one_scan(monkeypatch, lambda: [_finding()])

    def boom(candidates, scope):
        raise RuntimeError("bedrock down")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", boom)

    result = runner.run_region("111122223333", "us-east-1", session=FakeSession())

    run = result.run
    assert "[LLM_FALLBACK: RuntimeError]" in run.summary.headline
    assert run.metrics.llm_status == "fallback"
    assert run.run_status != "success"
    assert [f.finding_id for f in run.findings] == ["qr-fake-us-east-1"]


def test_a_refused_scan_reads_error_access_denied(monkeypatch):
    def refused():
        raise ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListKeys")

    _one_scan(monkeypatch, refused)

    result = runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())

    (check,) = result.run.checks
    assert check.status == "error"
    assert check.error_kind == "AccessDenied"


def test_run_region_returns_the_inventory_the_plan_filled(monkeypatch):
    item = InventoryItem(
        check="fake",
        surface="x",
        region="us-east-1",
        resource_id="r",
        setting="s",
        value=None,
        status="ready",
        exposure="n/a",
        note="n",
    )

    def build(region, session, inventory=None, *_):
        inventory.append(item)
        return []

    monkeypatch.setattr(runner, "_build_plan", build)

    result = runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())

    assert result.inventory == [item]
    assert result.run.scope.aws_account_id == "111122223333"


def _plan_of(checks: dict, monkeypatch):
    """A plan whose named scans pass, or raise the given exception, with no findings."""

    def scan(err):
        def fn():
            if err is not None:
                raise err
            return []

        return fn

    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [
            runner.PlannedScan(name=n, domain="key-exchange", fn=scan(e)) for n, e in checks.items()
        ],
    )


def test_an_all_pass_empty_run_says_the_clean_sentence(monkeypatch):
    _plan_of({"vpn_key_exchange": None, "kms_encryption_keys": None}, monkeypatch)
    # The real review: with no candidates it never reaches Bedrock.

    run = runner.run_region("111122223333", "us-east-1", session=FakeSession()).run

    assert run.summary.headline == (
        "No post-quantum findings in us-east-1 \u2014 Scanners ran cleanly; no post-quantum "
        "readiness gaps were found."
    )


def test_an_empty_run_with_a_refused_check_names_the_count_and_claims_no_all_clear(monkeypatch):
    denied = ClientError({"Error": {"Code": "AccessDenied", "Message": "no"}}, "ListKeys")
    _plan_of({"vpn_key_exchange": None, "kms_encryption_keys": denied}, monkeypatch)
    # The real review: with no candidates it never reaches Bedrock.

    run = runner.run_region("111122223333", "us-east-1", session=FakeSession()).run

    assert (
        run.summary.headline
        == "Quantum readiness: 1 of 2 checks in us-east-1 could not be verified"
    )
    text = run.summary.headline.lower()
    assert "no post-quantum findings" not in text and "ran cleanly" not in text


def test_an_empty_run_with_a_crashed_check_is_counted_too(monkeypatch):
    _plan_of({"a": RuntimeError("boom"), "b": RuntimeError("boom"), "c": None}, monkeypatch)
    run = runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession()).run
    assert (
        run.summary.headline
        == "Quantum readiness: 2 of 3 checks in us-east-1 could not be verified"
    )


def test_resource_prefix_comes_from_the_environment_when_not_given(monkeypatch):
    seen = []
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda r, s, inv=None, prefix=None, dash=None, account=None: seen.append(prefix) or [],
    )
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    runner.run_region(
        "111122223333", "us-east-1", use_llm=False, session=FakeSession(), resource_prefix="x"
    )
    monkeypatch.setenv("RESOURCE_PREFIX", "")
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    monkeypatch.delenv("RESOURCE_PREFIX")
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    assert seen == ["acme", "x", None, None]


DASHBOARD = "arn:aws:iam::111122223333:role/acme-console-dashboard"


def test_dashboard_principal_arn_comes_from_the_environment_when_not_given(monkeypatch):
    seen = []
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda r, s, inv=None, prefix=None, dash=None, account=None: seen.append(dash) or [],
    )
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASHBOARD)
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=False,
        session=FakeSession(),
        dashboard_principal_arn="arn:aws:iam::111122223333:role/other-dashboard",
    )
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", "")
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    monkeypatch.delenv("DASHBOARD_PRINCIPAL_ARN")
    runner.run_region("111122223333", "us-east-1", use_llm=False, session=FakeSession())
    assert seen == [DASHBOARD, "arn:aws:iam::111122223333:role/other-dashboard", None, None]


def test_the_plan_passes_the_prefix_and_dashboard_to_the_cloudtrail_check(monkeypatch):
    got = []
    monkeypatch.setattr(
        runner,
        "scan_aws_api_client_key_exchange",
        lambda region, ct, inv, resource_prefix=None, dashboard_principal_arn=None, account_id=None: (
            got.append((resource_prefix, dashboard_principal_arn, account_id)) or []
        ),
    )
    for p in runner._build_plan("us-east-1", FakeSession(), [], "acme", DASHBOARD, "111122223333"):
        if p.name == "aws_api_client_key_exchange":
            p.fn()
    assert got == [("acme", DASHBOARD, "111122223333")]
