# SPDX-License-Identifier: Apache-2.0
from performance_scanner import runner
from performance_scanner.runner import PlannedScan
from opsybots_agents.schema import Finding, Resource, Evidence, Recommendation


def _f(fid):
    return Finding(
        finding_id=fid,
        severity="medium",
        title="t",
        description="d",
        resource=Resource(type="aws:rds:db", ids=["x"], region="us-east-1"),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
    )


def test_run_region_no_llm_tags_domain_and_composes_headline(monkeypatch):
    def fake_plan(region, session, account_id=None):
        return [
            PlannedScan(
                "rds_cpu_saturation",
                "saturation",
                lambda: [_f("perf-rds-cpu-saturation-us-east-1")],
            ),
            PlannedScan("asg_no_headroom", "scaling", lambda: []),
        ]

    monkeypatch.setattr(runner, "_build_plan", fake_plan)
    run, results = runner.run_region("123456789012", "us-east-1", use_llm=False, session=object())
    assert run.run_status == "success"
    assert run.summary.findings_count == 1
    assert "domain:saturation" in run.findings[0].tags
    assert "$" not in run.summary.headline  # no dollars, ever
    assert "performance findings" in run.summary.headline


def test_run_region_partial_on_scanner_error(monkeypatch):
    def boom():
        raise RuntimeError("kaboom")

    def fake_plan(region, session, account_id=None):
        return [
            PlannedScan("ok", "scaling", lambda: [_f("perf-asg-no-headroom-us-east-1")]),
            PlannedScan("bad", "saturation", boom),
        ]

    monkeypatch.setattr(runner, "_build_plan", fake_plan)
    run, results = runner.run_region("123456789012", "us-east-1", use_llm=False, session=object())
    assert run.run_status == "partial"
    assert any(r.error for r in results)


def test_the_plan_tells_the_lambda_check_what_opsybots_created(monkeypatch):
    import boto3

    import performance_scanner.scanners as sc
    from opsybots_agents.own_resources import OwnResources

    seen = []
    monkeypatch.setattr(
        sc,
        "scan_lambda_throttle_and_timeout",
        lambda region, client, cloudwatch, own: seen.append(own) or [],
    )
    dashboard = "arn:aws:iam::111122223333:role/ops-dashboard"
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", dashboard)
    plan = runner._build_plan(
        "us-east-1", boto3.Session(region_name="us-east-1"), account_id="111122223333"
    )
    next(p for p in plan if p.name == "lambda_throttle_and_timeout").fn()
    assert seen == [OwnResources("111122223333", "acme", dashboard)]


def test_the_run_passes_its_plan_the_account_it_scans(monkeypatch):
    seen = {}
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: seen.update(k) or [])
    runner.run_region("123456789012", "us-east-1", use_llm=False, session=object())
    assert seen == {"account_id": "123456789012"}
