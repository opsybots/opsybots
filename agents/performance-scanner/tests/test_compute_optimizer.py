# SPDX-License-Identifier: Apache-2.0
import boto3

from performance_scanner import runner, scanners
from opsybots_agents import compute_optimizer as co
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource


class _FakeCO:
    def __init__(self, *, status="Active"):
        self._status = status

    def get_enrollment_status(self):
        return {"status": self._status}


def _under(resource_type, arn):
    return co.RightsizingRec(
        resource_arn=arn,
        resource_type=resource_type,
        current_config="small",
        recommended_config="large",
        direction="under",
        finding_reason="CPUUnderprovisioned",
        estimated_monthly_savings=0.0,
        performance_risk="3.0",
        currency="USD",
    )


def test_under_provisioned_becomes_perf_finding_no_dollars(monkeypatch):
    recs = [
        _under("rds", "arn:aws:rds:us-east-1:1:db:prod-db"),
        _under("ec2", "arn:aws:ec2:us-east-1:1:instance/i-1"),
    ]
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: recs)
    findings = scanners.scan_compute_optimizer_underprovisioned("us-east-1", _FakeCO())
    rds = next(f for f in findings if "resource-type:rds" in f.tags)
    assert rds.recommendation.estimated_impact_usd_monthly is None
    assert "direction:under" in rds.tags and "source:compute-optimizer" in rds.tags
    assert rds.metadata is not None and "prod_signal" in rds.metadata


def test_memory_opsybots_sets_is_apart_from_the_customers(monkeypatch):
    acct = "111122223333"
    own = OwnResources(acct, "acme", f"arn:aws:iam::{acct}:role/ops-dashboard")
    arns = {
        n: f"arn:aws:lambda:us-east-1:{acct}:function:{n}" for n in ("orders", "ops-dashboard-web")
    }
    recs = [_under("lambda", a) for a in arns.values()]
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: recs)
    found = scanners.scan_compute_optimizer_underprovisioned("us-east-1", _FakeCO(), own)
    by_id = {f.finding_id: f for f in runner._dedupe_compute_optimizer(found)}
    theirs = by_id["perf-co-underprovisioned-lambda-us-east-1"]
    ours = by_id["perf-co-underprovisioned-lambda-opsybots-us-east-1"]
    assert theirs.resource.ids == [arns["orders"]]
    assert ours.resource.ids == [arns["ops-dashboard-web"]]
    assert (ours.severity, ours.metadata["severity_ceiling"]) == ("info", "info")


def test_the_plan_tells_the_check_what_opsybots_created(monkeypatch):
    seen = []
    monkeypatch.setattr(
        scanners,
        "scan_compute_optimizer_underprovisioned",
        lambda region, client, own: seen.append(own) or [],
    )
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    session = boto3.Session(region_name="us-east-1")
    plan = runner._build_plan("us-east-1", session, account_id="111122223333")
    next(p for p in plan if p.name == "compute_optimizer_underprovisioned").fn()
    assert seen == [OwnResources.from_env("111122223333")]


def test_not_enrolled_returns_empty_no_nudge(monkeypatch):
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: [])
    assert (
        scanners.scan_compute_optimizer_underprovisioned("us-east-1", _FakeCO(status="Inactive"))
        == []
    )


def test_build_plan_includes_compute_optimizer():
    plan = runner._build_plan("us-east-1", boto3.Session(region_name="us-east-1"))
    assert any(p.name == "compute_optimizer_underprovisioned" for p in plan)


def _finding(fid, ids, tags):
    return Finding(
        finding_id=fid,
        severity="medium",
        title="t",
        description="d",
        resource=Resource(type="aws:rds:db", ids=ids, region="us-east-1"),
        evidence=Evidence(query="q", raw=[{"resource": i} for i in ids]),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=tags,
    )


def test_dedupe_drops_co_resource_already_flagged():
    co_f = _finding(
        "perf-co-underprovisioned-rds-us-east-1",
        ["arn:aws:rds:us-east-1:1:db:prod-db", "arn:aws:rds:us-east-1:1:db:spare-db"],
        ["source:compute-optimizer", "resource-type:rds", "direction:under"],
    )
    saturation = _finding("perf-rds-cpu-saturation-us-east-1", ["prod-db"], ["rds", "saturation"])
    out = runner._dedupe_compute_optimizer([saturation, co_f])
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert co_out.resource.ids == ["arn:aws:rds:us-east-1:1:db:spare-db"]
    assert saturation in out


def test_dedupe_takes_the_resource_out_of_the_count_and_keeps_the_unlisted_ones():
    # A finding lists at most 200 ids. Left in the count, the dropped database would read as found
    # but not listed, and the 14 the list has no room for must not be dropped with it.
    ids = [f"arn:aws:rds:us-east-1:1:db:db-{i}" for i in range(214)]
    co_f = _finding(
        "perf-co-underprovisioned-rds-us-east-1",
        ids,
        ["source:compute-optimizer", "resource-type:rds", "direction:under"],
    )
    co_f.resource = Resource.capped(type="aws:compute-optimizer:rds", ids=ids, region="us-east-1")

    one = _finding("perf-rds-cpu-saturation-us-east-1", ["db-0"], ["rds", "saturation"])
    out = runner._dedupe_compute_optimizer([one, co_f.model_copy(deep=True)])
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert (len(co_out.resource.ids), co_out.resource.total_count) == (199, 213)
    assert len(co_out.evidence.raw) == 213

    listed = [f"db-{i}" for i in range(200)]
    every = _finding("perf-rds-cpu-saturation-us-east-1", listed, ["rds", "saturation"])
    out = runner._dedupe_compute_optimizer([every, co_f.model_copy(deep=True)])
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert (co_out.resource.ids, co_out.resource.total_count) == ([], 14)
