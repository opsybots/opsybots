# SPDX-License-Identifier: Apache-2.0
import boto3

from cost_watchdog import reconcile, runner, scanners
from opsybots_agents import compute_optimizer as co
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.suppressions import (
    SAVINGS_BY_ID_KEY,
    Suppression,
    SuppressionFile,
    apply,
)


class _FakeCO:
    def __init__(self, *, status="Active", recs=None):
        self._status = status
        self._recs = recs or []

    def get_enrollment_status(self):
        return {"status": self._status}


def _over(resource_type, arn, savings):
    return co.RightsizingRec(
        resource_arn=arn,
        resource_type=resource_type,
        current_config="big",
        recommended_config="small",
        direction="over",
        finding_reason="CPUOverprovisioned",
        estimated_monthly_savings=savings,
        performance_risk="1.0",
        currency="USD",
    )


def test_over_provisioned_becomes_grouped_cost_finding(monkeypatch):
    recs = [
        _over("ec2", "arn:aws:ec2:us-east-1:1:instance/i-1", 120.0),
        _over("ec2", "arn:aws:ec2:us-east-1:1:instance/i-2", 400.0),
        _over("rds", "arn:aws:rds:us-east-1:1:db:prod-db", 90.0),
    ]
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: recs)
    findings = scanners.scan_compute_optimizer_rightsizing("us-east-1", _FakeCO())
    ec2 = next(f for f in findings if "resource-type:ec2" in f.tags)
    rds = next(f for f in findings if "resource-type:rds" in f.tags)
    # EC2 group: two resources, summed savings 520 -> negative impact, severity high. Capped
    # there rather than critical since #300: the cost pillar's top band is high.
    assert set(ec2.resource.ids) == {
        "arn:aws:ec2:us-east-1:1:instance/i-1",
        "arn:aws:ec2:us-east-1:1:instance/i-2",
    }
    assert ec2.recommendation.estimated_impact_usd_monthly == -520.0
    assert ec2.severity == "high"
    assert "source:compute-optimizer" in ec2.tags and "direction:over" in ec2.tags
    # RDS group: single resource, savings 90 -> severity medium (>=25)
    assert rds.recommendation.estimated_impact_usd_monthly == -90.0
    assert rds.severity == "medium"


def test_not_enrolled_emits_single_nudge_only_in_us_east_1(monkeypatch):
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: [])
    east = scanners.scan_compute_optimizer_rightsizing("us-east-1", _FakeCO(status="Inactive"))
    west = scanners.scan_compute_optimizer_rightsizing("us-west-2", _FakeCO(status="Inactive"))
    assert len(east) == 1 and east[0].severity == "info"
    assert "compute-optimizer" in " ".join(east[0].tags)
    assert west == []


def test_enrolled_no_recs_returns_empty(monkeypatch):
    monkeypatch.setattr(co, "fetch_recommendations", lambda client, region: [])
    assert scanners.scan_compute_optimizer_rightsizing("us-east-1", _FakeCO()) == []


def _co_finding(savings, total):
    return Finding(
        finding_id="cw-co-rightsizing-rds-us-east-1",
        severity="high",
        title="over-provisioned rds",
        description="x",
        resource=Resource(type="aws:compute-optimizer:rds", ids=list(savings), region="us-east-1"),
        evidence=Evidence(query="q", raw=[{"resource": i} for i in savings]),
        recommendation=Recommendation(
            summary="resize",
            estimated_impact_usd_monthly=-total,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["source:compute-optimizer", "resource-type:rds", "direction:over"],
        metadata={SAVINGS_BY_ID_KEY: savings},
    )


def _heuristic_finding(ids):
    return Finding(
        finding_id="cw-rds-idle-cpu-us-east-1",
        severity="medium",
        title="idle rds",
        description="x",
        resource=Resource(type="aws:rds:db", ids=ids, region="us-east-1"),
        evidence=Evidence(query="q", raw=ids),
        recommendation=Recommendation(
            summary="downsize",
            estimated_impact_usd_monthly=-30.0,
            confidence="medium",
            action_type="manual_review",
        ),
        tags=["waste", "rds", "right-sizing"],
    )


def test_reconcile_drops_overlapping_co_resource_and_recomputes():
    # CO names prod-db (arn) + spare-db; the idle heuristic already flags prod-db (bare id).
    co_f = _co_finding(
        savings={
            "arn:aws:rds:us-east-1:1:db:prod-db": 300.0,
            "arn:aws:rds:us-east-1:1:db:spare-db": 90.0,
        },
        total=390.0,
    )
    heuristic = _heuristic_finding(ids=["prod-db"])
    out = reconcile.reconcile_compute_optimizer([heuristic, co_f])
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    # prod-db removed; only spare-db remains, savings 90 -> severity medium, impact -90
    assert co_out.resource.ids == ["arn:aws:rds:us-east-1:1:db:spare-db"]
    assert co_out.recommendation.estimated_impact_usd_monthly == -90.0
    assert co_out.severity == "medium"
    assert heuristic in out  # heuristic finding untouched


def test_reconcile_drops_fully_covered_co_finding():
    co_f = _co_finding(savings={"arn:aws:rds:us-east-1:1:db:prod-db": 300.0}, total=300.0)
    heuristic = _heuristic_finding(ids=["prod-db"])
    out = reconcile.reconcile_compute_optimizer([heuristic, co_f])
    assert all("source:compute-optimizer" not in f.tags for f in out)
    assert heuristic in out


def _capped_co_finding(n):
    """n databases at $1/mo each, of which a finding lists only the first RESOURCE_ID_CAP."""
    ids = [f"arn:aws:rds:us-east-1:1:db:db-{i}" for i in range(n)]
    f = _co_finding(savings={i: 1.0 for i in ids}, total=float(n))
    f.resource = Resource.capped(type="aws:compute-optimizer:rds", ids=ids, region="us-east-1")
    f.metadata = {SAVINGS_BY_ID_KEY: {i: 1.0 for i in f.resource.ids}}
    return f


def test_a_resource_another_finding_reports_leaves_the_count_too():
    # Left in the count, it would read as found but not listed, and accepting everything this
    # finding lists would never accept the finding.
    out = reconcile.reconcile_compute_optimizer(
        [_heuristic_finding(["db-0"]), _capped_co_finding(3)]
    )
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert co_out.resource.total_count == 2

    accept_both = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id=co_out.finding_id,
                resource_ids=list(co_out.resource.ids),
                reason="known",
                added_by="me",
                added_at="2026-12-18",
            )
        ]
    )
    (accepted,) = apply([co_out], accept_both, rescale_impact=True)[0]
    assert accepted.severity == "info"


def test_reconcile_keeps_the_resources_a_capped_finding_does_not_list():
    out = reconcile.reconcile_compute_optimizer(
        [_heuristic_finding(["db-0"]), _capped_co_finding(214)]
    )
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert (len(co_out.resource.ids), co_out.resource.total_count) == (199, 213)
    # The cost and the evidence lose that one database, not the 14 the list has no room for.
    assert co_out.recommendation.estimated_impact_usd_monthly == -213.0
    assert len(co_out.evidence.raw) == 213


def test_reconcile_keeps_a_finding_whose_listed_resources_are_all_reported_elsewhere():
    listed = [f"db-{i}" for i in range(200)]
    out = reconcile.reconcile_compute_optimizer(
        [_heuristic_finding(listed), _capped_co_finding(214)]
    )
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert (co_out.resource.ids, co_out.resource.total_count) == ([], 14)
    assert co_out.recommendation.estimated_impact_usd_monthly == -14.0


def test_reconcile_does_not_suppress_across_services():
    # CO names a Lambda function (arn tail "orders-api"); an unrelated log-group finding
    # names a bare id that shares the same tail token but a different AWS service. The
    # CO Lambda finding must survive untouched (type-scoped match, not bare-token match).
    co_f = Finding(
        finding_id="cw-co-rightsizing-lambda-us-east-1",
        severity="high",
        title="over-provisioned lambda",
        description="x",
        resource=Resource(
            type="aws:compute-optimizer:lambda",
            ids=["arn:aws:lambda:us-east-1:1:function:orders-api"],
            region="us-east-1",
        ),
        evidence=Evidence(
            query="q", raw=[{"resource": "arn:aws:lambda:us-east-1:1:function:orders-api"}]
        ),
        recommendation=Recommendation(
            summary="resize",
            estimated_impact_usd_monthly=-12.0,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["source:compute-optimizer", "resource-type:lambda", "direction:over"],
        metadata={SAVINGS_BY_ID_KEY: {"arn:aws:lambda:us-east-1:1:function:orders-api": 12.0}},
    )
    log_finding = Finding(
        finding_id="cw-logs-no-retention-us-east-1",
        severity="low",
        title="log group with no retention",
        description="x",
        resource=Resource(
            type="aws:logs:log-group", ids=["/aws/lambda/orders-api"], region="us-east-1"
        ),
        evidence=Evidence(query="q", raw=["/aws/lambda/orders-api"]),
        recommendation=Recommendation(
            summary="set retention",
            estimated_impact_usd_monthly=0.0,
            confidence="medium",
            action_type="manual_review",
        ),
        tags=["waste", "logs"],
    )
    out = reconcile.reconcile_compute_optimizer([log_finding, co_f])
    co_out = next(f for f in out if "source:compute-optimizer" in f.tags)
    assert co_out.resource.ids == ["arn:aws:lambda:us-east-1:1:function:orders-api"]


def test_build_plan_includes_compute_optimizer():
    session = boto3.Session(region_name="us-east-1")
    names = [p.name for p in runner._build_plan("us-east-1", session, "111122223333")]
    assert "compute_optimizer_rightsizing" in names


def test_run_region_reconciles_before_review(monkeypatch):
    calls = {}

    def fake_reconcile(candidates):
        calls["reconciled"] = True
        return candidates

    monkeypatch.setattr(runner.reconcile, "reconcile_compute_optimizer", fake_reconcile)
    monkeypatch.setattr(runner, "_build_plan", lambda region, session, account_id: [])

    runner.run_region(
        "111122223333", "us-east-1", use_llm=False, session=boto3.Session(region_name="us-east-1")
    )
    assert calls.get("reconciled") is True
