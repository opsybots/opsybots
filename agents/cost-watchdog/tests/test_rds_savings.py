# SPDX-License-Identifier: Apache-2.0
"""What the RDS instance findings claim to save comes from AWS's price list.

Both used to book a flat amount per database, $50 for turning Multi-AZ off and $30 for dropping one
size, whatever the class. The real amounts run from about $12 a month to hundreds, and the smallest
sizes cannot be dropped at all.
"""

import json
from pathlib import Path

import pytest

from opsybots_agents.compute_optimizer import resource_key

from cost_watchdog import scanners
from cost_watchdog.agent import _candidate_payload
from cost_watchdog.reconcile import reconcile_compute_optimizer
from cost_watchdog.runner import _compose_headline

_REGION = "us-east-1"

# (engine, class) pairs AWS does not sell, among the smaller sizes these tests ask about.
_NOT_SOLD = {
    ("aurora-postgresql", "db.t4g.small"),
    ("aurora-postgresql", "db.t4g.micro"),
    ("sqlserver-ee", "db.r5.large"),
    ("postgres", "db.r4.12xlarge"),
    ("postgres", "db.r4.10xlarge"),
}
_SMALL = {"micro", "small", "medium"}


def _db(name, instance_class, engine="postgres", *, multi_az=False, env=None):
    return {
        "DBInstanceIdentifier": name,
        "DBInstanceArn": f"arn:aws:rds:{_REGION}:111122223333:db:{name}",
        "DBInstanceClass": instance_class,
        "Engine": engine,
        "MultiAZ": multi_az,
        "TagList": [{"Key": "env", "Value": env}] if env else [],
    }


class _RDS:
    def __init__(self, *instances):
        self._instances = instances
        self.asked = []

    def get_paginator(self, name):
        rds = self

        class _Paginator:
            def paginate(self, **kwargs):
                if name == "describe_db_instances":
                    return iter([{"DBInstances": list(rds._instances)}])
                assert name == "describe_orderable_db_instance_options"
                return iter([{"OrderableDBInstanceOptions": rds._offers(**kwargs)}])

        return _Paginator()

    def _offers(self, Engine, DBInstanceClass):
        self.asked.append((Engine, DBInstanceClass))
        _, family, size = DBInstanceClass.split(".")
        sold = family.startswith("t") or size not in _SMALL
        if not sold or (Engine, DBInstanceClass) in _NOT_SOLD:
            return []
        return [{"Engine": Engine, "DBInstanceClass": DBInstanceClass}]

    def list_tags_for_resource(self, ResourceName):
        return {
            "TagList": next(
                db["TagList"] for db in self._instances if db["DBInstanceArn"] == ResourceName
            )
        }


class _Quiet:
    """Every database peaks at 4% CPU."""

    def __init__(self):
        self.read = []

    def get_metric_statistics(self, **kwargs):
        self.read.append(kwargs["Dimensions"][0]["Value"])
        return {"Datapoints": [{"Maximum": 4.0, "Average": 2.0}]}


def _multiaz(*instances, region=_REGION):
    return scanners.scan_rds_multiaz_nonprod(region, _RDS(*instances))


def _idle(*instances, region=_REGION):
    return scanners.scan_rds_idle_cpu(region, _RDS(*instances), _Quiet())


def _saving(finding):
    return -finding.recommendation.estimated_impact_usd_monthly


# --- Multi-AZ on non-prod ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("instance_class", "listed", "severity"),
    [
        ("db.t4g.micro", 11.68, "low"),  # $0.032 an hour against $0.016
        ("db.r6g.2xlarge", 656.27, "high"),  # $1.798 an hour against $0.899
    ],
)
def test_multi_az_saves_the_difference_between_the_two_rates(instance_class, listed, severity):
    [finding] = _multiaz(_db("dev-1", instance_class, multi_az=True))
    assert _saving(finding) == pytest.approx(listed, rel=0.011)
    assert finding.severity == severity


def test_multi_az_savings_add_up_across_classes_and_engines():
    small, large = (
        _db("dev-1", "db.t4g.micro", multi_az=True),
        _db("dev-2", "db.r6g.2xlarge", "mysql", multi_az=True),
    )
    [both] = _multiaz(small, large)
    [a], [b] = _multiaz(small), _multiaz(large)
    assert _saving(both) == pytest.approx(_saving(a) + _saving(b), abs=0.01)


def test_the_multi_az_description_quotes_the_amount_it_claims():
    [finding] = _multiaz(_db("dev-1", "db.r6g.2xlarge", multi_az=True))
    assert f"~${_saving(finding):,.2f}/mo" in finding.description
    assert "$50" not in finding.description
    assert "on-demand list" in finding.description


def test_only_a_region_other_than_us_east_1_is_told_its_prices_differ():
    db = _db("dev-1", "db.r6g.large", multi_az=True)
    [home], [away] = _multiaz(db), _multiaz(db, region="sa-east-1")
    assert "Most other regions cost more" not in home.description
    assert "Most other regions cost more" in away.description
    assert _saving(home) == _saving(away)


def test_a_licensed_engine_says_its_license_is_not_counted():
    [licensed] = _multiaz(_db("dev-1", "db.r5.xlarge", "sqlserver-ee", multi_az=True))
    assert "License cost is not counted (1 on" in licensed.description
    [free] = _multiaz(_db("dev-1", "db.r5.xlarge", multi_az=True))
    assert "License" not in free.description


def test_multi_az_without_a_recorded_price_is_reported_and_claims_nothing():
    [finding] = _multiaz(_db("dev-1", "db.x99.large", multi_az=True))
    assert _saving(finding) == 0
    # An info finding reads as a passed check.
    assert finding.severity == "low"
    assert "no recorded price" in finding.description
    assert "/mo" not in finding.description


def test_an_unpriced_class_does_not_hide_the_priced_ones():
    [finding] = _multiaz(
        _db("dev-1", "db.x99.large", multi_az=True), _db("dev-2", "db.t4g.micro", multi_az=True)
    )
    assert finding.resource.ids == ["dev-1", "dev-2"]
    assert _saving(finding) == pytest.approx(11.68, rel=0.011)
    assert "1 of them" in finding.description and "no recorded price" in finding.description


def test_the_golden_case_is_what_the_scan_reports():
    """The model is graded on this text, so it has to be the text production sends."""
    golden = json.loads((Path(__file__).parent / "golden.json").read_text())
    [case] = [
        c for c in golden["candidates"] if c["finding_id"] == "cw-rds-multiaz-nonprod-us-east-1"
    ]
    [finding] = _multiaz(
        *[
            _db(row["id"], row["class"], row["engine"], multi_az=True, env=row["env_tag"])
            for row in case["evidence"]["raw"]
        ]
    )
    assert _candidate_payload([finding]) == [case]


# --- Low CPU -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("instance_class", "next_size", "listed"),
    [
        ("db.r6g.2xlarge", "db.r6g.xlarge", (0.899 - 0.45) * 730),
        ("db.t4g.small", "db.t4g.micro", (0.032 - 0.016) * 730),
        # AWS sells no r4 between 8xlarge and 16xlarge.
        ("db.r4.16xlarge", "db.r4.8xlarge", (8.0 - 4.0) * 730),
    ],
)
def test_low_cpu_saves_the_step_to_the_next_size_aws_sells(instance_class, next_size, listed):
    [finding] = _idle(_db("orders", instance_class))
    assert _saving(finding) == pytest.approx(listed, rel=0.02)
    assert finding.evidence.raw[0]["next_size_down"] == next_size


def test_the_low_cpu_description_quotes_the_amount_it_claims():
    [finding] = _idle(_db("orders", "db.r6g.2xlarge"))
    assert f"~${_saving(finding):,.2f}/mo" in finding.description
    assert "$30" not in finding.description


def test_a_production_multi_az_database_saves_on_both_copies():
    [single], [multi] = (
        _idle(_db("orders", "db.r6g.2xlarge")),
        _idle(_db("orders", "db.r6g.2xlarge", multi_az=True)),
    )
    assert _saving(multi) == pytest.approx(2 * _saving(single), abs=0.01)


def test_the_two_findings_never_claim_more_than_doing_both_would_save():
    """Multi-AZ off, then one size down: $1.798 an hour becomes $0.45."""
    db = _db("orders", "db.r6g.2xlarge", multi_az=True, env="staging")
    [multi_az], [idle] = _multiaz(db), _idle(db)
    assert _saving(multi_az) + _saving(idle) == pytest.approx((1.798 - 0.45) * 730, rel=0.011)
    assert "Multi-AZ finding" in idle.description


@pytest.mark.parametrize(
    ("instance_class", "engine"),
    [
        ("db.t4g.micro", "postgres"),
        ("db.t4g.medium", "aurora-postgresql"),  # the smallest Aurora sells
        ("db.serverless", "aurora-mysql"),
    ],
)
def test_a_database_with_nothing_smaller_to_move_to_is_not_reported(instance_class, engine):
    assert _idle(_db("orders", instance_class, engine)) == []


@pytest.mark.parametrize(
    ("instance_class", "engine"),
    [("db.m5.large", "postgres"), ("db.r5.xlarge", "sqlserver-ee")],
)
def test_the_smallest_size_of_a_family_is_reported_and_claims_nothing(instance_class, engine):
    [finding] = _idle(_db("orders", instance_class, engine))
    assert _saving(finding) == 0
    assert finding.severity == "low"
    assert "smallest size" in finding.description
    assert "/mo" not in finding.description


def test_aws_is_asked_once_for_databases_of_the_same_class():
    rds = _RDS(*[_db(f"orders-{i}", "db.r6g.xlarge") for i in range(5)])
    scanners.scan_rds_idle_cpu(_REGION, rds, _Quiet())
    assert rds.asked == [("postgres", "db.r6g.large")]


@pytest.mark.parametrize("scan", [_multiaz, _idle])
def test_an_unpriced_finding_leaves_the_headline_total_alone(scan):
    [unpriced] = scan(_db("dev-1", "db.x99.2xlarge", multi_az=True))
    [priced] = scan(_db("dev-2", "db.r6g.2xlarge", multi_az=True))
    alone = _compose_headline([priced], _REGION, None)
    assert f"~${_saving(priced):,.0f}/mo identified waste" in alone
    assert f"~${_saving(priced):,.0f}/mo identified waste" in _compose_headline(
        [priced, unpriced], _REGION, None
    )


# --- Beside Compute Optimizer --------------------------------------------------------------------


class _ComputeOptimizer:
    """Compute Optimizer says each named database could save $70 a month."""

    def __init__(self, *names):
        self._names = names

    def get_enrollment_status(self):
        return {"status": "Active"}

    def __getattr__(self, method):
        def answer(**kwargs):
            return {
                "rdsDBRecommendations": [
                    {
                        "resourceArn": f"arn:aws:rds:{_REGION}:111122223333:db:{name}",
                        "currentDBInstanceClass": "db.m5.large",
                        "instanceFinding": "Overprovisioned",
                        "instanceRecommendationOptions": [
                            {
                                "dbInstanceClass": "db.t4g.large",
                                "savingsOpportunity": {
                                    "estimatedMonthlySavings": {"value": 70.0, "currency": "USD"}
                                },
                            }
                        ],
                    }
                    for name in self._names
                ]
                if method == "get_rds_database_recommendations"
                else []
            }

        return answer


def test_a_saving_compute_optimizer_priced_is_not_lost_to_a_finding_that_claims_none():
    """The low-CPU finding used to win every shared database. For one it cannot price, that would
    now throw away the only real figure."""
    idle = _idle(_db("small", "db.m5.large"), _db("big", "db.r6g.2xlarge"))
    optimizer = scanners.scan_compute_optimizer_rightsizing(
        _REGION, _ComputeOptimizer("small", "big")
    )
    out = {f.finding_id: f for f in reconcile_compute_optimizer([*idle, *optimizer])}

    kept = out[f"cw-co-rightsizing-rds-{_REGION}"]
    assert [resource_key(rid) for rid in kept.resource.ids] == ["small"]
    assert _saving(kept) == 70.0
    assert out[f"cw-rds-idle-cpu-{_REGION}"].resource.ids == ["small", "big"]
