# SPDX-License-Identifier: Apache-2.0
"""The drift scanner's scoped set is the deployment's own, not a hardcoded list.

`SCOPED_REGIONS` used to be a module constant holding us-east-1/us-east-2/sa-east-1,
so every customer was told their spend fell "outside the scoped 3" and handed three
region names they may never have deployed. The scope now arrives from the caller,
which sources it from the same REGIONS env var the self-deploy fan-out already reads.

#457 is the other half. Fixing the scope exposed what the finding had always claimed: it
booked the TOTAL SPEND of every unscanned region as recoverable waste. On the account where
it was caught that was
$2,803/mo of live production, 79.7% of a headline reading 4.9x the truth, with a top-line
recommendation to go delete it. Unscanned is not unwanted, and the regions may not even belong
to the person reading the report. The finding is now what its own action_type always said it
was: a coverage pointer carrying no money.
"""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.scanning import PlannedScan, run_scan

from cost_watchdog.scanners import scan_cross_region_drift


class _FakeCostExplorer:
    def __init__(self, region_amounts: dict[str, str]):
        self._region_amounts = region_amounts

    def get_cost_and_usage(self, **kwargs):
        return {
            "ResultsByTime": [
                {
                    "Groups": [
                        {"Keys": [r], "Metrics": {"UnblendedCost": {"Amount": a}}}
                        for r, a in self._region_amounts.items()
                    ]
                }
            ]
        }


class _RaisingCostExplorer:
    def get_cost_and_usage(self, **kwargs):
        raise ClientError(
            {
                "Error": {
                    "Code": "AccessDenied",
                    "Message": "User: arn:aws:iam::123456789012:user/x is not authorized to perform: ce:GetCostAndUsage on resource: *",
                }
            },
            "GetCostAndUsage",
        )


def _scan(ce, scoped):
    return scan_cross_region_drift("us-east-1", ce, "2026-08-01", "2026-09-01", scoped)


class TestScopeComesFromTheCaller:
    def test_a_region_inside_the_scoped_set_is_not_drift(self):
        ce = _FakeCostExplorer({"eu-west-1": "12.00", "ap-northeast-1": "3.00"})

        findings = _scan(ce, ["eu-west-1", "ap-northeast-1"])

        assert findings == []

    def test_a_region_outside_the_scoped_set_is_drift(self):
        ce = _FakeCostExplorer({"eu-west-1": "12.00", "us-east-1": "5.00"})

        findings = _scan(ce, ["eu-west-1"])

        assert [f.resource.ids for f in findings] == [["us-east-1"]]

    def test_the_hub_regions_are_not_privileged(self):
        """The old constant scoped us-east-1/us-east-2/sa-east-1 for everyone."""
        ce = _FakeCostExplorer({"us-east-1": "5.00", "us-east-2": "6.00", "sa-east-1": "7.00"})

        findings = _scan(ce, ["eu-central-1"])

        assert sorted(findings[0].resource.ids) == ["sa-east-1", "us-east-1", "us-east-2"]


class TestTheCopyReflectsTheRealScope:
    def test_the_title_counts_the_scoped_regions_it_was_given(self):
        ce = _FakeCostExplorer({"us-west-2": "2.00"})

        findings = _scan(ce, ["eu-west-1", "eu-central-1"])

        assert findings[0].title == "1 region(s) with spend are outside the 2 scanned region(s)"

    def test_a_single_region_deployment_reads_naturally(self):
        ce = _FakeCostExplorer({"us-west-2": "2.00"})

        findings = _scan(ce, ["us-east-1"])

        assert findings[0].title == "1 region(s) with spend are outside the 1 scanned region(s)"

    def test_the_description_names_the_deployments_regions(self):
        ce = _FakeCostExplorer({"us-west-2": "2.00"})

        findings = _scan(ce, ["eu-central-1", "ap-southeast-2"])

        assert "(ap-southeast-2, eu-central-1)" in findings[0].description

    def test_the_description_never_names_the_hub_regions_unprompted(self):
        ce = _FakeCostExplorer({"us-west-2": "2.00"})

        findings = _scan(ce, ["eu-central-1"])

        assert "us-east-2" not in findings[0].description
        assert "sa-east-1" not in findings[0].description


class TestPreservedBehaviour:
    def test_non_regional_spend_is_never_drift(self):
        ce = _FakeCostExplorer({"global": "99.00", "NoRegion": "99.00"})

        assert _scan(ce, ["us-east-1"]) == []

    def test_spend_under_a_cent_is_ignored(self):
        ce = _FakeCostExplorer({"us-west-2": "0.004"})

        assert _scan(ce, ["us-east-1"]) == []

    def test_a_denied_cost_explorer_call_is_recorded_not_passed(self):
        r = run_scan(PlannedScan("drift", None, lambda: _scan(_RaisingCostExplorer(), ["a"])))
        assert r.findings == [] and r.error is None
        assert r.unread == {"ce:GetCostAndUsage": 1}

    def test_a_throttled_cost_explorer_call_raises(self):
        class _Throttled:
            def get_cost_and_usage(self, **kwargs):
                raise ClientError({"Error": {"Code": "ThrottlingException"}}, "GetCostAndUsage")

        with pytest.raises(ClientError):
            _scan(_Throttled(), ["us-east-1"])

    def test_every_out_of_scope_region_is_still_listed(self):
        ce = _FakeCostExplorer({"us-west-2": "2.50", "eu-west-1": "1.25"})

        findings = _scan(ce, ["us-east-1"])

        assert sorted(findings[0].resource.ids) == ["eu-west-1", "us-west-2"]


class TestItClaimsNoMoney:
    """#457. The finding is a coverage pointer; every dollar it names belongs to the customer."""

    def test_the_finding_books_no_recoverable_waste(self):
        ce = _FakeCostExplorer({"us-east-2": "2789.40", "us-west-2": "10.61"})

        findings = _scan(ce, ["us-east-1", "sa-east-1"])

        assert findings[0].recommendation.estimated_impact_usd_monthly == 0

    def test_it_stays_informational(self):
        ce = _FakeCostExplorer({"us-east-2": "2789.40"})

        assert _scan(ce, ["us-east-1"])[0].recommendation.action_type == "informational"

    def test_no_aggregate_total_is_quoted_as_a_figure_to_recover(self):
        """The per-region detail stays in evidence. An aggregate in the prose is the thing that
        reads as savings, and it is what the dashboard's cost pillar parsed back out."""
        ce = _FakeCostExplorer({"us-east-2": "2789.40", "us-west-2": "10.61"})

        f = _scan(ce, ["us-east-1"])[0]

        assert "2,800.01" not in f.description
        assert "2800.01" not in f.description
        assert "$" not in f.title

    def test_the_per_region_amounts_survive_in_evidence(self):
        ce = _FakeCostExplorer({"us-east-2": "2789.40", "us-west-2": "10.61"})

        raw = _scan(ce, ["us-east-1"])[0].evidence.raw

        assert {"region": "us-east-2", "monthly_usd": 2789.40} in raw
        assert {"region": "us-west-2", "monthly_usd": 10.61} in raw


class TestTheSeverityIsPinned:
    """The scanner drafts this `info`. The LLM promoted it to `medium` and tagged it `waste`
    and `quick-win`, which is how "audit us-east-2 and delete orphaned resources" became the
    run's headline advice about a $2,316/mo production RDS footprint. `coverage` is in
    SEVERITY_PINNED_TAGS, so the contract stops that mechanically."""

    def test_it_carries_the_coverage_tag(self):
        from opsybots_agents.output_contract import SEVERITY_PINNED_TAGS

        ce = _FakeCostExplorer({"us-east-2": "2789.40"})

        tags = _scan(ce, ["us-east-1"])[0].tags

        assert "coverage" in tags
        assert SEVERITY_PINNED_TAGS.intersection(tags)


class TestTheAdviceFitsAProductionRegion:
    """ "Delete leftover resources" is right for $0.26/mo of Config recorder and catastrophic
    for a region the customer runs production in. The scanner cannot tell which it is."""

    def test_it_leads_with_widening_the_scan(self):
        ce = _FakeCostExplorer({"us-east-2": "2789.40"})

        assert "REGIONS" in _scan(ce, ["us-east-1"])[0].recommendation.summary

    def test_it_never_tells_the_customer_to_delete_anything(self):
        ce = _FakeCostExplorer({"us-east-2": "2789.40"})

        summary = _scan(ce, ["us-east-1"])[0].recommendation.summary.lower()

        assert "delete" not in summary
        assert "disable" not in summary


class _InertClient:
    """Stands in for every client the plan builds but this test never drives."""

    def __getattr__(self, name):
        raise AssertionError(f"unexpected call: {name}")


class _FakeSession:
    def __init__(self, ce):
        self._ce = ce

    def client(self, service, **kwargs):
        return self._ce if service == "ce" else _InertClient()


def _drift_from_plan(monkeypatch, region, regions_env):
    """Run the runner's own cross_region_drift plan entry."""
    from cost_watchdog import runner

    if regions_env is None:
        monkeypatch.delenv("REGIONS", raising=False)
    else:
        monkeypatch.setenv("REGIONS", regions_env)
    ce = _FakeCostExplorer({"us-west-2": "9.00", "eu-west-1": "9.00", "us-east-1": "9.00"})
    plan = runner._build_plan(region, _FakeSession(ce), "111122223333")
    fn = next(p.fn for p in plan if p.name == "cross_region_drift")
    return fn()


class TestTheRunnerSourcesScopeFromTheDeployment:
    def test_the_REGIONS_env_var_defines_the_scope(self, monkeypatch):
        """Scanned from eu-west-1 because that is the designated region for this REGIONS set;
        the scope under test is the env var's, not the scanned region's."""
        findings = _drift_from_plan(monkeypatch, "eu-west-1", "us-east-1,eu-west-1")

        assert sorted(findings[0].resource.ids) == ["us-west-2"]

    def test_an_unset_REGIONS_falls_back_to_the_region_being_scanned(self, monkeypatch):
        findings = _drift_from_plan(monkeypatch, "us-east-1", None)

        assert sorted(findings[0].resource.ids) == ["eu-west-1", "us-west-2"]

    def test_a_region_outside_the_configured_set_does_not_carry_the_scan(self, monkeypatch):
        """One run set, one coverage finding. A region that is not the designated one skips it."""
        from cost_watchdog import runner

        monkeypatch.setenv("REGIONS", "eu-central-1,eu-west-1")
        plan = runner._build_plan("eu-west-1", _FakeSession(_FakeCostExplorer({})), "111122223333")

        assert "cross_region_drift" not in [p.name for p in plan]


def _regions_carrying_drift(monkeypatch, regions_env):
    from cost_watchdog import runner

    monkeypatch.setenv("REGIONS", regions_env)
    session = _FakeSession(_FakeCostExplorer({}))
    return [
        r
        for r in regions_env.split(",")
        if "cross_region_drift" in [p.name for p in runner._build_plan(r, session, "111122223333")]
    ]


class TestTheCoverageCheckReachesEveryDeployment:
    """#457. The check used to be planned only when us-east-1 was scanned, on the belief that
    "CE is us-east-1-only". Cost Explorer is a GLOBAL service with a us-east-1 endpoint, callable
    from any scanned region, and the client is already built with an explicit region_name.

    The consequence was that the deployments most likely to have unscanned spend, the ones that
    never picked us-east-1, were the only ones that could not be told. Frankfurt, Sydney and
    Tokyo are live, so this is not hypothetical.
    """

    def test_a_deployment_without_us_east_1_still_gets_the_check(self, monkeypatch):
        findings = _drift_from_plan(monkeypatch, "eu-central-1", "eu-central-1,eu-west-1")

        assert sorted(findings[0].resource.ids) == ["us-east-1", "us-west-2"]

    def test_it_is_planned_exactly_once_across_the_run_set(self, monkeypatch):
        """Each region is its own run with its own headline. Planning it in more than one would
        report the same coverage gap several times over."""
        assert _regions_carrying_drift(monkeypatch, "eu-central-1,eu-west-1,ap-south-1") == [
            "ap-south-1"
        ]

    def test_the_carrying_region_does_not_move_between_runs(self, monkeypatch):
        """rotated_regions reorders the scan by ISO week. Picking the first configured region
        would hand the finding to a different region every week and break its run-over-run
        continuity, so the choice is order-independent."""
        assert _regions_carrying_drift(monkeypatch, "us-west-2,eu-west-1") == ["eu-west-1"]
        assert _regions_carrying_drift(monkeypatch, "eu-west-1,us-west-2") == ["eu-west-1"]

    def test_a_us_east_1_deployment_still_carries_it(self, monkeypatch):
        findings = _drift_from_plan(monkeypatch, "ap-south-1", "us-east-1,ap-south-1")

        assert sorted(findings[0].resource.ids) == ["eu-west-1", "us-west-2"]
