# SPDX-License-Identifier: Apache-2.0
"""Three cleanup findings report no saving, because the scan has no price for one.

Each used to book a flat amount per resource ($5 an empty ECS cluster, $2 an idle ECS service, $3 a
stale Amplify app) that came from no price list, and the ECS descriptions say outright that there is
no charge. The amounts were summed into the headline's identified waste, which the dashboard and
its reports repeat.

Zero rather than None, like every other finding in this agent with no saving to claim. The review
rubric bands $0.00 as `low`, and keeps `info` for a finding with no billing dimension, so None would
invite a grade that turns the check green.
"""

from datetime import datetime, timedelta, timezone

import pytest

from cost_watchdog import scanners
from cost_watchdog.runner import _compose_headline

_REGION = "us-east-1"
_OLD = datetime.now(timezone.utc) - timedelta(days=900)


class _Client:
    """Paginators by name, each a function of the paginate() arguments returning one page."""

    def __init__(self, pages, **methods):
        self._pages = pages
        for name, fn in methods.items():
            setattr(self, name, fn)

    def get_paginator(self, name):
        page = self._pages[name]

        class _Paginator:
            def paginate(self, **kwargs):
                return iter([page(**kwargs)])

        return _Paginator()


def _empty_clusters():
    ecs = _Client(
        {"list_clusters": lambda: {"clusterArns": ["c-1", "c-2", "c-3"]}},
        describe_clusters=lambda clusters: {
            "clusters": [{"clusterName": c, "status": "ACTIVE"} for c in clusters]
        },
    )
    return scanners.scan_ecs_empty_clusters(_REGION, ecs)


def _idle_services():
    ecs = _Client(
        {
            "list_clusters": lambda: {"clusterArns": ["cluster/c-1"]},
            "list_services": lambda cluster: {"serviceArns": ["s-1", "s-2", "s-3"]},
        },
        describe_services=lambda cluster, services: {
            "services": [
                {
                    "serviceName": s,
                    "status": "ACTIVE",
                    "desiredCount": 0,
                    "runningCount": 0,
                    "createdAt": _OLD,
                }
                for s in services
            ]
        },
    )
    return scanners.scan_ecs_idle_services(_REGION, ecs)


def _stale_apps():
    amplify = _Client(
        {
            "list_apps": lambda: {"apps": [{"appId": a, "name": a} for a in ("a-1", "a-2", "a-3")]},
            "list_branches": lambda appId: {"branches": [{"updateTime": _OLD}]},
        }
    )
    return scanners.scan_amplify_stale_apps(_REGION, amplify)


_SCANS = {
    "cw-ecs-empty-clusters-us-east-1": _empty_clusters,
    "cw-ecs-idle-services-us-east-1": _idle_services,
    "cw-amplify-stale-apps-us-east-1": _stale_apps,
}


@pytest.mark.parametrize("finding_id", _SCANS)
def test_the_finding_claims_no_saving(finding_id):
    [finding] = _SCANS[finding_id]()

    assert finding.finding_id == finding_id
    assert len(finding.resource.ids) == 3
    assert finding.recommendation.estimated_impact_usd_monthly == 0


@pytest.mark.parametrize("finding_id", _SCANS)
def test_the_finding_is_still_reported_as_low(finding_id):
    """Dropping the amount must not demote it: an info finding reads as a passed check."""
    [finding] = _SCANS[finding_id]()

    assert finding.severity == "low"
    assert finding.recommendation.action_type == "manual_review"


@pytest.mark.parametrize("finding_id", _SCANS)
def test_the_headline_total_leaves_it_out(finding_id):
    """Beside a finding with a real price, only the real price reaches the total."""
    addresses = [{"AllocationId": f"eip-{i}", "PublicIp": f"192.0.2.{i}"} for i in range(1, 11)]
    priced = scanners.scan_unassociated_eips(
        _REGION, _Client({}, describe_addresses=lambda: {"Addresses": addresses})
    )

    alone = _compose_headline(priced, _REGION, None)
    together = _compose_headline(priced + _SCANS[finding_id](), _REGION, None)

    # Ten public IPv4 addresses at $0.005 an hour.
    assert "~$36/mo identified waste" in alone
    assert "~$36/mo identified waste" in together
