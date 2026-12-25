# SPDX-License-Identifier: Apache-2.0
"""Accepting a resource takes that resource's own saving off the finding.

The saving used to be divided evenly over the resources, so accepting the $657 database of a pair
left $334 on the finding instead of the other one's $12.
"""

import pytest

from opsybots_agents.schema import (
    RESOURCE_ID_CAP,
    Evidence,
    Finding,
    Recommendation,
    Resource,
)
from opsybots_agents.suppressions import (
    SAVINGS_BY_ID_KEY,
    Suppression,
    SuppressionFile,
    apply,
)


def _finding(ids: list[str], impact: float, savings: dict[str, float] | None) -> Finding:
    return Finding(
        finding_id="f-1",
        severity="high",
        title="some databases",
        description="...",
        resource=Resource.capped(type="aws:rds:db", ids=ids),
        evidence=Evidence(query="q"),
        recommendation=Recommendation(
            summary="r",
            estimated_impact_usd_monthly=impact,
            confidence="high",
            action_type="manual_review",
        ),
        metadata=None if savings is None else {SAVINGS_BY_ID_KEY: savings},
    )


def _accept(finding: Finding, *ids: str) -> Finding:
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id=finding.finding_id,
                resource_ids=list(ids),
                reason="known",
                added_by="me",
                added_at="2026-12-22",
            )
        ]
    )
    (out,) = apply([finding], doc, rescale_impact=True)[0]
    return out


def _impact(finding: Finding) -> float | None:
    return finding.recommendation.estimated_impact_usd_monthly


PAIR = {"large": 657.0, "small": 11.77125}


@pytest.mark.parametrize(("accepted", "left"), [("large", -11.77), ("small", -657.0)])
def test_accepting_a_resource_takes_off_its_own_saving(accepted, left):
    out = _accept(_finding(["large", "small"], -668.77, PAIR), accepted)
    assert _impact(out) == left
    assert out.metadata["suppression"]["impact_rescaling"] == "per_resource"
    assert out.metadata["suppression"]["original_impact_usd_monthly"] == -668.77


def test_the_amounts_of_accepted_resources_stay_on_the_finding():
    # The dashboard needs them to put a saving back when the suppression is deleted.
    out = _accept(_finding(["large", "small"], -668.77, PAIR), "large")
    assert out.resource.ids == ["small"]
    assert out.metadata[SAVINGS_BY_ID_KEY] == PAIR


def test_an_accepted_resource_the_finding_does_not_list_changes_nothing():
    out = _accept(_finding(["large", "small"], -668.77, PAIR), "deleted-last-week")
    assert _impact(out) == -668.77


@pytest.mark.parametrize(
    ("accepted", "left"),
    [
        (1, -213.0),  # the $300 one
        (RESOURCE_ID_CAP, -14.0),  # every listed one: only those with no room are left
    ],
)
def test_the_resources_a_finding_has_no_room_to_list_keep_their_saving(accepted, left):
    ids = [f"db-{i}" for i in range(214)]
    listed = ids[:RESOURCE_ID_CAP]
    savings = {i: 1.0 for i in listed} | {"db-0": 300.0}
    out = _accept(_finding(ids, -513.0, savings), *listed[:accepted])
    assert _impact(out) == left


def test_without_an_amount_for_every_accepted_resource_the_saving_is_divided_evenly():
    out = _accept(_finding(["a", "b", "c", "d"], -100.0, {"a": 70.0}), "a", "b")
    assert _impact(out) == -50.0
    assert out.metadata["suppression"]["impact_rescaling"] == "linear"


def test_a_finding_with_no_amounts_is_divided_evenly():
    out = _accept(_finding(["a", "b", "c", "d"], -100.0, None), "a")
    assert _impact(out) == -75.0
    assert out.metadata["suppression"]["impact_rescaling"] == "linear"


def test_a_saving_never_turns_into_a_cost():
    # The total and the amounts are rounded differently, so the amounts can add up to more than it.
    out = _accept(_finding(["a", "b", "c"], -30.0, {"a": 15.01, "b": 15.01, "c": 0.0}), "a", "b")
    assert _impact(out) == 0
