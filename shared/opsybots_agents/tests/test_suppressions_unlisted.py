# SPDX-License-Identifier: Apache-2.0
"""A finding lists at most RESOURCE_ID_CAP ids and records how many resources there really were.

Accepting every id a finding LISTS is therefore not accepting every resource it COVERS. Reading the
two as one took a critical finding over 214 resources down to info once the 200 it listed were
accepted, and a "drop" entry deleted it, although nobody had accepted the other 14.

The dashboard repeats this matching for display, from the stored run. The cases here and the ones in
its own suite are the same on purpose: change one side and the other has to follow.
"""

import pytest

from opsybots_agents.schema import (
    RESOURCE_ID_CAP,
    Evidence,
    Finding,
    Recommendation,
    Resource,
)
from opsybots_agents.suppressions import Suppression, SuppressionFile, apply

FOUND = [f"r{i}" for i in range(214)]
LISTED = FOUND[:RESOURCE_ID_CAP]


def _finding(resource: Resource, impact: float | None = None) -> Finding:
    return Finding(
        finding_id="f-1",
        severity="critical",
        title="214 things",
        description="...",
        resource=resource,
        evidence=Evidence(query="q"),
        recommendation=Recommendation(
            summary="r",
            estimated_impact_usd_monthly=impact,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
    )


def _capped(ids: list[str] = FOUND, impact: float | None = None) -> Finding:
    return _finding(Resource.capped(type="aws:test:thing", ids=ids), impact)


def _accept(ids: list[str] | None, mode: str = "ack") -> SuppressionFile:
    return SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="f-1",
                mode=mode,
                resource_ids=ids,
                reason="known",
                added_by="me",
                added_at="2026-12-18",
            )
        ]
    )


@pytest.mark.parametrize("mode", ["ack", "drop"])
def test_accepting_every_listed_resource_leaves_a_longer_finding_open(mode):
    final, applied, _, _ = apply([_capped()], _accept(LISTED, mode))

    assert len(final) == 1, "14 resources were never accepted, so the finding has to stay"
    (f,) = final
    assert f.severity == "critical"
    meta = f.metadata or {}
    assert "suppressed" not in meta
    assert meta["partially_suppressed"] is True
    assert meta["suppression"]["removed_resource_ids"] == LISTED
    # Nothing is left to list, but the count still says how many the scan found.
    assert f.resource.ids == []
    assert f.resource.total_count == 214
    assert len(applied) == 1


def test_accepting_the_whole_finding_still_covers_the_unlisted_resources():
    (f,) = apply([_capped()], _accept(None))[0]
    assert f.severity == "info"
    assert (f.metadata or {})["suppressed"] is True


def test_accepting_every_resource_of_a_fully_listed_finding_still_accepts_all_of_it():
    (f,) = apply([_capped(LISTED)], _accept(LISTED))[0]
    assert f.resource.total_count == RESOURCE_ID_CAP
    assert f.severity == "info"
    assert (f.metadata or {})["suppressed"] is True


def test_a_finding_with_no_recorded_total_is_accepted_by_its_listed_resources():
    # total_count is None on every finding built before the field existed: unknown, never "more".
    (f,) = apply([_finding(Resource(type="aws:test:thing", ids=LISTED))], _accept(LISTED))[0]
    assert f.severity == "info"
    assert (f.metadata or {})["suppressed"] is True


def test_partial_counts_are_out_of_every_resource_found():
    final, _, _, partials = apply([_capped()], _accept(LISTED))
    assert (final[0].metadata or {})["suppression"]["original_resource_count"] == 214
    assert partials == [{"finding_id": "f-1", "removed_count": 200, "remaining_count": 14}]


@pytest.mark.parametrize(
    ("accepted", "expected"),
    [
        (LISTED[:100], -114.0),  # 114 of the 214 are left
        (LISTED, -14.0),  # only the unlisted ones are left, and they still cost money
    ],
)
def test_cost_is_rescaled_over_every_resource_found(accepted, expected):
    # -214.0 is the cost of all 214, so dividing by the 200 listed would take off too much.
    (f,) = apply([_capped(impact=-214.0)], _accept(accepted), rescale_impact=True)[0]
    assert f.recommendation.estimated_impact_usd_monthly == expected
    assert (f.metadata or {})["suppression"]["original_impact_usd_monthly"] == -214.0


def test_cost_with_no_recorded_total_is_rescaled_over_the_listed_resources():
    f = _finding(Resource(type="aws:test:thing", ids=["a", "b", "c", "d"]), impact=-100.0)
    (out,) = apply([f], _accept(["a"]), rescale_impact=True)[0]
    assert out.recommendation.estimated_impact_usd_monthly == -75.0
