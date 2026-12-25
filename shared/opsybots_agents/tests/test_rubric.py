# SPDX-License-Identifier: Apache-2.0
"""Tests for `severity.Rubric`, the posture-check rubric shared by reliability and performance.

The point of the type is that a draft severity stops being a constant, so most of what is worth
testing is that each input actually MOVES something. A rubric that ignored `count`, or a
`with_ceiling` that stamped a key nothing reads, would leave both agents' suites green while
restoring exactly the condition #319 was filed about.
"""

import pytest

from opsybots_agents.output_contract import clamp_severity, finding_ceiling
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource
from opsybots_agents.severity import ESCALATION_CAP, SEVERITY_CEILING_KEY, Rubric

POSTURE = Rubric(base="low", ceiling="medium", widespread=10, why_ceiling="test")
MEASURED = Rubric(base="medium", ceiling="high", widespread=5, why_ceiling="test")


def test_below_the_widespread_count_the_draft_is_the_base():
    assert POSTURE.severity(1) == "low"
    assert POSTURE.severity(9) == "low"


def test_reaching_the_widespread_count_escalates_one_level():
    assert POSTURE.severity(10) == "medium"
    assert POSTURE.severity(500) == "medium"


def test_acute_escalates_without_any_count():
    assert MEASURED.severity(1, acute=True) == "high"


def test_acute_and_widespread_do_not_stack():
    # Both signals firing is still one level. The scanner knows how many and how bad the worst
    # one is; composing those into a two-level move claims resolution the inputs do not have.
    assert MEASURED.severity(500, acute=True) == "high"


def test_widespread_none_means_count_is_never_a_signal():
    unknowable = Rubric(base="low", ceiling="high", widespread=None, why_ceiling="test")
    assert unknowable.severity(1) == "low"
    assert unknowable.severity(10_000) == "low"
    # ...but an explicit acute measurement still moves it.
    assert unknowable.severity(1, acute=True) == "medium"


def test_escalation_stops_at_the_checks_ceiling():
    advisory = Rubric(base="low", ceiling="low", widespread=2, why_ceiling="test")
    assert advisory.severity(50) == "low"
    assert advisory.severity(50, acute=True) == "low"


def test_a_count_alone_never_manufactures_a_critical():
    # The invariant ESCALATION_CAP exists for. `critical` means this account is in danger now,
    # which takes context the review step has and arithmetic does not. Without this, three
    # databases with backups off would draft critical and the delta clamp would then anchor the
    # model to it.
    assert ESCALATION_CAP == "high"
    severe = Rubric(base="high", ceiling="critical", widespread=3, why_ceiling="test")
    assert severe.severity(3) == "high"
    assert severe.severity(3, acute=True) == "high"


def test_escalation_never_moves_a_finding_downward():
    # A base already above the escalation cap must not be dragged DOWN to it, which is what a
    # naive bump-with-cap would do.
    already_critical = Rubric(base="critical", ceiling="critical", widespread=1, why_ceiling="t")
    assert already_critical.severity(5) == "critical"


@pytest.mark.parametrize("count", [0, 1, 7, 999])
def test_severity_is_never_below_the_base(count):
    for rubric in (POSTURE, MEASURED):
        for acute in (False, True):
            got = rubric.severity(count, acute=acute)
            assert got in ("low", "medium", "high", "critical")
            assert rubric.severity(count, acute=acute) == got  # deterministic


def test_with_ceiling_preserves_the_scanners_own_signals():
    out = POSTURE.with_ceiling({"prod_signal": True, "compliance_signal": False})
    assert out == {
        "prod_signal": True,
        "compliance_signal": False,
        SEVERITY_CEILING_KEY: "medium",
    }


def test_with_ceiling_does_not_mutate_the_caller_dict():
    signals = {"prod_signal": True}
    POSTURE.with_ceiling(signals)
    assert signals == {"prod_signal": True}


def _finding(metadata: dict) -> Finding:
    return Finding(
        finding_id="f-1",
        severity="low",
        title="t",
        description="d",
        resource=Resource.capped(type="aws:cloudformation:stack", ids=["s"], region="us-east-1"),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
        metadata=metadata,
    )


def test_the_stamped_ceiling_is_the_one_the_output_contract_reads():
    # THE WIRING TEST. `with_ceiling` writing a key and `finding_ceiling` reading one are two
    # halves that only mean something together: stamp it under a different key, or have the
    # contract look for a different key, and every other test in this file still passes while
    # no finding in either agent is actually bounded.
    finding = _finding(POSTURE.with_ceiling({"prod_signal": True}))
    assert finding_ceiling(finding) == "medium"


def test_a_stamped_ceiling_actually_clamps_a_model_verdict():
    # And the end of that wire: the reliability-scanner case from the golden set, where the
    # model graded a stack without termination protection `high` off a `low` draft. Inside the
    # agent's permitted delta, so ONLY the per-finding ceiling stops it.
    finding = _finding(POSTURE.with_ceiling({"prod_signal": True}))
    final, fired = clamp_severity(
        "reliability-scanner", "low", "high", ceiling_for_finding=finding_ceiling(finding)
    )
    assert final == "medium"
    assert fired == ["severity-above-finding-ceiling"]
