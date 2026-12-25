# SPDX-License-Identifier: Apache-2.0
"""End-to-end checks that the rubric table actually reaches the findings (#319).

`shared/opsybots_agents/tests/test_rubric.py` covers the Rubric type itself. What it cannot
cover is whether a SCANNER hands it the right number, and that is the half that failed before:
every draft here was a string literal, so the count of affected resources reached the customer
only in the title. A scanner that passed a constant, or the wrong list's length, would leave the
shared tests green and reintroduce exactly that.
"""

from reliability_scanner import severity as rubrics
from reliability_scanner.scanners import scan_cfn_termination_protection

from test_deletion_protection import _FakeCFN

RUBRIC = rubrics.CFN_NO_TERMINATION_PROTECTION


def _unprotected(n: int):
    names = [f"s{i}" for i in range(n)]
    cfn = _FakeCFN(
        [{"StackName": name, "StackStatus": "CREATE_COMPLETE"} for name in names],
        {name: False for name in names},
    )
    return scan_cfn_termination_protection("us-east-1", cfn)


def test_one_unprotected_stack_is_the_base_severity():
    findings = _unprotected(1)
    assert len(findings) == 1
    assert findings[0].severity == RUBRIC.base == "low"


def test_a_widespread_count_escalates_the_draft():
    # The behaviour #319 is about. An account that protects no stack at all is a different
    # finding from one stack somebody forgot, and before this the two were identical.
    findings = _unprotected(RUBRIC.widespread)
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_the_escalation_boundary_is_the_declared_count():
    # Pins the scanner to the TABLE's threshold rather than to a number that happens to match
    # today, so retuning `widespread` moves this test with it instead of breaking it.
    n = RUBRIC.widespread
    assert _unprotected(n - 1)[0].severity == "low"
    assert _unprotected(n)[0].severity == "medium"


def test_every_finding_carries_its_checks_ceiling():
    assert _unprotected(1)[0].metadata["severity_ceiling"] == RUBRIC.ceiling


def test_the_termination_protection_ceiling_is_the_golden_gap_fix():
    # The recorded golden gap: the model graded this `high` off a constant `low` draft, a full
    # +2 and inside reliability-scanner's permitted delta, so only a per-finding ceiling stops
    # it. Asserting the stamped value here is what connects that fix to this scanner.
    cfn = _FakeCFN([{"StackName": "s1", "StackStatus": "CREATE_COMPLETE"}], {"s1": False})
    findings = scan_cfn_termination_protection("us-east-1", cfn)
    assert len(findings) == 1
    assert findings[0].metadata["severity_ceiling"] == "medium"
    assert rubrics.CFN_NO_TERMINATION_PROTECTION.ceiling == "medium"


def test_guardrail_checks_are_capped_below_the_gaps_they_guard():
    # The scale argument the table exists to make readable: losing a database outright must
    # outrank the missing guardrail that would have prevented deleting it by hand.
    from opsybots_agents.severity import RANK

    for guardrail in (
        rubrics.CFN_NO_TERMINATION_PROTECTION,
        rubrics.ELB_NO_DELETION_PROTECTION,
        rubrics.DYNAMODB_NO_DELETION_PROTECTION,
    ):
        assert RANK[guardrail.ceiling] < RANK[rubrics.RDS_BACKUPS_DISABLED.ceiling]


def test_every_rubric_states_why_it_stops_where_it_does():
    # why_ceiling has no runtime reader, which is exactly why it needs a test: a new entry
    # copy-pasted with an empty or duplicated rationale is the shape this table decays into.
    tables = [v for v in vars(rubrics).values() if isinstance(v, rubrics.Rubric)]
    assert len(tables) >= 15
    for r in tables:
        assert len(r.why_ceiling) > 40, r
