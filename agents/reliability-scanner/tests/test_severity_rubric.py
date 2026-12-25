# SPDX-License-Identifier: Apache-2.0
"""End-to-end checks that the rubric table actually reaches the findings (#319).

`shared/opsybots_agents/tests/test_rubric.py` covers the Rubric type itself. What it cannot
cover is whether a SCANNER hands it the right number, and that is the half that failed before:
every draft here was a string literal, so the count of affected resources reached the customer
only in the title. A scanner that passed a constant, or the wrong list's length, would leave the
shared tests green and reintroduce exactly that.
"""

from reliability_scanner import severity as rubrics
from reliability_scanner.scanners import (
    scan_cfn_termination_protection,
    scan_s3_versioning,
)

from test_backups import _FakeS3
from test_deletion_protection import _FakeCFN


def _buckets(n: int) -> _FakeS3:
    names = [f"b{i}" for i in range(n)]
    return _FakeS3(names, {name: None for name in names})


def test_one_unversioned_bucket_is_the_base_severity():
    findings = scan_s3_versioning(_buckets(1))
    assert len(findings) == 1
    assert findings[0].severity == rubrics.S3_VERSIONING_DISABLED.base == "low"


def test_a_widespread_count_escalates_the_draft():
    # The behaviour #319 is about. An account with no versioning convention at all is a
    # different finding from one bucket somebody forgot, and before this the two were identical.
    n = rubrics.S3_VERSIONING_DISABLED.widespread
    findings = scan_s3_versioning(_buckets(n))
    assert len(findings) == 1 and findings[0].severity == "medium"


def test_the_escalation_boundary_is_the_declared_count():
    # Pins the scanner to the TABLE's threshold rather than to a number that happens to match
    # today, so retuning `widespread` moves this test with it instead of breaking it.
    n = rubrics.S3_VERSIONING_DISABLED.widespread
    assert scan_s3_versioning(_buckets(n - 1))[0].severity == "low"
    assert scan_s3_versioning(_buckets(n))[0].severity == "medium"


def test_every_finding_carries_its_checks_ceiling():
    findings = scan_s3_versioning(_buckets(1))
    assert findings[0].metadata["severity_ceiling"] == rubrics.S3_VERSIONING_DISABLED.ceiling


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
