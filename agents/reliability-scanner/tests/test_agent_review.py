# SPDX-License-Identifier: Apache-2.0
from reliability_scanner.agent import AgentReview, FindingReview
from reliability_scanner.scanners._common import _candidate
from opsybots_agents.output_contract import apply_review


def _c(fid, sev="medium"):
    return _candidate(
        finding_id=fid,
        severity_str=sev,
        title="t",
        description="d",
        resource_type="aws:rds:db",
        resource_ids=["db-1"],
        region="us-east-1",
        evidence_query="q",
        evidence_raw=[],
        rec_summary="draft rec",
    )


def test_apply_review_bumps_and_rewrites():
    candidates = [_c("rel-a")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="rel-a",
                severity="critical",
                recommendation_summary="enable backups now",
                tags=["backups"],
                rationale="prod db",
            )
        ],
    )
    out = apply_review("reliability-scanner", candidates, review).findings
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].recommendation.summary == "enable backups now"
    assert out[0].tags == ["backups"]


def test_apply_review_cannot_remove_a_finding():
    candidates = [_c("rel-a"), _c("rel-b")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="rel-a",
                severity="low",
                recommendation_summary="x",
                tags=[],
                rationale="dev",
            ),
            FindingReview(
                finding_id="rel-b",
                severity="medium",
                recommendation_summary="y",
                tags=[],
                rationale="keep",
            ),
        ],
    )
    out = apply_review("reliability-scanner", candidates, review).findings
    # #479: the model's `drop` verdict was REMOVED, not bounded. It was the one action no
    # code bounded and the exact lever a prompt injection would pull, and it was measurably
    # unused (0 drops across 3,922 reviewed findings in two accounts). A stray drop=True is
    # now inert: `drop` is not a field on FindingReview, so pydantic ignores it and
    # apply_review never reads it. False positives belong in suppressions.
    assert [f.finding_id for f in out] == ["rel-a", "rel-b"]


def test_apply_review_passthrough_when_unreviewed():
    candidates = [_c("rel-a")]
    review = AgentReview(narrative="n", overall_rationale="r", finding_reviews=[])
    out = apply_review("reliability-scanner", candidates, review).findings
    assert out == candidates
