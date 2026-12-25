# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.output_contract import apply_review
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

from sunset_scanner.agent import AgentReview, FindingReview, review_findings_with_llm


def _finding(fid: str, sev: str = "high") -> Finding:
    return Finding(
        finding_id=fid,
        severity=sev,
        title="t",
        description="d",
        resource=Resource(type="aws:lambda:function", ids=["fn"], region="us-east-1"),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(
            summary="old", confidence="high", action_type="manual_review"
        ),
        tags=["lambda"],
        metadata={"forced": True, "days_until": -1},
    )


def test_apply_review_updates_severity_rec_tags():
    cands = [_finding("sun-a")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="sun-a",
                severity="critical",
                recommendation_summary="new",
                tags=["lambda", "runtime"],
                rationale="prod bump",
            )
        ],
    )
    out = apply_review("sunset-scanner", cands, review).findings
    assert len(out) == 1
    assert out[0].severity == "critical"
    assert out[0].recommendation.summary == "new"
    assert out[0].tags == ["lambda", "runtime"]


def test_apply_review_cannot_remove_a_finding():
    cands = [_finding("sun-a")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="sun-a",
                severity="low",
                recommendation_summary="x",
                tags=[],
                rationale="fp",
            )
        ],
    )
    # #479: the model's `drop` verdict was REMOVED, not bounded. It was the one action no
    # code bounded and the exact lever a prompt injection would pull, and it was measurably
    # unused (0 drops across 3,922 reviewed findings in two accounts). A stray drop=True is
    # now inert: `drop` is not a field on FindingReview, so pydantic ignores it and
    # apply_review never reads it. False positives belong in suppressions.
    assert len(apply_review("sunset-scanner", cands, review).findings) == 1


def test_apply_review_passes_through_unreviewed():
    cands = [_finding("sun-a"), _finding("sun-b")]
    review = AgentReview(narrative="n", overall_rationale="r", finding_reviews=[])
    out = apply_review("sunset-scanner", cands, review).findings
    assert {f.finding_id for f in out} == {"sun-a", "sun-b"}


def test_empty_candidates_short_circuits():
    from opsybots_agents.schema import Scope

    scope = Scope(aws_account_id="1", aws_region="us-east-1", environment="prod")
    review, metrics = review_findings_with_llm([], scope)
    assert review.finding_reviews == []
    assert metrics["input_tokens"] == 0 and metrics["model_cost_usd"] == 0.0
