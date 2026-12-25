# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource


def _finding(fid, sev="medium"):
    return Finding(
        finding_id=fid,
        severity=sev,
        title="t",
        description="d",
        resource=Resource(type="aws:rds:db", ids=["db"], region="us-east-1"),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(
            summary="old",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
        metadata={"prod_signal": True},
    )


def test_apply_review_merges_by_finding_id():
    from opsybots_agents.output_contract import apply_review
    from performance_scanner.agent import AgentReview, FindingReview

    cands = [_finding("perf-rds-cpu-saturation-us-east-1")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="perf-rds-cpu-saturation-us-east-1",
                severity="high",
                recommendation_summary="new rec",
                tags=["rds", "saturation"],
                rationale="prod bump",
            )
        ],
    )
    out = apply_review("performance-scanner", cands, review).findings
    assert len(out) == 1
    assert out[0].severity == "high"
    assert out[0].recommendation.summary == "new rec"
    assert out[0].recommendation.estimated_impact_usd_monthly is None


def test_apply_review_cannot_remove_a_finding():
    from opsybots_agents.output_contract import apply_review
    from performance_scanner.agent import AgentReview, FindingReview

    cands = [_finding("perf-apigw-no-caching-us-east-1", sev="low")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="perf-apigw-no-caching-us-east-1",
                severity="low",
                recommendation_summary="x",
                tags=[],
                rationale="dev",
            )
        ],
    )
    # #479: the model's `drop` verdict was REMOVED, not bounded. It was the one action no
    # code bounded and the exact lever a prompt injection would pull, and it was measurably
    # unused (0 drops across 3,922 reviewed findings in two accounts). A stray drop=True is
    # now inert: `drop` is not a field on FindingReview, so pydantic ignores it and
    # apply_review never reads it. False positives belong in suppressions.
    kept = apply_review("performance-scanner", cands, review).findings
    assert [f.finding_id for f in kept] == ["perf-apigw-no-caching-us-east-1"]


def test_review_empty_candidates_short_circuits():
    from performance_scanner.agent import review_findings_with_llm
    from opsybots_agents.schema import Scope

    review, metrics = review_findings_with_llm(
        [], Scope(aws_account_id="1", aws_region="us-east-1", environment="prod")
    )
    assert review.finding_reviews == []
    assert metrics["input_tokens"] == 0 and metrics["model_cost_usd"] == 0.0
