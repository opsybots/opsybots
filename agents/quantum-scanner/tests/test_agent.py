# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.output_contract import apply_review
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

from quantum_scanner.agent import AgentReview, FindingReview, review_findings_with_llm


LISTENER = "arn:aws:elasticloadbalancing:us-east-1:111122223333:listener/app/a/1/2"


def _finding(fid: str, sev: str = "medium") -> Finding:
    return Finding(
        finding_id=fid,
        severity=sev,
        title="1 load balancer listener(s) negotiate a classical-only key exchange",
        description="d",
        resource=Resource(
            type="aws:elasticloadbalancingv2:listener", ids=[LISTENER], region="us-east-1"
        ),
        evidence=Evidence(query="q", raw=[]),
        recommendation=Recommendation(
            summary="old", confidence="high", action_type="manual_review"
        ),
        tags=["post-quantum", "tls"],
        metadata={"public": True},
    )


def test_apply_review_updates_severity_rec_tags():
    cands = [_finding("qr-a")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="qr-a",
                severity="high",
                recommendation_summary="new",
                tags=["post-quantum", "tls", "load-balancer"],
                rationale="internet-facing endpoint carrying regulated data",
            )
        ],
    )
    out = apply_review("quantum-scanner", cands, review).findings
    assert len(out) == 1
    assert out[0].severity == "high"
    assert out[0].recommendation.summary == "new"
    assert out[0].tags == ["post-quantum", "tls", "load-balancer"]


def test_apply_review_holds_the_model_to_one_level():
    cands = [_finding("qr-a", "low")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="qr-a",
                severity="critical",
                recommendation_summary="new",
                tags=["post-quantum"],
                rationale="r",
            )
        ],
    )
    assert apply_review("quantum-scanner", cands, review).findings[0].severity == "medium"


def test_apply_review_cannot_remove_a_finding():
    cands = [_finding("qr-a")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="qr-a",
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
    assert len(apply_review("quantum-scanner", cands, review).findings) == 1


def test_apply_review_passes_through_unreviewed():
    cands = [_finding("qr-a"), _finding("qr-b")]
    review = AgentReview(narrative="n", overall_rationale="r", finding_reviews=[])
    out = apply_review("quantum-scanner", cands, review).findings
    assert {f.finding_id for f in out} == {"qr-a", "qr-b"}


def test_empty_candidates_short_circuits_and_claims_nothing():
    from opsybots_agents.schema import Scope

    scope = Scope(aws_account_id="111122223333", aws_region="us-east-1", environment="prod")
    review, metrics = review_findings_with_llm([], scope)
    assert review.finding_reviews == []
    # The all-clear is the runner's to say, once it knows every check passed.
    assert review.narrative == ""
    assert metrics["input_tokens"] == 0 and metrics["model_cost_usd"] == 0.0
