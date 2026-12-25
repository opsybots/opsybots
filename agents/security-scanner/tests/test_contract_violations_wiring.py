# SPDX-License-Identifier: Apache-2.0
import boto3

from security_scanner import runner
from security_scanner.agent import AgentReview, FindingReview
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

_LLM_METRICS = {
    "input_tokens": 10,
    "output_tokens": 5,
    "model_cost_usd": 0.001,
    "duration_seconds": 0.01,
    "model_id": "us.anthropic.claude-sonnet-4-6",
    "inference_region": "us-east-1",
}


def _fake_finding() -> Finding:
    return Finding(
        finding_id="sec-fake-1",
        severity="medium",
        title="VPC missing flow logs",
        description="x",
        resource=Resource(type="aws:ec2:vpc", ids=["vpc-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw=["vpc-1"]),
        recommendation=Recommendation(
            summary="enable flow logs",
            confidence="high",
            action_type="manual_review",
        ),
        tags=["network"],
    )


def test_use_llm_false_leaves_contract_violations_none(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations is None


def test_llm_failure_leaves_contract_violations_none_and_run_not_success(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)

    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations is None
    assert run.run_status != "success"


def test_successful_review_with_a_rule_violation_records_it_in_the_dict(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="network", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity="medium",
                recommendation_summary="Enable VPC flow logs in the production region.",
                tags=["Not Normalized Tag"],
                rationale="matches draft severity",
                drop=False,
            )
        ],
    )

    monkeypatch.setattr(
        runner.agent_module,
        "review_findings_with_llm",
        lambda candidates, scope: (review, _LLM_METRICS),
    )

    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations == {"tag-not-normalized": 1}
    # run_scan tags candidates with domain:<domain> before the LLM step, so the review's own
    # tag list (which apply_review's output wins with) must be checked by membership, not
    # equality: it need not carry every tag a candidate started with.
    assert "not-normalized-tag" in run.findings[0].tags
    assert (
        run.findings[0].recommendation.summary == "Enable VPC flow logs in the production region."
    )


def test_clean_review_records_an_empty_dict_not_none(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="network", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Enable VPC flow logs in the production region.",
                tags=["network"],
                rationale="matches draft severity",
                drop=False,
            )
        ],
    )

    monkeypatch.setattr(
        runner.agent_module,
        "review_findings_with_llm",
        lambda candidates, scope: (review, _LLM_METRICS),
    )

    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations == {}


def test_narrative_em_dash_is_repaired_before_reaching_the_headline(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="network", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="This run has clear wins — act on them now.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Enable VPC flow logs in the production region.",
                tags=["network"],
                rationale="matches draft severity",
                drop=False,
            )
        ],
    )

    monkeypatch.setattr(
        runner.agent_module,
        "review_findings_with_llm",
        lambda candidates, scope: (review, _LLM_METRICS),
    )

    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert "narrative-em-dash" in run.contract_violations
    assert run.summary.headline.count("—") == 1
