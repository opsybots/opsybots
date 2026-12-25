# SPDX-License-Identifier: Apache-2.0
import boto3

from commitment_scanner import runner
from commitment_scanner.agent import AgentReview, FindingReview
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
        finding_id="cs-fake-1",
        severity="low",
        title="under-covered steady-state compute spend",
        description="x",
        resource=Resource(type="aws:savingsplans:coverage", ids=["x"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="buy a savings plan",
            estimated_impact_usd_monthly=10.0,
            confidence="high",
            action_type="manual_review",
        ),
        tags=["savings-plan"],
    )


def test_use_llm_false_leaves_contract_violations_none(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    run, _results = runner.run_account(
        "111122223333",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations is None


def test_llm_failure_leaves_contract_violations_none_and_run_not_success(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)

    run, _results = runner.run_account(
        "111122223333",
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
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="coverage", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity="low",
                recommendation_summary="Commit the steady-state compute to a Savings Plan.",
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

    run, _results = runner.run_account(
        "111122223333",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations == {"tag-not-normalized": 1}
    assert "not-normalized-tag" in run.findings[0].tags
    assert (
        run.findings[0].recommendation.summary
        == "Commit the steady-state compute to a Savings Plan."
    )


def test_clean_review_records_an_empty_dict_not_none(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="coverage", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Commit the steady-state compute to a Savings Plan.",
                tags=["savings-plan"],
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

    run, _results = runner.run_account(
        "111122223333",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations == {}


def test_narrative_em_dash_is_repaired_before_reaching_the_headline(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="coverage", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="This run has clear wins — act on them now.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Commit the steady-state compute to a Savings Plan.",
                tags=["savings-plan"],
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

    run, _results = runner.run_account(
        "111122223333",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert "narrative-em-dash" in run.contract_violations
    assert run.summary.headline.count("—") == 1


def test_domain_tag_survives_review_and_reaches_the_headline_dollar_total(monkeypatch):
    # Regression guard for the tag-normalization bug (#250-adjacent): the runner tags every
    # candidate "domain:coverage" and _compose_headline sums estimated_impact_usd_monthly for
    # findings carrying that tag. If the review step lost the tag (either by mangling it via
    # normalize_tags or by simply not preserving it), the headline's identified-savings segment
    # silently drops to zero with no error anywhere.
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="coverage", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Commit the steady-state compute to a Savings Plan.",
                tags=["savings-plan"],  # deliberately omits domain:coverage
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

    run, _results = runner.run_account(
        "111122223333",
        use_llm=True,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert "domain:coverage" in run.findings[0].tags
    assert "identified savings" in run.summary.headline
    assert "$10" in run.summary.headline
