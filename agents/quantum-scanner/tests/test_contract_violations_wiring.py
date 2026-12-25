# SPDX-License-Identifier: Apache-2.0
from tests.fakes import FakeSession
from quantum_scanner import runner
from quantum_scanner.agent import AgentReview, FindingReview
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
        finding_id="qr-fake-1",
        severity="low",
        title="classical key exchange",
        description="x",
        resource=Resource(type="aws:elbv2:loadbalancer", ids=["fn-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw=["fn-1"]),
        recommendation=Recommendation(
            summary="move it",
            confidence="high",
            action_type="manual_review",
        ),
        tags=["post-quantum"],
        metadata={},
    )


def test_use_llm_false_leaves_contract_violations_none(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    result = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=False,
        session=FakeSession(),
    )
    run = result.run

    assert run.contract_violations is None


def test_llm_failure_leaves_contract_violations_none_and_run_not_success(monkeypatch):
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)

    result = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=FakeSession(),
    )
    run = result.run

    assert run.contract_violations is None
    assert run.run_status != "success"


def test_successful_review_with_a_rule_violation_records_it_in_the_dict(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [
            runner.PlannedScan(name="fake", domain="key-exchange", fn=lambda: [finding])
        ],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity="low",
                recommendation_summary="Move the listener to a post-quantum policy.",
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

    result = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=FakeSession(),
    )
    run = result.run

    assert run.contract_violations == {"tag-not-normalized": 1}
    assert "not-normalized-tag" in run.findings[0].tags
    assert run.findings[0].recommendation.summary == "Move the listener to a post-quantum policy."


def test_clean_review_records_an_empty_dict_not_none(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [
            runner.PlannedScan(name="fake", domain="key-exchange", fn=lambda: [finding])
        ],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Move the listener to a post-quantum policy.",
                tags=["post-quantum"],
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

    result = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=FakeSession(),
    )
    run = result.run

    assert run.contract_violations == {}


def test_narrative_em_dash_is_repaired_before_reaching_the_headline(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [
            runner.PlannedScan(name="fake", domain="key-exchange", fn=lambda: [finding])
        ],
    )

    review = AgentReview(
        narrative="This run has clear wins \u2014 act on them now.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Move the listener to a post-quantum policy.",
                tags=["post-quantum"],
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

    result = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=True,
        session=FakeSession(),
    )
    run = result.run

    assert "narrative-em-dash" in run.contract_violations
    assert run.summary.headline.count("\u2014") == 1
