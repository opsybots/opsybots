# SPDX-License-Identifier: Apache-2.0
import boto3

from threat_scanner import runner
from threat_scanner.agent import AgentReview, FindingReview
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

_LLM_METRICS = {
    "input_tokens": 10,
    "output_tokens": 5,
    "model_cost_usd": 0.001,
    "duration_seconds": 0.01,
    "model_id": "us.anthropic.claude-sonnet-4-6",
    "inference_region": "us-east-1",
    "candidate_count": 1,
    "reviewed_count": 1,
}


def _fake_finding() -> Finding:
    return Finding(
        finding_id="threat-fake-1",
        severity="medium",
        title="Unusual API activity from a known-malicious IP",
        description="x",
        resource=Resource(type="aws:ec2:instance", ids=["i-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw=["i-1"]),
        recommendation=Recommendation(
            summary="isolate the instance",
            confidence="high",
            action_type="manual_review",
        ),
        tags=["guardduty"],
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
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="threats", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity="medium",
                recommendation_summary="Isolate the affected EC2 instance immediately.",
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
    # _run_one tags candidates with domain:<domain> before the LLM step, so the review's own
    # tag list (which apply_review's output wins with) must be checked by membership, not
    # equality: it need not carry every tag a candidate started with.
    assert "not-normalized-tag" in run.findings[0].tags
    assert (
        run.findings[0].recommendation.summary == "Isolate the affected EC2 instance immediately."
    )


def test_clean_review_records_an_empty_dict_not_none(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="threats", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Isolate the affected EC2 instance immediately.",
                tags=["guardduty"],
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
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="threats", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Contain the credential exfiltration now — it is the top threat.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Isolate the affected EC2 instance immediately.",
                tags=["guardduty"],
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


def test_candidate_domain_tag_survives_even_when_the_review_omits_it(monkeypatch):
    # This is the property that was broken fleet-wide: six runners write domain:<x> as
    # structured data and one of them (commitment-scanner) reads it back to compute dollar
    # totals, so a model-authored tag list that drops it must not be allowed to win.
    finding = _fake_finding()
    monkeypatch.setattr(
        runner,
        "_build_plan",
        lambda *a, **k: [runner.PlannedScan(name="fake", domain="threats", fn=lambda: [finding])],
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Isolate the affected EC2 instance immediately.",
                tags=["guardduty"],  # deliberately omits domain:threats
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

    assert "domain:threats" in run.findings[0].tags
