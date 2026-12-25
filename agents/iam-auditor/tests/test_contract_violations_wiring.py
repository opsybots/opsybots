# SPDX-License-Identifier: Apache-2.0
import boto3

from iam_auditor import runner
from iam_auditor.agent import AgentReview, FindingReview
from opsybots_agents.scanning import PlannedScan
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
        finding_id="iam-fake-1",
        severity="medium",
        title="cross-account trust missing ExternalId",
        description="x",
        resource=Resource(type="aws:iam:role", ids=["role-1"], region="us-east-1"),
        evidence=Evidence(query="q", raw=["role-1"]),
        recommendation=Recommendation(
            summary="add an ExternalId condition",
            confidence="high",
            action_type="manual_review",
        ),
        tags=["iam", "trust"],
    )


def _fake_context():
    # run_account calls scanners.build_context(...) BEFORE _build_plan, and that paginates
    # get_account_authorization_details against real AWS. Monkeypatching _build_plan alone
    # is not enough; build_context must be stubbed too, or these tests reach out to AWS.
    return runner.scanners.IamContext(account_id="111122223333")


def test_use_llm_false_leaves_contract_violations_none(monkeypatch):
    monkeypatch.setattr(runner.scanners, "build_context", lambda *a, **k: _fake_context())
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [])

    run, _results = runner.run_account(
        "111122223333",
        use_llm=False,
        session=boto3.Session(region_name="us-east-1"),
    )

    assert run.contract_violations is None


def test_llm_failure_leaves_contract_violations_none_and_run_not_success(monkeypatch):
    monkeypatch.setattr(runner.scanners, "build_context", lambda *a, **k: _fake_context())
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
    # The llm_review error is appended to errors but never to results, so
    # len(errors) == len(results) is false whenever the plan is empty, and every agent lands on
    # "partial" here. Only "not success" is asserted to match the six sibling agents.
    assert run.run_status != "success"


def test_successful_review_with_a_rule_violation_records_it_in_the_dict(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(runner.scanners, "build_context", lambda *a, **k: _fake_context())
    monkeypatch.setattr(
        runner, "_build_plan", lambda *a, **k: [PlannedScan("fake", None, lambda: [finding])]
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity="medium",
                recommendation_summary="Add an ExternalId condition to the trust policy.",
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
        run.findings[0].recommendation.summary == "Add an ExternalId condition to the trust policy."
    )


def test_clean_review_records_an_empty_dict_not_none(monkeypatch):
    finding = _fake_finding()
    monkeypatch.setattr(runner.scanners, "build_context", lambda *a, **k: _fake_context())
    monkeypatch.setattr(
        runner, "_build_plan", lambda *a, **k: [PlannedScan("fake", None, lambda: [finding])]
    )

    review = AgentReview(
        narrative="Clean narrative for this run.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Add an ExternalId condition to the trust policy.",
                tags=["iam", "trust"],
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
    monkeypatch.setattr(runner.scanners, "build_context", lambda *a, **k: _fake_context())
    monkeypatch.setattr(
        runner, "_build_plan", lambda *a, **k: [PlannedScan("fake", None, lambda: [finding])]
    )

    review = AgentReview(
        narrative="This run has clear wins — act on them now.",
        overall_rationale="Nothing unusual here.",
        finding_reviews=[
            FindingReview(
                finding_id=finding.finding_id,
                severity=finding.severity,
                recommendation_summary="Add an ExternalId condition to the trust policy.",
                tags=["iam", "trust"],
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
