# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Scope

from threat_scanner import agent as agent_module
from threat_scanner.agent import (
    AgentReview,
    _LLM_REVIEW_CAP,
    _top_by_severity,
    review_findings_with_llm,
)


def _finding(fid: str, severity: str) -> Finding:
    return Finding(
        finding_id=fid,
        severity=severity,
        title="t",
        description="d",
        resource=Resource(type="aws:x:y", ids=["a"], region="us-east-1"),
        evidence=Evidence(query="q", raw={}),
        recommendation=Recommendation(
            summary="s",
            estimated_impact_usd_monthly=None,
            confidence="high",
            action_type="manual_review",
        ),
        tags=[],
    )


def test_returns_all_when_under_cap():
    findings = [_finding(f"f{i}", "low") for i in range(5)]
    assert _top_by_severity(findings, 60) == findings


def test_caps_to_top_n_and_keeps_the_most_severe():
    crits = [_finding(f"c{i}", "critical") for i in range(3)]
    lows = [_finding(f"l{i}", "low") for i in range(100)]
    out = _top_by_severity(crits + lows, 60)
    assert len(out) == 60
    # every critical survives the cap (they are the most severe)
    assert {f.finding_id for f in crits} <= {f.finding_id for f in out}
    # the most severe come first
    assert out[0].severity == "critical"


def test_cap_constant_is_sane():
    assert 20 <= _LLM_REVIEW_CAP <= 120


class _FakeMetrics:
    def __init__(self):
        self.accumulated_usage = {"inputTokens": 1, "outputTokens": 1}
        self.cycle_durations = [0.01]


class _FakeAgentResult:
    def __init__(self, review: AgentReview):
        self.structured_output = review
        self.metrics = _FakeMetrics()


class _FakeAgent:
    """Stands in for strands.Agent so review_findings_with_llm makes no Bedrock call."""

    def __init__(self, *args, **kwargs):
        pass

    def __call__(self, prompt, structured_output_model=None):
        return _FakeAgentResult(
            AgentReview(narrative="n", overall_rationale="r", finding_reviews=[])
        )


def _review_with_fake_model(monkeypatch, candidates):
    monkeypatch.setattr(agent_module, "Agent", _FakeAgent)
    scope = Scope(aws_account_id="1", aws_region="us-east-1", environment="prod")
    return review_findings_with_llm(candidates, scope)


def test_metrics_record_how_many_were_reviewed(monkeypatch):
    candidates = [_finding(f"f{i}", "critical") for i in range(45)]
    _, metrics = _review_with_fake_model(monkeypatch, candidates)
    assert metrics["candidate_count"] == 45
    assert metrics["reviewed_count"] == 40


def test_metrics_record_full_coverage_when_under_the_cap(monkeypatch):
    candidates = [_finding(f"f{i}", "high") for i in range(12)]
    _, metrics = _review_with_fake_model(monkeypatch, candidates)
    assert metrics["candidate_count"] == 12
    assert metrics["reviewed_count"] == 12
