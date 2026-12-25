# SPDX-License-Identifier: Apache-2.0
from botocore.exceptions import ClientError

from threat_scanner import agent as agent_module
from threat_scanner.runner import run_region


class _FakeSH:
    def describe_hub(self):
        raise ClientError({"Error": {"Code": "InvalidAccessException"}}, "DescribeHub")


class _FakeInspector:
    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": "DISABLED"}}]}


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeGD:
    def get_paginator(self, name):
        assert name == "list_detectors"
        return _FakePaginator([{"DetectorIds": []}])


class _FakeSession:
    def client(self, name, region_name=None):
        return {
            "guardduty": _FakeGD(),
            "inspector2": _FakeInspector(),
            "securityhub": _FakeSH(),
        }[name]


def test_run_region_no_llm_yields_the_two_disabled_nudges():
    run, results = run_region("111122223333", "us-east-1", use_llm=False, session=_FakeSession())
    assert run.run_status == "success"
    ids = {f.finding_id for f in run.findings}
    assert "threat-inspector-disabled-us-east-1" in ids
    assert "threat-securityhub-disabled-us-east-1" in ids
    assert run.metrics.tokens_input == 0
    # The provenance triple, verified BEHAVIOURALLY. check_agents Check 15 greps runner.py for the
    # three llm_status literals, which proves only that the strings are present; these four tests
    # are the anchor that each one is actually reached and that model_id tells the truth beside it.
    assert run.metrics.llm_status == "disabled"
    assert run.metrics.model_id is None


class _DeniedAggregationInspector:
    """Inspector is on, but the role cannot read the aggregations the new lens needs."""

    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": "ENABLED"}}]}

    def list_finding_aggregations(self, **kwargs):
        raise ClientError({"Error": {"Code": "AccessDeniedException"}}, "ListFindingAggregations")


class _DeniedAggregationSession:
    def client(self, name, region_name=None):
        return {
            "guardduty": _FakeGD(),
            "inspector2": _DeniedAggregationInspector(),
            "securityhub": _FakeSH(),
        }[name]


def test_a_denied_aggregation_read_degrades_the_region_visibly():
    # The lens must not report "no vulnerabilities" when it could not read them. The denial is
    # now a refusal, so the check reads "not verified" (error / AccessDenied, with the refused
    # operation recorded) rather than a pass.
    run, results = run_region(
        "111122223333", "us-east-1", use_llm=False, session=_DeniedAggregationSession()
    )
    [check] = [c for c in run.checks if c.name == "inspector_vulnerabilities"]
    assert (check.status, check.error_kind) == ("error", "AccessDenied")
    assert check.unread == {"ListFindingAggregations": 1}
    # The refusal also makes the whole run partial and says so in the run error.
    assert run.run_status == "partial"
    assert (
        run.run_error == "inspector_vulnerabilities: refused ListFindingAggregations on 1 resource"
    )
    # The other lenses still emit; one failing lens does not cost the whole region.
    assert "threat-securityhub-disabled-us-east-1" in {f.finding_id for f in run.findings}


class _CappedInspector:
    """Inspector ENABLED with enough vulnerable repositories to exceed the LLM review cap."""

    def __init__(self, repo_count):
        self._repo_count = repo_count

    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": "ENABLED"}}]}

    def list_finding_aggregations(self, **kwargs):
        if kwargs["aggregationType"] == "REPOSITORY":
            return {
                "responses": [
                    {
                        "repositoryAggregation": {
                            "repository": f"repo-{i}",
                            "affectedImages": 1,
                            "severityCounts": {"all": 1, "critical": 1, "high": 0, "medium": 0},
                        }
                    }
                    for i in range(self._repo_count)
                ]
            }
        if kwargs["aggregationType"] == "ACCOUNT":
            return {
                "responses": [
                    {
                        "accountAggregation": {
                            "severityCounts": {
                                "all": self._repo_count,
                                "critical": self._repo_count,
                                "high": 0,
                                "medium": 0,
                            }
                        }
                    }
                ]
            }
        return {"responses": []}


class _CappedSession:
    def __init__(self, repo_count):
        self._repo_count = repo_count

    def client(self, name, region_name=None):
        return {
            "guardduty": _FakeGD(),
            "inspector2": _CappedInspector(self._repo_count),
            "securityhub": _FakeSH(),
        }[name]


class _StubReview:
    narrative = "n"
    overall_rationale = "r"
    finding_reviews: list = []


def _stub_llm(monkeypatch, candidate_count, reviewed_count):
    def fake_review(candidates, scope):
        return _StubReview(), {
            "input_tokens": 0,
            "output_tokens": 0,
            "model_cost_usd": 0.0,
            "duration_seconds": 0.0,
            "model_id": "us.anthropic.claude-sonnet-4-6",
            "inference_region": "us-east-1",
            "candidate_count": candidate_count,
            "reviewed_count": reviewed_count,
        }

    monkeypatch.setattr(agent_module, "review_findings_with_llm", fake_review)


def test_a_bound_llm_review_cap_is_disclosed_as_a_finding(monkeypatch):
    # The cap binds silently: everything past it ships with raw detector severity and no
    # contextual triage. A live us-east-1 run produced 50 candidates
    # against a cap of 40, so 10 findings went ungraded with nothing anywhere saying so.
    _stub_llm(monkeypatch, candidate_count=50, reviewed_count=40)
    run, _ = run_region("111122223333", "us-east-1", session=_CappedSession(3))
    notice = [f for f in run.findings if f.finding_id == "threat-llm-review-cap-us-east-1"]
    assert len(notice) == 1
    assert notice[0].recommendation.action_type == "informational"
    assert notice[0].evidence.raw == {"candidates": 50, "reviewed": 40, "ungraded": 10}
    assert "10" in notice[0].title
    # A reviewed run records the model that graded it. The stub reports us-east-1, which is the
    # region this test passes, not the eu-west-1 the conftest fixture pins for module import.
    assert run.metrics.llm_status == "reviewed"
    assert run.metrics.model_id == "us.anthropic.claude-sonnet-4-6"


def test_no_cap_notice_when_every_candidate_was_reviewed(monkeypatch):
    _stub_llm(monkeypatch, candidate_count=12, reviewed_count=12)
    run, _ = run_region("111122223333", "us-east-1", session=_CappedSession(3))
    assert not [f for f in run.findings if "llm-review" in f.tags]


def test_no_cap_notice_when_the_llm_step_is_skipped():
    run, _ = run_region("111122223333", "us-east-1", use_llm=False, session=_CappedSession(3))
    assert not [f for f in run.findings if "llm-review" in f.tags]


def test_missing_cap_metrics_cost_the_disclosure_not_the_review(monkeypatch):
    # The two counts drive an advisory disclosure only. Indexing them would raise into the
    # LLM_FALLBACK branch and throw away a review that actually succeeded, trading a missing
    # notice for a whole region of untriaged findings.
    def fake_review(candidates, scope):
        return _StubReview(), {
            "input_tokens": 7,
            "output_tokens": 3,
            "model_cost_usd": 0.001,
            "duration_seconds": 0.0,
            "model_id": "us.anthropic.claude-sonnet-4-6",
            "inference_region": "us-east-1",
        }

    monkeypatch.setattr(agent_module, "review_findings_with_llm", fake_review)
    run, _ = run_region("111122223333", "us-east-1", session=_CappedSession(3))
    assert run.run_status == "success"
    assert "LLM_FALLBACK" not in (run.summary.headline or "")
    assert run.metrics.tokens_input == 7
    assert not [f for f in run.findings if "llm-review" in f.tags]
    # A missing advisory key costs the disclosure, never the provenance of a review that ran.
    assert run.metrics.llm_status == "reviewed"
    assert run.metrics.model_id == "us.anthropic.claude-sonnet-4-6"


class _SignalledInspector:
    """Inspector is on and reports one production EC2 instance carrying criticals."""

    def batch_get_account_status(self):
        return {"accounts": [{"state": {"status": "ENABLED"}}]}

    def list_finding_aggregations(self, **kwargs):
        counts = {"all": 9, "critical": 9, "high": 0, "medium": 0}
        rows = {
            "AWS_EC2_INSTANCE": [
                {
                    "instanceId": "i-abc",
                    "ami": "ami-1",
                    "instanceTags": {"Environment": "production"},
                    "severityCounts": counts,
                }
            ],
            "ACCOUNT": [{"severityCounts": counts}],
        }.get(kwargs["aggregationType"], [])
        key = {
            "REPOSITORY": "repositoryAggregation",
            "AWS_EC2_INSTANCE": "awsEc2InstanceAggregation",
            "AWS_LAMBDA_FUNCTION": "awsLambdaFunctionAggregation",
            "LAMBDA_LAYER": "lambdaLayerAggregation",
            "ACCOUNT": "accountAggregation",
        }[kwargs["aggregationType"]]
        return {"responses": [{key: r} for r in rows]}


class _SignalledSession:
    def client(self, name, region_name=None):
        return {
            "guardduty": _FakeGD(),
            "inspector2": _SignalledInspector(),
            "securityhub": _FakeSH(),
        }[name]


def test_no_llm_path_applies_the_signal_arithmetic():
    """`--no-llm` ships `findings = candidates`, so once the prod/PHI arithmetic moved out of the
    prompt and into output_contract, this path under-grades every signalled finding by a band
    unless the runner calls bump_candidates."""
    run, _ = run_region("111122223333", "us-east-1", use_llm=False, session=_SignalledSession())
    ec2 = [f for f in run.findings if f.finding_id.startswith("threat-vuln-ec2")]
    assert len(ec2) == 1
    assert ec2[0].metadata["prod_signal"] is True
    assert ec2[0].severity == "critical"  # high draft + one signal


def test_llm_fallback_path_applies_the_signal_arithmetic(monkeypatch):
    """The other path that ships `findings = candidates`: Bedrock raises, so the runner falls
    back to bump_candidates. A fallback run looks exactly like a normal one from the outside, so
    only a test that forces the failure can surface an under-graded finding."""

    def _raise(candidates, scope):
        raise RuntimeError("boom")

    monkeypatch.setattr(agent_module, "review_findings_with_llm", _raise)
    run, _ = run_region("111122223333", "us-east-1", use_llm=True, session=_SignalledSession())
    ec2 = [f for f in run.findings if f.finding_id.startswith("threat-vuln-ec2")]
    assert len(ec2) == 1
    assert ec2[0].metadata["prod_signal"] is True
    assert ec2[0].severity == "critical"  # high draft + one signal
    assert "LLM_FALLBACK" in (run.summary.headline or "")
    # A fallback run must not claim a model reviewed it. `fallback` with a model_id would read as
    # graded output on the dashboard, which is the one thing a fallback is not.
    assert run.metrics.llm_status == "fallback"
    assert run.metrics.model_id is None
