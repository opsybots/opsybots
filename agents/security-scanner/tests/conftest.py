# SPDX-License-Identifier: Apache-2.0
import os

import pytest


@pytest.fixture(autouse=True)
def _inference_env(monkeypatch):
    # The golden set (OPSYBOTS_GOLDEN=1) is an opt-in run against real Bedrock whose entire
    # purpose is comparing the tier and region an operator chooses, so it must see the real
    # environment. Without this escape hatch the delenv below silently swallowed
    # `MODEL_TIER=economy make golden`, which then measured the BALANCED tier and would have
    # reported a false pass on the gate that decides whether the economy tier ships at all.
    if os.environ.get("OPSYBOTS_GOLDEN") == "1":
        return
    # Otherwise pinned, NOT `os.environ.get("AWS_REGION", ...)`. Honouring the developer's ambient
    # region defeats the fixture: test_inference_wiring.py asserts the `eu.` profile, so an
    # exported AWS_REGION=us-east-1 failed the suite and AWS_REGION=ap-south-1 raised
    # UnsupportedRegionError.
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.delenv("MODEL_TIER", raising=False)


@pytest.fixture
def both_paths():
    """(fallback grade, reviewed grade) of one candidate, the review answering its own draft.

    With no review (`[LLM_FALLBACK]`, `--no-llm`), `bump_candidates` raises the scanner's DRAFT by
    the finding's signals; with one, the contract raises the model's BASE by the same signals. A
    scanner that drafts the rubric's base therefore shows the same grade on both paths, and these
    are the two real paths, not a copy of their arithmetic.
    """
    from dataclasses import dataclass, field

    from opsybots_agents.output_contract import apply_review, bump_candidates

    from security_scanner import AGENT_ID

    @dataclass
    class _Verdict:
        finding_id: str
        severity: str
        recommendation_summary: str = "Review the finding."
        tags: list[str] = field(default_factory=list)

    @dataclass
    class _Review:
        finding_reviews: list[_Verdict]
        narrative: str = "Data exposure is the main gap."

    def grade(candidate):
        fallback = bump_candidates(AGENT_ID, [candidate])[0].severity
        verdict = _Verdict(finding_id=candidate.finding_id, severity=candidate.severity)
        outcome = apply_review(AGENT_ID, [candidate], _Review([verdict]))
        return fallback, outcome.findings[0].severity

    return grade
