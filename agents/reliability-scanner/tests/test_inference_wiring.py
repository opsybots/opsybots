# SPDX-License-Identifier: Apache-2.0
"""The agent must not carry its own model id, region or prices (#duplication)."""

import inspect

from reliability_scanner import agent as agent_module


def test_agent_module_defines_no_local_model_or_price_constants():
    src = inspect.getsource(agent_module)
    for banned in (
        "BEDROCK_MODEL_ID =",
        "BEDROCK_REGION =",
        "_BEDROCK_PRICE_INPUT_PER_MTOK",
        "_BEDROCK_PRICE_OUTPUT_PER_MTOK",
    ):
        assert banned not in src, f"{banned} must come from opsybots_agents.inference"


def test_empty_candidate_run_still_reports_provenance():
    from opsybots_agents.schema import Scope

    scope = Scope(aws_account_id="111122223333", aws_region="eu-west-1", environment="test")
    _review, metrics = agent_module.review_findings_with_llm([], scope)
    # eu-west-1 is in the `eu` geography, so the profile id must be eu-prefixed.
    assert metrics["model_id"] == "eu.anthropic.claude-sonnet-4-6"
    assert metrics["inference_region"]
    assert metrics["model_cost_usd"] == 0.0
