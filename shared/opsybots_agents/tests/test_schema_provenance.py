# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.schema import RunMetrics


def test_provenance_defaults_to_unknown_not_to_a_guess():
    """Runs written before this change carry no provenance. Absent must stay absent."""
    m = RunMetrics(tokens_input=0, tokens_output=0, model_cost_usd=0.0, duration_seconds=1.0)
    assert m.model_id is None
    assert m.inference_region is None
    assert m.llm_status is None


def test_provenance_round_trips():
    m = RunMetrics(
        tokens_input=10,
        tokens_output=20,
        model_cost_usd=0.001,
        duration_seconds=1.0,
        model_id="anthropic.claude-sonnet-4-6",
        inference_region="eu-west-1",
        llm_status="reviewed",
    )
    again = RunMetrics.model_validate(m.model_dump(mode="json"))
    assert again.model_id == "anthropic.claude-sonnet-4-6"
    assert again.inference_region == "eu-west-1"
    assert again.llm_status == "reviewed"


def test_llm_status_rejects_an_unlisted_value():
    import pytest

    with pytest.raises(Exception):
        RunMetrics(
            tokens_input=0,
            tokens_output=0,
            model_cost_usd=0.0,
            duration_seconds=1.0,
            llm_status="partly",
        )


def test_a_pre_change_run_payload_still_validates():
    """Backward compatibility: the dashboard reads years of existing runs."""
    old = {
        "tokens_input": 5,
        "tokens_output": 6,
        "model_cost_usd": 0.002,
        "duration_seconds": 3.5,
    }
    m = RunMetrics.model_validate(old)
    assert m.llm_status is None
