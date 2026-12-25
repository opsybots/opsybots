# SPDX-License-Identifier: Apache-2.0
"""A run must say which model graded it, where, and whether the LLM actually ran."""

import inspect

from cost_watchdog import runner as runner_module


def test_runner_assigns_every_llm_status_branch():
    src = inspect.getsource(runner_module)
    for literal in (
        'llm_status = "reviewed"',
        'llm_status = "fallback"',
        'llm_status = "disabled"',
    ):
        assert literal in src, f"missing {literal}"


def test_runner_threads_provenance_into_run_metrics():
    src = inspect.getsource(runner_module)
    assert "model_id=model_id" in src
    assert "inference_region=inference_region" in src
    assert "llm_status=llm_status" in src


def test_access_denied_fallback_says_what_to_do():
    src = inspect.getsource(runner_module)
    assert "AccessDenied" in src, "the fallback must recognise an access denial specifically"
    assert "use-case form" in src, "and name the one-time step Anthropic models still need"
    assert "send one prompt" in src, "and the first call that makes the Marketplace subscription"
    assert "SCP" in src, "and the causes the message text cannot rule out"
    # The Region named must be where INFERENCE runs: the verification gate is per Region, and the
    # inference Region decides which destination Regions an SCP has to allow.
    assert "env_region" in src, "and name the inference region, not the scan region"


def test_access_denied_fallback_does_not_send_operators_to_the_retired_page():
    """AWS removed the per-Region "Model access" page in October 2025: serverless models are on by
    default and Anthropic's use-case form is once per account. Advice to grant "model access" in a
    Region now points at a page that no longer exists."""
    src = inspect.getsource(runner_module)
    assert "model access" not in src.lower()


def test_the_account_verification_gate_is_named_separately():
    """AWS's first-call-in-a-Region gate answers AccessDeniedException like the other causes, but
    its remedy is the opposite: change nothing and wait. Sending the operator to the use-case form
    would send them to fix something already correct, which is how a diagnostic loses its
    credibility. Reproduced live against eu-central-1 on 2026-08-30."""
    src = inspect.getsource(runner_module)
    assert "being verified" in src, "the fallback must recognise the verification gate"
    assert "Nothing needs changing" in src, "and tell the operator not to go fixing things"
