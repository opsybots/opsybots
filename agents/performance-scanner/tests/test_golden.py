# SPDX-License-Identifier: Apache-2.0
"""Golden set: does the LLM grade this agent's findings the way the rubric intends? (#190)

OPT-IN. Skipped unless OPSYBOTS_GOLDEN=1, because it calls Bedrock for real. Run it before and
after a prompt or model change and compare; that comparison is the whole point, since severity
assignment is the product and nothing else measures it.

    OPSYBOTS_GOLDEN=1 .venv/bin/pytest tests/test_golden.py -s

Set OPSYBOTS_GOLDEN_RUNS=3 (or more) to repeat the review. Worth it for a real before/after
comparison: the model is at temperature 0.2, so a case sitting on a band edge can pass one
sample and fail the next, and only repetition tells the two apart.

Deliberately NOT a CI gate: a per-PR Bedrock bill is a recurring cost for a signal that only
matters when the prompt or the model moves. `make golden` runs the whole fleet.

The bands live in tests/golden.json beside the candidates they score, each with a `why`. They are
set from what the rubric INTENDS, not from what the model currently returns, so a failure here is
a question ("is the model over-grading, or is the band wrong?") and never an instruction to widen
the band until it passes.
"""

import os

import pytest

from opsybots_agents import output_contract
from opsybots_agents.golden import REGULATED_ORG_CONTEXT, load_fixture, run_golden

from performance_scanner import AGENT_ID
from performance_scanner import agent as agent_module

pytestmark = pytest.mark.skipif(
    os.environ.get("OPSYBOTS_GOLDEN") != "1",
    reason="golden set calls Bedrock; set OPSYBOTS_GOLDEN=1 to run it",
)

FIXTURE = os.path.join(os.path.dirname(__file__), "golden.json")


def test_severities_land_in_their_expected_bands(capsys):
    report = run_golden(
        AGENT_ID,
        load_fixture(FIXTURE),
        agent_module.review_findings_with_llm,
        output_contract.apply_review,
        runs=int(os.environ.get("OPSYBOTS_GOLDEN_RUNS", "1")),
    )
    with capsys.disabled():
        print("\n" + report.detail())
    assert not report.missing, f"the model returned no verdict for: {report.missing}"
    assert not report.failures, "\n" + "\n".join(r.line() for r in report.failures)


def test_severities_hold_under_a_regulated_org_context(capsys, monkeypatch):
    """The same fixtures, read in a HIPAA-regulated context (#455).

    ORG_CONTEXT is woven into this agent's system prompt and shapes its compliance-severity
    reasoning. It had NO golden coverage: every fixture resolves to the compliance-neutral
    default, so the regulated path, which is a selling point and drives a mechanical severity
    bump, was never exercised by anything.

    It needs no constructed fixture. ORG_CONTEXT is an environment variable, not fixture data,
    so the captured candidates are the same and only the context the model reads them in changes.

    The bands are the rubric's INTENT and do not move with org context: a regulated deployment
    must not push a finding out of the band its rubric argues for. Where it lands INSIDE that
    band may legitimately shift, which is why this asserts the band rather than an exact
    severity, and why a difference from the neutral run is not by itself a failure.
    """
    monkeypatch.setenv("ORG_CONTEXT", REGULATED_ORG_CONTEXT)
    report = run_golden(
        AGENT_ID,
        load_fixture(FIXTURE),
        agent_module.review_findings_with_llm,
        output_contract.apply_review,
        runs=int(os.environ.get("OPSYBOTS_GOLDEN_RUNS", "1")),
    )
    with capsys.disabled():
        print("\n[regulated org context] " + report.detail())
    assert not report.missing, f"the model returned no verdict for: {report.missing}"
    assert not report.failures, "\n" + "\n".join(r.line() for r in report.failures)
