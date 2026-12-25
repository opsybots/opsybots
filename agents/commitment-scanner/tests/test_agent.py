# SPDX-License-Identifier: Apache-2.0
from commitment_scanner.agent import AgentReview, FindingReview, SYSTEM_PROMPT
from commitment_scanner.scanners import candidate
from opsybots_agents.output_contract import apply_review


def test_prompt_forbids_numbers_and_mentions_lock_in():
    # Rule 5's wording moved to the shared "NOT ALLOWED: counts of anything, dollar totals, ..."
    # phrasing (matching cost-watchdog's template) instead of the old "NO counts, NO dollar
    # totals" prose; the prompt still forbids both, just spelled differently.
    assert "NOT ALLOWED" in SYSTEM_PROMPT
    assert "dollar totals" in SYSTEM_PROMPT
    assert "lock-in" in SYSTEM_PROMPT.lower()


def _c(fid, sev="low"):
    return candidate(
        finding_id=fid,
        severity=sev,
        title="t",
        description="d",
        resource_type="aws:savingsplans:coverage",
        resource_ids=["x"],
        impact_usd_monthly=10.0,
        evidence_query="q",
        evidence_raw={},
        rec_summary="s",
    )


def test_apply_review_merges_severity_and_keeps_every_finding():
    cands = [_c("a"), _c("b")]
    review = AgentReview(
        narrative="n",
        overall_rationale="r",
        finding_reviews=[
            FindingReview(
                finding_id="a",
                severity="high",
                recommendation_summary="new",
                tags=["t"],
                rationale="x",
            ),
            FindingReview(
                finding_id="b",
                severity="low",
                recommendation_summary="s",
                tags=[],
                rationale="x",
            ),
        ],
    )
    out = apply_review("commitment-scanner", cands, review).findings
    # #479: the model's `drop` verdict was REMOVED, not bounded. It was the one action no
    # code bounded and the exact lever a prompt injection would pull, and it was measurably
    # unused (0 drops across 3,922 reviewed findings in two accounts). A stray drop=True is
    # now inert: `drop` is not a field on FindingReview, so pydantic ignores it and
    # apply_review never reads it. False positives belong in suppressions.
    assert [f.finding_id for f in out] == ["a", "b"]
    # The shared contract clamps commitment-scanner's severity delta to 1 (no compliance/prod
    # bump, MAX_DELTA["commitment-scanner"] == 1 in output_contract.py), not the default 2. The
    # draft is "low" (rank 1) and the review assigns "high" (rank 3), a delta of 2, so the clamp
    # caps the move at one step up: "medium", not the reviewer's raw "high".
    assert out[0].severity == "medium"
    assert out[0].recommendation.summary == "new"
