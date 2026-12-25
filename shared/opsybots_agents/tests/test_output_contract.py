# SPDX-License-Identifier: Apache-2.0
from dataclasses import dataclass, field

import pytest

import ast
import inspect

from opsybots_agents import output_contract, resource_audit
from opsybots_agents.output_contract import (
    bump_candidates,
    CONTRACT_RULES,
    RETIRED_RULES,
    DEFAULT_MAX_DELTA,
    MAX_DELTA,
    MAX_SEVERITY,
    RUNNER_OWNED_TAG_PREFIXES,
    SEVERITY_PINNED_TAGS,
    ReviewOutcome,
    apply_review,
    check_narrative,
    check_recommendation,
    clamp_severity,
    normalize_tag,
    normalize_tags,
)
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource


def test_severity_within_delta_is_untouched():
    # iam-auditor, not cost-watchdog: the cost-pillar agents now carry a `high` ceiling, so the
    # same move there is clamped rather than untouched (see the cost-ceiling test below).
    final, fired = clamp_severity("iam-auditor", "medium", "critical")
    assert final == "critical"
    assert fired == []


def test_severity_beyond_delta_is_clamped_upward():
    final, fired = clamp_severity("cost-watchdog", "low", "critical")
    assert final == "high"
    assert fired == ["severity-out-of-band"]


def test_severity_beyond_delta_is_clamped_downward():
    # critical is rank 4, info is rank 0, so a delta of 2 lands on rank 2, medium.
    final, fired = clamp_severity("cost-watchdog", "critical", "info")
    assert final == "medium"
    assert fired == ["severity-out-of-band"]


def test_ceiling_clamps_an_in_band_move():
    final, fired = clamp_severity("performance-scanner", "high", "critical")
    assert final == "high"
    assert fired == ["severity-above-ceiling"]


def test_delta_clamp_is_applied_before_the_ceiling():
    final, fired = clamp_severity("performance-scanner", "info", "critical")
    assert final == "medium"
    assert fired == ["severity-out-of-band"]


def test_tighter_delta_for_threat_scanner():
    final, fired = clamp_severity("threat-scanner", "low", "critical")
    assert final == "medium"
    assert fired == ["severity-out-of-band"]


def test_unknown_agent_falls_back_to_the_permissive_default():
    assert DEFAULT_MAX_DELTA == 2
    final, fired = clamp_severity("nonexistent-agent", "low", "critical")
    assert final == "high"
    assert fired == ["severity-out-of-band"]


def test_config_covers_every_llm_agent():
    assert set(MAX_DELTA) == {
        "cost-watchdog",
        "iam-auditor",
        "security-scanner",
        "reliability-scanner",
        "performance-scanner",
        "commitment-scanner",
        "sunset-scanner",
        "threat-scanner",
        "quantum-scanner",
    }
    assert MAX_SEVERITY == {
        "performance-scanner": "high",
        "cost-watchdog": "high",
        "commitment-scanner": "high",
    }


def test_the_cost_pillar_cannot_be_bumped_to_critical():
    """The second half of the cost cap, and the half a band change alone does not give you.

    Both cost-pillar agents cap their own `$/mo` bands at `high` (#300), but each is allowed a
    delta of 2, so without this ceiling the model could still move a `high` draft to `critical`
    entirely in band, with nothing firing. That is how a dollar figure came to be the only
    deterministic critical in a live account, outranking every security finding in the
    severity sort all nine agents share.
    """
    for agent in ("cost-watchdog", "commitment-scanner"):
        final, fired = clamp_severity(agent, "high", "critical")
        assert final == "high", agent
        assert fired == ["severity-above-ceiling"], agent


@pytest.mark.parametrize(
    "raw,expected",
    [
        ("Cost Waste", "cost-waste"),
        ("cost_waste", "cost-waste"),
        ("  EBS  ", "ebs"),
        ("multi--az", "multi-az"),
        ("-leading-and-trailing-", "leading-and-trailing"),
        ("s3:bucket!", "s3bucket"),
    ],
)
def test_normalize_tag(raw, expected):
    assert normalize_tag(raw) == expected


def test_already_normalized_tags_are_untouched_and_uncounted():
    tags, changed = normalize_tags(["cost-waste", "ebs", "gp2"])
    assert tags == ["cost-waste", "ebs", "gp2"]
    assert changed == 0


def test_changed_tags_are_counted_per_occurrence():
    tags, changed = normalize_tags(["Cost Waste", "EBS", "gp2"])
    assert tags == ["cost-waste", "ebs", "gp2"]
    assert changed == 2


def test_a_tag_that_normalizes_to_empty_is_dropped_and_counted():
    tags, changed = normalize_tags(["cost-waste", "!!!", ""])
    assert tags == ["cost-waste"]
    assert changed == 2


def test_a_clean_narrative_is_untouched():
    n = "Rotating the prod database CA is the time-boxed must-do."
    assert check_narrative(n) == (n, {})


def test_none_and_empty_are_passed_through():
    assert check_narrative(None) == (None, {})
    assert check_narrative("") == ("", {})


def test_currency_drops_the_narrative():
    out, v = check_narrative("Deleting idle NAT Gateways saves $4,200/mo.")
    assert out is None
    assert v == {"narrative-numeric-claim": 1}


def test_a_number_beside_a_severity_word_drops_the_narrative():
    out, v = check_narrative("Two critical exposures dominate this run.")
    assert out is None
    assert v == {"narrative-numeric-claim": 1}


def test_severity_word_before_a_spelled_out_number_drops_the_narrative():
    out, v = check_narrative("Critical three items need attention.")
    assert out is None
    assert v == {"narrative-numeric-claim": 1}


def test_a_digit_beside_a_severity_word_is_reported_not_dropped():
    # Digits next to a severity word are indistinguishable from "us-east-1 high error rate"
    # or "Node 22 critical patches", and this rule deletes the whole sentence, so digits are
    # deliberately left to the report-only count rule.
    n = "2 critical findings dominate this run."
    out, v = check_narrative(n)
    assert out == n
    assert v == {"narrative-count": 1}


@pytest.mark.parametrize(
    "narrative",
    [
        "The us-east-1 high error rate is the top concern.",
        "Findings in us-east-1 low-priority queues can wait.",
        "Cleanup in eu-west-1 medium-term is fine.",
        "Upgrading the Python 3.9 high-traffic functions is the must-do.",
        "Aurora 2 low-usage clusters should move before the forced upgrade.",
    ],
)
def test_a_region_or_version_token_beside_an_adjective_does_not_drop_the_narrative(narrative):
    out, v = check_narrative(narrative)
    assert out == narrative
    assert "narrative-numeric-claim" not in v


def test_a_bare_count_is_reported_but_not_repaired():
    n = "IMDSv1 enforcement on all 9 EC2 instances closes the credential vector."
    out, v = check_narrative(n)
    assert out == n
    assert v == {"narrative-count": 1}


def test_a_spelled_out_count_is_reported():
    n = "Two stale admin users are the cleanup wins."
    out, v = check_narrative(n)
    assert out == n
    assert v == {"narrative-count": 1}


@pytest.mark.parametrize(
    "narrative",
    [
        "IMDSv1 enforcement closes the credential vector.",
        "Migrating gp2 volumes is the top win.",
        "The Python 3.9 runtime is past end of support.",
        "The EKS 1.28 cluster is lagging.",
        "A flood of 2018-era unattached policies is the cleanup.",
        "Upgrade the lagging Aurora cluster to Aurora 3",
        "One of the prod databases is saturated.",
        "No one has rotated the CA.",
        "A one-off scratch bucket is the only gap.",
    ],
)
def test_version_tokens_and_the_word_one_do_not_trip_the_count_rule(narrative):
    out, v = check_narrative(narrative)
    assert out == narrative
    assert v == {}


def test_a_mid_sentence_version_number_does_trip_the_count_rule():
    # The count rule cannot tell "Aurora 3 and Postgres 16" from a count, the same accepted
    # false positive as "Node 22 runtime". The end-of-string case in the parametrized list
    # above stays silent because of POSITION, not because the rule understands versions.
    n = "Aurora 3 and Postgres 16 are both current."
    out, v = check_narrative(n)
    assert out == n
    assert v == {"narrative-count": 1}


def test_the_accepted_false_positive_is_pinned():
    # "Node 22 runtime" is a version that is shaped exactly like a count. Rule 6 fires on it
    # and that is why rule 6 is report-only. If this test ever needs changing, the heuristic
    # was tightened deliberately rather than by accident.
    n = "The Node 22 runtime is past end of support."
    out, v = check_narrative(n)
    assert out == n
    assert v == {"narrative-count": 1}


def test_an_em_dash_is_replaced_with_a_comma():
    out, v = check_narrative("Mostly hygiene — nothing active this run.")
    assert out == "Mostly hygiene, nothing active this run."
    assert v == {"narrative-em-dash": 1}


def test_an_unspaced_em_dash_is_also_replaced():
    out, v = check_narrative("Mostly hygiene—nothing active.")
    assert out == "Mostly hygiene, nothing active."
    assert v == {"narrative-em-dash": 1}


def test_a_dropping_rule_short_circuits_the_others():
    # The sentence carries a currency amount AND an em dash AND a bare count. Only the
    # dropping rule is recorded: the narrative no longer exists, and double counting one
    # bad sentence would inflate three counters with no way to tell them apart later.
    out, v = check_narrative("Deleting 3 NAT Gateways saves $4,200/mo — do it first.")
    assert out is None
    assert v == {"narrative-numeric-claim": 1}


def test_a_count_and_an_em_dash_both_fire_when_nothing_drops():
    out, v = check_narrative("Deleting 3 NAT Gateways is the quick win — do it first.")
    assert out == "Deleting 3 NAT Gateways is the quick win, do it first."
    assert v == {"narrative-count": 1, "narrative-em-dash": 1}


# --- recommendation_summary ------------------------------------------------------------------
#
# The no-counts rule was enforced on `narrative`, which apply_review can discard, and not on
# `recommendation_summary`, which is copied onto the stored finding and reaches users through the
# dashboard detail view, the weekly brief and CSV export.
#
# The rule set here is deliberately NARROWER than check_narrative's. Currency, a number beside a
# severity word, and em dashes fire on 0 of the 47 golden candidate summaries. The bare-count rule
# fires on 2 of them ("90 days for app logs, 365 for audit", "most are likely 2018-2019
# CodeBuild/CodePipeline leftovers") and would keep firing on retention periods, EOL dates and
# version numbers, which are exactly the legitimate content of a recommendation.


def test_a_clean_recommendation_summary_is_untouched():
    out, v = check_recommendation("Delete the unattached volumes after confirming no snapshots.")
    assert out == "Delete the unattached volumes after confirming no snapshots."
    assert v == {}


def test_a_currency_claim_is_rejected():
    out, v = check_recommendation("Delete these to save $4,200/mo.")
    assert out is None, "the caller keeps the scanner's own summary when this returns None"
    assert v == {"recommendation-numeric-claim": 1}


def test_a_number_beside_a_severity_word_is_rejected():
    out, v = check_recommendation("Fix the three critical buckets first.")
    assert out is None
    assert v == {"recommendation-numeric-claim": 1}


def test_an_em_dash_is_repaired_rather_than_rejected():
    """Same repair the narrative rule already does. The summary is the actionable half of a
    finding, so a fixable style breach must not cost the model's polished wording."""
    out, v = check_recommendation("Set a retention policy — 90 days is a sane default.")
    assert out == "Set a retention policy, 90 days is a sane default."
    assert v == {"recommendation-em-dash": 1}


@pytest.mark.parametrize(
    "summary",
    [
        "Apply a default retention policy (e.g., 90 days for app logs, 365 for audit).",
        "Audit the list (most are likely 2018-2019 CodeBuild/CodePipeline leftovers).",
        "Migrate the nodejs14.x functions to nodejs20.x before the EOL date.",
        "Rotate the 2 access keys that have not been used in 400 days.",
    ],
)
def test_legitimate_numbers_in_a_recommendation_are_left_alone(summary):
    """The reason this rule set is not check_narrative. Retention periods, EOL years, runtime
    versions and key counts are the substance of a recommendation, and a bare-count rule here
    would reject the model's wording on every one of them."""
    out, v = check_recommendation(summary)
    assert out == summary
    assert v == {}


def test_a_rejecting_rule_short_circuits_the_repair():
    """Matches check_narrative: when the summary is rejected outright, the em-dash counter would
    describe text nobody will ever see."""
    out, v = check_recommendation("Save $4,200/mo — delete them today.")
    assert out is None
    assert v == {"recommendation-numeric-claim": 1}


def test_an_empty_recommendation_is_passed_through():
    assert check_recommendation("") == ("", {})


# --- recommendation_summary, through apply_review ---------------------------------------------


def test_a_rejected_recommendation_falls_back_to_the_scanner_summary():
    """The candidate's summary is Python-computed and always present (schema requires it), so
    rejecting the model's wording never leaves a finding without a recommendation."""
    c = [candidate("f1")]
    r = FakeReview(
        finding_reviews=[FakeItem("f1", recommendation_summary="Saves $9,001/mo, act now.")]
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].recommendation.summary == "draft"
    assert out.violations == {"recommendation-numeric-claim": 1}


def test_a_repaired_recommendation_reaches_the_finding():
    c = [candidate("f1")]
    r = FakeReview(finding_reviews=[FakeItem("f1", recommendation_summary="Do this — then that.")])
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].recommendation.summary == "Do this, then that."
    assert out.violations == {"recommendation-em-dash": 1}


def test_recommendation_violations_are_counted_per_finding():
    """Unlike the narrative, which happens once per run, this rule runs per finding, so the
    counter has to accumulate the way the tag and severity counters do."""
    c = [candidate("f1"), candidate("f2"), candidate("f3")]
    r = FakeReview(
        finding_reviews=[
            FakeItem("f1", recommendation_summary="Saves $10/mo."),
            FakeItem("f2", recommendation_summary="Saves $20/mo."),
            FakeItem("f3", recommendation_summary="Clean and specific."),
        ]
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.violations == {"recommendation-numeric-claim": 2}
    assert [f.recommendation.summary for f in out.findings] == [
        "draft",
        "draft",
        "Clean and specific.",
    ]


def test_the_rest_of_the_verdict_survives_a_rejected_recommendation():
    """Rejecting the wording must not discard the severity and tags from the same verdict."""
    c = [candidate("f1", severity="low")]
    r = FakeReview(
        finding_reviews=[
            FakeItem(
                "f1",
                severity="medium",
                recommendation_summary="Saves $4,200/mo.",
                tags=["cost-waste"],
            )
        ]
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].severity == "medium"
    assert out.findings[0].tags == ["cost-waste"]
    assert out.findings[0].recommendation.summary == "draft"


def test_the_other_recommendation_fields_are_preserved_on_fallback():
    """Only `summary` comes from the model; confidence and action_type are the scanner's and
    must survive a rejection untouched."""
    c = [candidate("f1")]
    r = FakeReview(finding_reviews=[FakeItem("f1", recommendation_summary="Saves $1/mo.")])
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].recommendation.confidence == "high"
    assert out.findings[0].recommendation.action_type == "manual_review"


@dataclass
class FakeItem:
    finding_id: str
    severity: str = "medium"
    recommendation_summary: str = "Do the thing."
    tags: list[str] = field(default_factory=list)
    drop: bool = False


@dataclass
class FakeReview:
    narrative: str = "Clean narrative with no numbers."
    finding_reviews: list[FakeItem] = field(default_factory=list)


def candidate(
    finding_id: str,
    severity: str = "medium",
    tags: list[str] | None = None,
    metadata: dict | None = None,
    warning: str | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity,
        title="t",
        description="d",
        resource=Resource(type="aws:ec2:volume", ids=["vol-1"]),
        evidence=Evidence(),
        recommendation=Recommendation(
            summary="draft", warning=warning, confidence="high", action_type="manual_review"
        ),
        tags=["draft-tag"] if tags is None else tags,
        metadata=metadata,
    )


def test_a_clean_review_records_no_violations():
    c = [candidate("f1")]
    r = FakeReview(finding_reviews=[FakeItem("f1", severity="high", tags=["cost-waste"])])
    out = apply_review("cost-watchdog", c, r)
    assert isinstance(out, ReviewOutcome)
    assert out.violations == {}
    assert out.narrative == "Clean narrative with no numbers."
    assert [f.severity for f in out.findings] == ["high"]
    assert out.findings[0].tags == ["cost-waste"]
    assert out.findings[0].recommendation.summary == "Do the thing."


def test_an_unknown_finding_id_is_counted_and_ignored():
    c = [candidate("f1")]
    r = FakeReview(finding_reviews=[FakeItem("f1"), FakeItem("ghost-1"), FakeItem("ghost-2")])
    out = apply_review("cost-watchdog", c, r)
    assert out.violations == {"unknown-finding-id": 2}
    assert [f.finding_id for f in out.findings] == ["f1"]


def test_an_unsignalled_candidate_with_no_review_is_kept_unchanged():
    # threat-scanner caps its LLM review at the top 40 candidates, so partial coverage is
    # designed behavior, not a violation. Neither candidate here carries a signal, so there is
    # nothing to bump either to: both must come out exactly as the scanner drafted them.
    c = [candidate("f1", severity="low"), candidate("f2", severity="high")]
    r = FakeReview(finding_reviews=[FakeItem("f1", severity="medium")])
    out = apply_review("threat-scanner", c, r)
    assert out.violations == {}
    assert {f.finding_id: f.severity for f in out.findings} == {"f1": "medium", "f2": "high"}


def test_a_signalled_candidate_with_no_review_is_bumped():
    # The bug this pins: a signalled candidate the review never scored (past the cap, or a model
    # omission) used to pass through untouched, so the SAME finding scored `high` when the cap
    # left it unread and `critical` when Bedrock failed outright and the run fell back to
    # bump_candidates. A missing verdict must land on the same severity regardless of why the
    # verdict is missing.
    c = [candidate("f1", severity="high", metadata={"prod_signal": True})]
    r = FakeReview(finding_reviews=[])
    out = apply_review("threat-scanner", c, r)
    assert out.violations == {}
    assert out.findings[0].severity == "critical"


def test_a_pinned_candidate_with_no_review_is_not_bumped():
    # SEVERITY_PINNED_TAGS must be honoured on this path too: a coverage/summary finding's
    # severity is a property of how the scanner built it, signal or no signal.
    c = [candidate("f1", severity="medium", tags=["coverage"], metadata={"prod_signal": True})]
    r = FakeReview(finding_reviews=[])
    out = apply_review("threat-scanner", c, r)
    assert out.violations == {}
    assert out.findings[0].severity == "medium"


def test_a_review_can_no_longer_remove_a_finding():
    """#479: the model's `drop` verdict is GONE, not merely bounded.

    Dropping was the one thing this contract let the model do that no code bounded, and it was
    the exact lever a prompt injection would pull: talk the reviewer into dropping the finding
    about the attacker's own resource and it leaves no trace anywhere in the run.

    It was removed rather than fenced because it was measurably unused. Across two independent
    production accounts, every agent, 552 reviewed runs and 3,922 reviewed findings since
    2026-06-01, the model dropped nothing at all. A capability with zero measured value is not
    worth carrying the only unbounded action in the contract.

    A review item carrying a stray `drop` attribute is simply ignored: `apply_review` reads the
    fields the protocol declares, and `drop` is not one of them. So even a model that invents the
    field cannot remove a finding. False positives are handled by SUPPRESSIONS, which are
    customer-authored, auditable and expiring, rather than by an invisible model verdict.
    """
    c = [candidate("f1"), candidate("f2", severity="high")]
    r = FakeReview(
        finding_reviews=[
            FakeItem("f1", drop=True),  # honoured before #479; inert now
            FakeItem("f2", severity="high"),
        ]
    )
    out = apply_review("cost-watchdog", c, r)
    assert [f.finding_id for f in out.findings] == ["f1", "f2"]
    assert "finding-dropped" not in out.violations


def test_severity_violations_are_counted_per_finding():
    c = [candidate("f1", severity="info"), candidate("f2", severity="info")]
    r = FakeReview(
        finding_reviews=[
            FakeItem("f1", severity="critical"),
            FakeItem("f2", severity="critical"),
        ]
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.violations == {"severity-out-of-band": 2}
    assert [f.severity for f in out.findings] == ["medium", "medium"]


def test_tag_violations_are_counted_per_tag_across_findings():
    c = [candidate("f1"), candidate("f2")]
    r = FakeReview(
        finding_reviews=[
            FakeItem("f1", tags=["Cost Waste", "EBS"]),
            FakeItem("f2", tags=["OK-no", "fine"]),
        ]
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.violations == {"tag-not-normalized": 3}
    assert out.findings[0].tags == ["cost-waste", "ebs"]
    assert out.findings[1].tags == ["ok-no", "fine"]


def test_narrative_violations_merge_into_the_same_dict():
    c = [candidate("f1", severity="info")]
    r = FakeReview(
        narrative="Deleting 3 NAT Gateways is the win.",
        finding_reviews=[FakeItem("f1", severity="critical")],
    )
    out = apply_review("cost-watchdog", c, r)
    assert out.violations == {"severity-out-of-band": 1, "narrative-count": 1}


def test_a_dropped_narrative_comes_back_as_none():
    c = [candidate("f1")]
    r = FakeReview(narrative="This saves $900/mo.", finding_reviews=[FakeItem("f1")])
    out = apply_review("cost-watchdog", c, r)
    assert out.narrative is None
    assert out.violations == {"narrative-numeric-claim": 1}


def test_a_domain_tag_survives_review_alongside_a_normalized_model_tag():
    c = [candidate("f1", tags=["domain:coverage"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["Savings Plan"])])
    out = apply_review("commitment-scanner", c, r)
    assert set(out.findings[0].tags) == {"savings-plan", "domain:coverage"}
    assert out.violations == {"tag-not-normalized": 1}


def test_a_domain_tag_echoed_by_the_model_is_not_duplicated_or_mangled():
    c = [candidate("f1", tags=["domain:coverage"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["domain:coverage"])])
    out = apply_review("commitment-scanner", c, r)
    assert out.findings[0].tags.count("domain:coverage") == 1
    assert "domaincoverage" not in out.findings[0].tags


def test_no_domain_tag_on_the_candidate_means_nothing_is_added():
    c = [candidate("f1", tags=["draft-tag"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["cost-waste"])])
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].tags == ["cost-waste"]
    assert not any(t.startswith("domain:") for t in out.findings[0].tags)


def test_a_model_authored_domain_tag_is_discarded_without_a_violation():
    c = [candidate("f1", tags=["draft-tag"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["domain:coverage"])])
    out = apply_review("commitment-scanner", c, r)
    assert out.findings[0].tags == []
    assert out.violations == {}


# The Compute Optimizer reconcilers key on these three (cost-watchdog/scanners.py and
# performance-scanner/scanners/rightsizing.py), disjoint from commitment-scanner's domain:.
# Same carve-out as domain:, one namespace further out (#250 Important 2).
_RUNNER_OWNED_TAGS = ["source:compute-optimizer", "resource-type:ec2-instance", "direction:over"]


def test_runner_owned_tag_prefixes_cover_the_known_runner_tags():
    # Pins the tuple's exact membership so a prefix silently dropped from it (rather than an
    # explicit, reviewed removal) is caught here first.
    assert RUNNER_OWNED_TAG_PREFIXES == (
        "domain:",
        "source:",
        "resource-type:",
        "direction:",
        "check:",
        "deadline",
    )


@pytest.mark.parametrize("tag", _RUNNER_OWNED_TAGS)
def test_a_runner_owned_tag_survives_review_alongside_a_normalized_model_tag(tag):
    c = [candidate("f1", tags=[tag])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["Compute Optimizer"])])
    out = apply_review("cost-watchdog", c, r)
    assert set(out.findings[0].tags) == {"compute-optimizer", tag}
    assert out.violations == {"tag-not-normalized": 1}


@pytest.mark.parametrize("tag", _RUNNER_OWNED_TAGS)
def test_a_runner_owned_tag_echoed_by_the_model_is_not_duplicated_or_mangled(tag):
    c = [candidate("f1", tags=[tag])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=[tag])])
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].tags == [tag]


@pytest.mark.parametrize("tag", _RUNNER_OWNED_TAGS)
def test_a_model_authored_runner_owned_tag_is_discarded_without_a_violation(tag):
    c = [candidate("f1", tags=["draft-tag"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=[tag])])
    out = apply_review("cost-watchdog", c, r)
    assert out.findings[0].tags == []
    assert out.violations == {}


def test_a_realistic_compute_optimizer_candidate_keeps_all_three_runner_tags_clean():
    # The Important 2 scenario end to end: a candidate carrying source:/resource-type:/direction:
    # (exactly what cost-watchdog's Compute Optimizer scanner emits), reviewed by a model that
    # echoes them per the "keep useful tags from the candidate" prompt rule. Before the fix these
    # three landed mangled (colon stripped) and booked tag-not-normalized: 3.
    tags = [
        "waste",
        "right-sizing",
        "source:compute-optimizer",
        "resource-type:ec2-instance",
        "direction:over",
    ]
    c = [candidate("f1", tags=tags)]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=list(tags))])
    out = apply_review("cost-watchdog", c, r)
    assert set(out.findings[0].tags) == set(tags)
    assert out.violations == {}


# --- check: is runner-owned too (Task 2/3 of the best-practice checklist) ----------------------
#
# The dashboard's best-practice checklist links a practice row to the findings that produced it
# by matching on a `check:<name>` tag the scanner attaches. A dropped or model-mangled check: tag
# breaks that link silently: the row would read as passing (or as evidence-free) with nothing in
# `contract_violations` to say so.


def test_check_tag_survives_a_model_that_mangles_candidate_tags():
    """The prompts tell the model to keep candidate tags, so it echoes them and they arrive
    normalized (colons stripped). A check tag that does not survive that breaks every
    best-practice row's link to its evidence."""
    c = [candidate("f1", tags=["check:sg_internet_exposure", "domain:network"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["check sg internet exposure", "cost"])])

    out = apply_review("security-scanner", c, r)

    assert "check:sg_internet_exposure" in out.findings[0].tags
    assert out.findings[0].tags.count("check:sg_internet_exposure") == 1


def test_the_registered_prefix_matches_the_scanning_module():
    """output_contract deliberately does not import scanning, so the string "check:" is defined
    twice. Nothing else ties them together, and if they drift every practice row silently loses
    its link to the findings that produced it."""
    from opsybots_agents.scanning import CHECK_TAG_PREFIX

    assert CHECK_TAG_PREFIX in RUNNER_OWNED_TAG_PREFIXES


def test_a_model_invented_check_tag_is_stripped():
    """Only the runner may assert which check produced a finding."""
    c = [candidate("f1", tags=["check:real_check"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", tags=["check:invented_check"])])

    tags = apply_review("security-scanner", c, r).findings[0].tags

    assert "check:invented_check" not in tags
    assert "check:real_check" in tags


# --- Date-derived severity is pinned -----------------------------------------------------------
#
# quantum-scanner's Chrome P-256 finding takes its severity from a date, in Python. The golden run
# showed the model raising it from high to critical 4 of 6 times at 104 days out.


def test_deadline_is_a_pinned_tag():
    assert "deadline" in SEVERITY_PINNED_TAGS


def test_a_critical_verdict_on_a_deadline_high_candidate_leaves_it_high_and_tagged():
    c = [candidate("qr-acm-p256-chrome-us-east-1", "high", tags=["post-quantum", "deadline"])]
    r = FakeReview(
        finding_reviews=[
            FakeItem("qr-acm-p256-chrome-us-east-1", severity="critical", tags=["certificate"])
        ]
    )

    out = apply_review("quantum-scanner", c, r)

    (f,) = out.findings
    assert f.severity == "high"
    assert "deadline" in f.tags
    assert out.violations.get("severity-pinned-finding") == 1


@pytest.mark.parametrize("resource_ids", [["vol-1"], None])
def test_a_deadline_tag_survives_suppressions_rebuild(resource_ids):
    from opsybots_agents.suppressions import Suppression, SuppressionFile
    from opsybots_agents.suppressions import apply as apply_suppressions

    c = candidate("f1", "high", tags=["deadline"])
    c = c.model_copy(update={"resource": Resource(type="aws:ec2:volume", ids=["vol-1", "vol-2"])})
    r = FakeReview(finding_reviews=[FakeItem("f1", severity="high", tags=[])])
    (reviewed,) = apply_review("quantum-scanner", [c], r).findings
    doc = SuppressionFile(
        suppressions=[
            Suppression(
                finding_id="f1",
                resource_ids=resource_ids,
                reason="accepted",
                added_by="test",
                added_at="2026-12-01",
            )
        ]
    )
    (kept,), *_ = apply_suppressions([reviewed], doc)
    assert "deadline" in kept.tags


def test_the_model_cannot_author_a_deadline_tag():
    c = [candidate("f1", "medium", tags=["post-quantum"])]
    r = FakeReview(finding_reviews=[FakeItem("f1", severity="medium", tags=["Deadline"])])

    (f,) = apply_review("quantum-scanner", c, r).findings

    assert "deadline" not in f.tags


# --- Coverage findings are pinned (#190) --------------------------------------------------------
#
# The golden set caught the model downgrading BOTH of threat-scanner's coverage warnings from
# medium to low. Those findings exist because of #290, where a silently truncated read reported
# 500 of 148,813 findings and looked complete; grading down the one signal that says "do not
# trust the numbers above" reintroduces that failure.


def _coverage_candidate(severity="medium", tags=("coverage", "domain:controls")):
    from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

    return Finding(
        finding_id="threat-controls-truncated-us-east-1",
        severity=severity,
        title="Only the 500 most severe failing controls were read",
        description="x",
        resource=Resource(type="aws:securityhub:control", ids=["c-1"]),
        evidence=Evidence(query="q", raw=["c-1"]),
        recommendation=Recommendation(summary="s", confidence="high", action_type="informational"),
        tags=list(tags),
    )


class _R:
    def __init__(self, severity, drop=False):
        self.finding_id = "threat-controls-truncated-us-east-1"
        self.severity = severity
        self.recommendation_summary = "reviewed"
        self.tags = ["coverage"]
        self.drop = drop


class _Rev:
    def __init__(self, item):
        self.narrative = "n"
        self.finding_reviews = [item]


def test_a_coverage_finding_keeps_its_scanner_severity_when_the_model_downgrades_it():
    c = _coverage_candidate("medium")
    out = apply_review("threat-scanner", [c], _Rev(_R("low")))
    assert out.findings[0].severity == "medium"
    assert out.violations.get("severity-pinned-finding") == 1


def test_a_coverage_finding_is_pinned_against_an_UPGRADE_too():
    # Symmetric on purpose. The scanner computed this from the real shortfall; an inflated
    # coverage warning crowds out actual findings just as a downgraded one hides the gap.
    c = _coverage_candidate("medium")
    out = apply_review("threat-scanner", [c], _Rev(_R("critical")))
    assert out.findings[0].severity == "medium"
    assert out.violations.get("severity-pinned-finding") == 1


def test_agreeing_with_a_pinned_finding_records_no_violation():
    c = _coverage_candidate("medium")
    out = apply_review("threat-scanner", [c], _Rev(_R("medium")))
    assert out.findings[0].severity == "medium"
    assert "severity-pinned-finding" not in out.violations


def test_a_summary_rollup_is_pinned_too():
    # threat-scanner's lower-severity roll-ups: the scanner formed the group BY severity, so
    # "N lower-severity failing controls" is definitionally the low bucket. The model bumped all
    # three of them medium -> high together on the same runs, because its prod bump fires when a
    # roll-up spans many resources and some are production.
    c = _coverage_candidate("medium", tags=("securityhub", "controls", "summary"))
    out = apply_review("threat-scanner", [c], _Rev(_R("high")))
    assert out.findings[0].severity == "medium"
    assert out.violations.get("severity-pinned-finding") == 1


def test_pinning_does_not_touch_findings_without_the_tag():
    c = _coverage_candidate("medium", tags=("securityhub", "controls"))
    out = apply_review("threat-scanner", [c], _Rev(_R("low")))
    # threat-scanner's delta is 1, so medium -> low is a legal move for an ordinary finding.
    assert out.findings[0].severity == "low"
    assert "severity-pinned-finding" not in out.violations


# --- Per-finding severity ceiling (#190 follow-up) ----------------------------------------------
#
# The agent-wide MAX_SEVERITY cannot express this: iam-auditor legitimately reaches critical for
# iam:PassRole on Resource:*, and sunset-scanner for a blocked runtime, so capping either agent
# would suppress real findings. Only the scanner knows a given finding's ceiling.


def _ceilinged(severity="high", ceiling="high"):
    from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource

    return Finding(
        finding_id="iam-roles-stale-human-managed",
        severity=severity,
        title="85 human-managed role(s) unused for >180 days",
        description="x",
        resource=Resource(type="aws:iam:role", ids=["role-1"]),
        evidence=Evidence(query="q", raw=["role-1"]),
        recommendation=Recommendation(
            summary="s", confidence="medium", action_type="manual_review"
        ),
        tags=["iam", "roles", "stale"],
        metadata=None if ceiling is None else {"severity_ceiling": ceiling},
    )


class _CR:
    def __init__(self, severity):
        self.finding_id = "iam-roles-stale-human-managed"
        self.severity = severity
        self.recommendation_summary = "reviewed"
        self.tags = ["iam"]
        self.drop = False


def test_a_finding_ceiling_caps_an_otherwise_in_band_bump():
    # high -> critical is a delta of 1, well inside iam-auditor's allowance, so nothing else
    # would have stopped it.
    out = apply_review("iam-auditor", [_ceilinged()], _Rev(_CR("critical")))
    assert out.findings[0].severity == "high"
    assert out.violations.get("severity-above-finding-ceiling") == 1


def test_a_finding_ceiling_does_not_raise_a_lower_verdict():
    # It is a ceiling, not a pin: the model may still grade DOWN.
    out = apply_review("iam-auditor", [_ceilinged()], _Rev(_CR("medium")))
    assert out.findings[0].severity == "medium"
    assert "severity-above-finding-ceiling" not in out.violations


def test_a_finding_without_a_ceiling_is_untouched():
    # Same agent, same move: iam-auditor must still be able to reach critical, which is why this
    # is per finding rather than an agent-wide cap.
    out = apply_review("iam-auditor", [_ceilinged(ceiling=None)], _Rev(_CR("critical")))
    assert out.findings[0].severity == "critical"


def test_an_unrecognised_ceiling_value_is_ignored_rather_than_crashing():
    # Metadata is free-form dict[str, Any]; a typo must not take out a whole run.
    out = apply_review("iam-auditor", [_ceilinged(ceiling="hgih")], _Rev(_CR("critical")))
    assert out.findings[0].severity == "critical"


def test_the_delta_clamp_still_runs_before_the_finding_ceiling():
    # A big upward move must record the delta violation too, not just land on the ceiling and
    # read as in-band. Same reasoning as the agent-wide ceiling ordering.
    out = apply_review("iam-auditor", [_ceilinged(severity="info")], _Rev(_CR("critical")))
    assert out.findings[0].severity == "medium"  # info +2, below the high ceiling
    assert out.violations.get("severity-out-of-band") == 1


# --- the rule registry -------------------------------------------------------------------------
#
# Anything aggregating `contract_violations` across runs has to know each rule's denominator, and
# is expected to fail loudly on a rule id it does not know rather than guess a meaningless rate.
# So a rule recorded here but absent from CONTRACT_RULES does not degrade such a reader, it breaks
# it, the first time a real run carries that rule.


#: Every module that can put a rule id into a run's `contract_violations`, and the functions in
#: each that do it.
#:
#: `contract_violations` has TWO producers, which is the thing this list exists to remember.
#: `output_contract.apply_review` is the obvious one. The second is `resource_audit`, merged by
#: `AgentRun`'s model validator at construction time for EVERY run, deliberately unbypassable.
#: Walking only output_contract left `resource-ids-foreign-service` unregistered, and a
#: downstream roll-up that throws on an id it cannot classify crashed on the first account
#: whose findings tripped it. A smaller account can trip it zero times, so checking against
#: one account could never have found the gap; this walk does not depend on any account.
#:
#: Scoped to named functions rather than whole modules on purpose: a module-wide walk also picks
#: up MAX_DELTA and MAX_SEVERITY, whose keys are agent ids and look exactly like rule ids.
_RECORDING_FUNCTIONS = {
    output_contract: (
        "clamp_severity",
        "check_narrative",
        "check_recommendation",
        "apply_review",
    ),
    resource_audit: ("audit_resource_ids",),
}


def _rule_ids_in_source() -> set[str]:
    """Every rule id the contract can actually record, read out of the producers' own ASTs.

    Parsed rather than hand-listed, because a hand-listed copy is the thing that goes stale.
    Three shapes carry a rule id: `_bump(violations, "x")`, `fired.append("x")`, and a dict
    keyed by the rule (literal or assigned by subscript), which is how the check_* helpers
    and the resource audit report.
    """
    found: set[str] = set()
    for module, function_names in _RECORDING_FUNCTIONS.items():
        found |= _rule_ids_in_module(module, function_names)
    return {rule for rule in found if rule and "-" in rule}


def _rule_ids_in_module(module, function_names: tuple[str, ...]) -> set[str]:
    tree = ast.parse(inspect.getsource(module))
    found: set[str] = set()

    def literal(node) -> str | None:
        return (
            node.value if isinstance(node, ast.Constant) and isinstance(node.value, str) else None
        )

    for fn in ast.walk(tree):
        if not isinstance(fn, ast.FunctionDef) or fn.name not in function_names:
            continue
        for node in ast.walk(fn):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                if node.func.id == "_bump" and len(node.args) >= 2:
                    found.add(literal(node.args[1]) or "")
            elif (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr == "append"
                and len(node.args) == 1
            ):
                found.add(literal(node.args[0]) or "")
            elif isinstance(node, ast.Dict):
                for key in node.keys:
                    found.add(literal(key) or "")
            elif isinstance(node, ast.Subscript):
                found.add(literal(node.slice) or "")
    # Every rule id is hyphenated and no schema field name is, which is what separates a
    # violations dict from the `model_copy(update={...})` dicts in the same function.
    # test_every_registered_rule_is_hyphenated pins that convention so this filter stays sound.
    return {rule for rule in found if rule and "-" in rule}


def test_the_source_records_no_rule_that_is_not_registered():
    unregistered = sorted(_rule_ids_in_source() - set(CONTRACT_RULES))
    assert not unregistered, (
        f"rule id(s) {unregistered} are recorded but missing from CONTRACT_RULES, so the "
        "dashboard roll-up will throw the first time a real run carries one"
    )


def test_the_registry_lists_no_rule_the_source_cannot_record():
    """The other direction: a registered rule nothing emits is dead config that reads as
    coverage, and it would sit in the roll-up's table as a permanent 0."""
    orphans = sorted(set(CONTRACT_RULES) - _rule_ids_in_source() - set(RETIRED_RULES))
    assert not orphans, f"CONTRACT_RULES lists rule(s) nothing records: {orphans}"


def test_every_retired_rule_is_still_published_but_unrecordable():
    """A retired rule must stay in the vocabulary (stored runs can carry it, and the roll-up
    fails loudly on an id it does not know) while nothing in the source can still emit it."""
    assert RETIRED_RULES <= CONTRACT_RULES, sorted(RETIRED_RULES - CONTRACT_RULES)
    still_recorded = sorted(set(RETIRED_RULES) & _rule_ids_in_source())
    assert not still_recorded, f"retired rule(s) are still recorded: {still_recorded}"


def test_every_registered_rule_is_hyphenated():
    """The extraction above separates rule ids from schema field names by the hyphen. A rule id
    without one would be invisible to it, so the convention is pinned rather than assumed."""
    unhyphenated = sorted(rule for rule in CONTRACT_RULES if "-" not in rule)
    assert not unhyphenated, (
        f"rule id(s) {unhyphenated} have no hyphen, so _rule_ids_in_source cannot tell them "
        "apart from a schema field name and would silently stop covering them"
    )


def test_the_extraction_finds_the_rules_we_know_about():
    """Both tests above are vacuous if the AST walk returns nothing."""
    found = _rule_ids_in_source()
    for known in ("unknown-finding-id", "narrative-em-dash", "severity-out-of-band"):
        assert known in found, f"the rule-id extraction missed {known}"


# --- signal bumps (#380) -----------------------------------------------------------------------
#
# The PHI / compliance / prod bump used to live in each agent's SYSTEM_PROMPT, which asked the
# MODEL to add one severity band when a metadata boolean was set. It is a pure function of
# metadata with no judgment in it, and the model applied it correctly about 91% of the time:
# measured on `sec-config-recorder-issues-sa-east-1`, whose input, co-reviewed batch and
# contract_violations were byte-identical across 32 runs while its severity came out `high` 29
# times and `medium` 3. These pin the arithmetic now that Python owns it.


def _one(finding_id: str, severity: str) -> FakeReview:
    return FakeReview(
        narrative="A narrative.",
        finding_reviews=[FakeItem(finding_id=finding_id, severity=severity, tags=["t"])],
    )


def test_a_compliance_signal_bumps_the_models_verdict_one_band():
    c = candidate("f1", severity="medium", metadata={"compliance_signal": True})

    out = apply_review("security-scanner", [c], _one("f1", "medium"))

    assert out.findings[0].severity == "high"


def test_a_falsy_signal_leaves_the_verdict_alone():
    c = candidate("f1", severity="medium", metadata={"compliance_signal": False})

    out = apply_review("security-scanner", [c], _one("f1", "medium"))

    assert out.findings[0].severity == "medium"


def test_two_signals_stack_one_band_each():
    c = candidate("f1", severity="low", metadata={"phi_signal": True, "compliance_signal": True})

    out = apply_review("security-scanner", [c], _one("f1", "low"))

    assert out.findings[0].severity == "high"


def test_the_bump_is_capped_at_the_agents_own_cap():
    """cost-watchdog caps at high, NOT critical: cost findings never reach the critical tier."""
    c = candidate("f1", severity="high", metadata={"compliance_signal": True})

    out = apply_review("cost-watchdog", [c], _one("f1", "high"))

    assert out.findings[0].severity == "high"


def test_an_agent_ignores_a_signal_it_does_not_honour():
    """cost-watchdog bumps on compliance_signal only; phi_signal is security-scanner's."""
    c = candidate("f1", severity="low", metadata={"phi_signal": True})

    out = apply_review("cost-watchdog", [c], _one("f1", "low"))

    assert out.findings[0].severity == "low"


def test_an_agent_with_no_bump_config_is_untouched():
    c = candidate("f1", severity="medium", metadata={"compliance_signal": True})

    out = apply_review("commitment-scanner", [c], _one("f1", "medium"))

    assert out.findings[0].severity == "medium"


def test_no_agents_prompt_mentions_a_bump_anywhere():
    """The table and the prompts are two halves of one rule, and stating it in both
    double-applies it on every signalled finding.

    This matched `BUMP:` first, and that was too narrow: it passed all four agents while every
    one of them still said "Apply the urgency rubric, the prod bump, and the compliance bump" in
    the USER prompt, and carried "Final severity after applying the rubric and prod/compliance
    bumps" as the `FindingReview.severity` description, which ships as part of the tool schema.
    sunset-scanner proved the consequence: its own reasoning read "Prod signal bumps low ->
    medium", so it bumped and Python bumped again. THREE OF THE FOUR STAYED IN BAND WHILE DOING
    THE SAME THING, which is why this matches the bare word instead of a formatted heading.

    Scoped to agents IN `SIGNAL_BUMPS`, and there it forbids the word outright rather than
    trying to tell an instruction from a disclaimer. commitment-scanner is excluded because for
    it the word is correct: its line says it has none. threat-scanner was excluded on the same
    grounds until #378 moved it into the table, and it is worth knowing that the narrower
    `BUMP:` check beside this one would NOT have caught it: its prompt stated the rule as prose
    ("Bump up 1 level when...") rather than as a formatted heading.
    """
    import pathlib

    agents_dir = pathlib.Path(__file__).resolve().parents[3] / "agents"
    offenders = []
    for agent_id in output_contract.SIGNAL_BUMPS:
        prompt_path = agents_dir / agent_id / "src" / agent_id.replace("-", "_") / "agent.py"
        for i, line in enumerate(prompt_path.read_text().splitlines(), 1):
            if "bump" in line.lower():
                offenders.append(f"{agent_id}:{i}: {line.strip()[:90]}")
    assert not offenders, (
        "these prompts still tell the model about a bump that output_contract now applies, so "
        "every signalled finding is graded twice:\n" + "\n".join(offenders)
    )


def test_the_agents_that_bump_nothing_stay_out_of_the_table():
    """Each absence is a decision, not an oversight: commitment-scanner sets neither signal, and
    drift-watcher has no LLM.

    threat-scanner used to be listed here as "a documented faithful passthrough". That was true of
    its GuardDuty and Security Hub lenses and false of its vulnerability lens, which drafts a unit
    severity of its own, so it moved into the table in #378.
    """
    for agent_id in ("commitment-scanner", "drift-watcher"):
        assert agent_id not in output_contract.SIGNAL_BUMPS


def test_every_converted_agents_prompt_has_stopped_asking_for_the_bump():
    """The same guard from the other side, for the agents this change did convert."""
    import pathlib

    agents_dir = pathlib.Path(__file__).resolve().parents[3] / "agents"
    for agent_id in output_contract.SIGNAL_BUMPS:
        prompt = (
            agents_dir / agent_id / "src" / agent_id.replace("-", "_") / "agent.py"
        ).read_text()
        assert "BUMP:" not in prompt, (
            f"{agent_id} is in SIGNAL_BUMPS but its prompt still states a bump rule"
        )


def test_a_per_finding_ceiling_caps_the_bump():
    """The ceiling marks a check bounded by what it can MEAN, so it outranks the bump. Same
    answer whether you read reliability/performance's wording ("the ceiling OVERRIDES the
    bump") or "bump, then clamp": min(bumped, ceiling)."""
    c = candidate(
        "f1", severity="medium", metadata={"compliance_signal": True, "severity_ceiling": "medium"}
    )

    out = apply_review("security-scanner", [c], _one("f1", "medium"))

    assert out.findings[0].severity == "medium"


def test_a_ceiling_capping_a_BUMP_is_not_recorded_as_a_model_violation():
    """`severity-above-finding-ceiling` means the MODEL overshot. Python applying a bump the
    ceiling then caps is the contract working as designed, and recording it would make the
    calibration roll-up read as model misbehaviour that never happened."""
    c = candidate(
        "f1", severity="medium", metadata={"compliance_signal": True, "severity_ceiling": "medium"}
    )

    out = apply_review("security-scanner", [c], _one("f1", "medium"))

    assert "severity-above-finding-ceiling" not in out.violations


def test_a_model_overshoot_past_a_ceiling_IS_still_recorded():
    """The other half: narrowing the rule above must not stop it catching what it exists for."""
    c = candidate("f1", severity="low", metadata={"severity_ceiling": "low"})

    out = apply_review("security-scanner", [c], _one("f1", "medium"))

    assert out.violations.get("severity-above-finding-ceiling") == 1
    assert out.findings[0].severity == "low"


def test_the_bump_does_not_consume_the_models_delta_allowance():
    """MAX_DELTA bounds how far the MODEL may move a finding from the scanner's draft. The bump
    is not the model's move, so it must not push an otherwise-legal verdict out of band."""
    c = candidate("f1", severity="low", metadata={"compliance_signal": True})

    # security-scanner's MAX_DELTA is 2, so low -> high is exactly at the limit and legal.
    out = apply_review("security-scanner", [c], _one("f1", "high"))

    assert "severity-out-of-band" not in out.violations
    assert out.findings[0].severity == "critical"


def test_bump_candidates_applies_the_same_arithmetic_for_the_no_llm_path():
    """When Bedrock fails the runner ships raw candidates. Those must carry the bump too, or a
    fallback run silently under-grades every signalled finding."""
    cands = [
        candidate("f1", severity="medium", metadata={"compliance_signal": True}),
        candidate("f2", severity="medium"),
    ]

    out = output_contract.bump_candidates("security-scanner", cands)

    assert [f.severity for f in out] == ["high", "medium"]


def test_bump_candidates_does_not_mutate_its_input():
    cands = [candidate("f1", severity="medium", metadata={"compliance_signal": True})]

    output_contract.bump_candidates("security-scanner", cands)

    assert cands[0].severity == "medium"


def test_bump_candidates_does_not_bump_a_pinned_finding():
    # bump_candidates did not check SEVERITY_PINNED_TAGS at all; a coverage/summary finding must
    # keep its scanner severity here too, the same as apply_review's no-verdict branch.
    cands = [
        candidate("f1", severity="medium", tags=["summary"], metadata={"compliance_signal": True})
    ]

    out = output_contract.bump_candidates("security-scanner", cands)

    assert out[0].severity == "medium"


def test_bump_candidates_respects_a_per_finding_ceiling():
    cands = [
        candidate(
            "f1",
            severity="medium",
            metadata={"compliance_signal": True, "severity_ceiling": "medium"},
        )
    ]

    assert output_contract.bump_candidates("security-scanner", cands)[0].severity == "medium"


def test_the_bump_table_is_well_formed():
    """The table IS the rule now that the prompts no longer state it, so a malformed entry is a
    silently-disabled bump rather than an error."""
    from opsybots_agents.severity import RANK

    assert output_contract.SIGNAL_BUMPS, "the bump table is empty"
    for agent_id, (signals, cap) in output_contract.SIGNAL_BUMPS.items():
        assert signals, f"{agent_id} has an empty signal set"
        assert cap in RANK, f"{agent_id} has an unknown cap {cap!r}"


# --- the warning, added after the review ------------------------------------------------------

_WARNING = "Deleting it loses its data."


def _warned(finding_id: str = "f1", **kwargs) -> Finding:
    return candidate(finding_id, warning=_WARNING, **kwargs)


def _stored(findings: list[Finding]) -> list[tuple[str, str | None]]:
    return [(f.recommendation.summary, f.recommendation.warning) for f in findings]


@pytest.mark.parametrize(
    "wording, stored",
    [
        ("Do the thing.", f"Do the thing. {_WARNING}"),
        ("Do the thing", f"Do the thing. {_WARNING}"),
        ("Do the thing!", f"Do the thing! {_WARNING}"),
        ("Is it needed?", f"Is it needed? {_WARNING}"),
    ],
)
def test_the_warning_follows_the_model_wording(wording, stored):
    r = FakeReview(finding_reviews=[FakeItem("f1", recommendation_summary=wording)])
    out = apply_review("cost-watchdog", [_warned()], r)
    assert _stored(out.findings) == [(stored, None)]
    assert out.violations == {}


def test_a_rejected_wording_stores_the_draft_and_the_warning():
    r = FakeReview(
        finding_reviews=[FakeItem("f1", recommendation_summary="Saves $9,001/mo, act now.")]
    )
    out = apply_review("cost-watchdog", [_warned()], r)
    assert _stored(out.findings) == [(f"draft. {_WARNING}", None)]


@pytest.mark.parametrize("tags", [["draft-tag"], ["coverage"]], ids=["unpinned", "pinned"])
def test_a_candidate_with_no_verdict_stores_the_draft_and_the_warning(tags):
    out = apply_review("threat-scanner", [_warned(tags=tags)], FakeReview())
    assert _stored(out.findings) == [(f"draft. {_WARNING}", None)]


def test_a_pinned_candidate_with_a_verdict_gets_the_warning():
    r = FakeReview(finding_reviews=[FakeItem("f1")])
    out = apply_review("threat-scanner", [_warned(tags=["coverage"])], r)
    assert _stored(out.findings) == [(f"Do the thing. {_WARNING}", None)]


@pytest.mark.parametrize(
    "kwargs",
    [
        {},
        {"tags": ["coverage"], "metadata": {"prod_signal": True}},
        {"metadata": {"prod_signal": True}},
        {"severity": "critical", "metadata": {"prod_signal": True}},
    ],
    ids=["no-signal", "pinned", "bumped", "already-at-the-top"],
)
def test_bump_candidates_adds_the_warning_once(kwargs):
    once = bump_candidates("threat-scanner", [_warned(**kwargs)])
    assert _stored(once) == [(f"draft. {_WARNING}", None)]
    assert _stored(bump_candidates("threat-scanner", once)) == _stored(once)


def test_adding_the_warning_does_not_change_the_candidates_passed_in():
    candidates = [_warned("f1", metadata={"prod_signal": True}), _warned("f2")]
    apply_review("threat-scanner", candidates, FakeReview(finding_reviews=[FakeItem("f1")]))
    bump_candidates("threat-scanner", candidates)
    assert _stored(candidates) == [("draft", _WARNING)] * 2


def test_a_dump_never_contains_the_warning():
    before = _warned()
    (after,) = bump_candidates("cost-watchdog", [before])
    for finding in (before, after):
        assert "warning" not in finding.model_dump()["recommendation"]
        assert '"warning"' not in finding.model_dump_json()
    assert _WARNING not in before.model_dump_json()


@pytest.mark.parametrize("wording", ["", "  \n "], ids=["empty", "white-space"])
@pytest.mark.parametrize(
    "warning, stored", [(None, "draft"), (_WARNING, f"draft. {_WARNING}")], ids=["plain", "warned"]
)
def test_an_empty_wording_keeps_the_draft(wording, warning, stored):
    r = FakeReview(finding_reviews=[FakeItem("f1", recommendation_summary=wording)])
    out = apply_review("cost-watchdog", [candidate("f1", warning=warning)], r)
    assert _stored(out.findings) == [(stored, None)]
