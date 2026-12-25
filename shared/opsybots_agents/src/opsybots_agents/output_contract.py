# SPDX-License-Identifier: Apache-2.0
"""Output contract for the LLM review step.

Every agent states its rules in prose to the model and, before this module, validated none
of them. The rules here repair what they can and count what they cannot, so a violation
never degrades run_status: agents run in the customer's account, where run_error drives
run_status and a repaired violation would show a healthy account as partial.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Protocol, Sequence

from .schema import Finding, Severity
from .severity import ORDER, RANK, SEVERITY_CEILING_KEY, bump_severity

# How many severity levels the model may move a finding from the scanner's draft, in either
# direction. A downgrade hides a real finding exactly as an upgrade invents one, so the bound
# is symmetric. These are calibration targets, not settled values; retune from real runs.
DEFAULT_MAX_DELTA = 2

MAX_DELTA: dict[str, int] = {
    "threat-scanner": 1,  # bounds the prompt's one-level judgment in either direction (the clamp
    # is symmetric); the signal bump below is the contract's own arithmetic, not the model's
    # move, and does not count here
    "commitment-scanner": 1,  # no compliance or prod bump
    "cost-watchdog": 2,  # rubric re-derivation plus a compliance bump
    "iam-auditor": 2,
    "security-scanner": 2,
    "performance-scanner": 2,
    "reliability-scanner": 2,  # prod and compliance bumps stack
    "sunset-scanner": 2,  # prod and regulated bumps stack
    "quantum-scanner": 1,  # the one-level move is the model's contextual judgment (exposure and
    # data sensitivity); the agent has no signal bumps
}

# Absolute caps, for agents whose rubric forbids a level outright regardless of the draft.
#
# The two cost-pillar agents are capped because severity is ONE scale shared by all ten: the
# dashboard sorts and rolls up across pillars, so `critical` must mean the same thing whichever
# agent emitted it, and a dollar figure is an opportunity rather than an emergency (#300). Their
# own bands cap at `high` too, and both halves are needed: a band cap alone leaves the model free
# to bump a `high` draft to `critical` well inside its permitted delta, which is how a
# cost finding came to be the only deterministic critical in a live account.
#
# "Their own bands cap at high too" was ASPIRATIONAL until #489, and false for two of the
# three: cost-watchdog and commitment-scanner both told the model that a finding over $500/mo
# is `critical`, so the model complied and this clamp silently corrected it. On
# commitment-scanner that was 41% of findings. It is now enforced rather than assumed:
# check_agents.py's Check 3g fails the build if any capped agent's rubric declares a band
# above its cap, and pins its copy of this table against this one.
MAX_SEVERITY: dict[str, Severity] = {
    "performance-scanner": "high",
    "cost-watchdog": "high",
    "commitment-scanner": "high",
}


# Which `metadata` booleans add a severity band, and how far each agent's bumps may carry.
# `(signal keys, cap)`; each signal present and truthy adds one band, and they stack.
#
# This used to live in six SYSTEM_PROMPTs, which asked the MODEL to do the arithmetic. It is a
# pure function of metadata with no judgment in it, and the model got it right about 91% of the
# time (#380): `sec-config-recorder-issues-sa-east-1` is drafted `medium` with
# `compliance_signal`, so `high` is the only defensible answer, and across 32 runs with
# byte-identical input, an identical co-reviewed batch and no contract violations it came out
# `high` 29 times and `medium` 3. The same shape produced cost-watchdog's `cw-logs-no-retention`
# flapping between `low` and `medium`.
#
# The caps are NOT uniform and the differences are deliberate: cost-watchdog stops at `high`
# because cost findings never reach the critical tier. An agent absent from this table bumps
# nothing.
#
# AN AGENT BELONGS HERE ONLY ONCE ITS PROMPT HAS STOPPED ASKING FOR THE BUMP, because the table
# and the prompts are two halves of one rule: listing an agent whose SYSTEM_PROMPT still states
# it double-applies it, silently, on every signalled finding. A test holds that line
# (`test_every_converted_agents_prompt_has_stopped_asking_for_the_bump`).
#
# All seven LLM agents that bump are now here. The two that do not appear bump nothing by design:
# commitment-scanner has neither signal, and drift-watcher has no LLM at all.
#
# threat-scanner joined late (#378) and only its vulnerability lens sets either key. It was kept
# out on the grounds that it is a faithful passthrough, which held for the GuardDuty and Security
# Hub lenses and not for the vulnerability lens: since #290 that lens reads aggregations and drafts
# a unit severity of its own. While the draft was `critical` the contextual adjustment had nowhere
# to go, so moving it here is what makes it do anything at all. The GuardDuty and controls lenses
# set neither key and are unaffected, which is the correct outcome for the two lenses where the
# passthrough claim is true.
SIGNAL_BUMPS: dict[str, tuple[tuple[str, ...], Severity]] = {
    "cost-watchdog": (("compliance_signal",), "high"),
    "security-scanner": (("phi_signal", "compliance_signal"), "critical"),
    "iam-auditor": (("compliance_signal",), "critical"),
    "reliability-scanner": (("prod_signal", "compliance_signal"), "critical"),
    "performance-scanner": (("prod_signal",), "high"),
    "sunset-scanner": (("prod_signal", "compliance_signal"), "critical"),
    "threat-scanner": (("prod_signal", "phi_signal"), "critical"),
}


def signal_bumps(agent_id: str, candidate: Finding) -> tuple[int, Severity | None]:
    """How many bands this finding's signals add for this agent, and the cap that bounds them."""
    signals, cap = SIGNAL_BUMPS.get(agent_id, ((), None))
    if not signals:
        return 0, None
    meta = candidate.metadata or {}
    return sum(1 for key in signals if meta.get(key)), cap


# A finding carrying any of these tags keeps its scanner severity: the model may not regrade it
# (#190). Both were added because the golden set caught the model regrading them, in opposite
# directions, and both share one justification: the severity is a property of HOW THE SCANNER
# BUILT THE FINDING, not a judgment about the customer's account, so the model has nothing to
# add and moving it can only misreport what the scanner did.
#
# `coverage` - statements about THE SCAN's own completeness: "vulnerability reporting is
# incomplete", "only the 500 most severe controls were read", "these services are not deeply
# inspected", "this detector is off". The model downgraded BOTH of threat-scanner's coverage
# warnings from medium to low, reading them as housekeeping. They exist because of #290, where a
# silently truncated read reported 500 of 148,813 findings and looked complete, so grading down
# the one signal that says "do not trust the numbers above" reintroduces that failure.
#
# `summary` - the lower-severity ROLL-UPS (threat-scanner's gd-minor / vuln-minor / control-minor).
# The scanner formed these groups BY severity, so "N lower-severity failing controls" is
# definitionally the low bucket. The model bumped all three from medium to high together, on the
# same runs, roughly two in five: under the prompt's then-existing upward clause, its
# prod/internet-facing judgment fired because a roll-up spans many resources and some are
# production, which elevated a summary of low-severity findings above the individual findings it
# summarises. That was on a then-documented faithful-passthrough agent that misreported the
# detector; the upward clause is gone now, so this particular route to the misgrade cannot recur,
# but the pin stays because a roll-up's severity is still a property of how the scanner grouped it,
# not a judgment for the model to make.
#
# A prompt rule was the alternative and is strictly weaker: the model already had one and followed
# it about 60% of the time, which is exactly the flakiness that makes a signal ignorable.
#
# `deadline` - a finding whose severity is computed from a date, in Python: quantum-scanner's
# Chrome P-256 finding is high until 30 days before Chrome's distrust date and critical from then.
# The date already decided the severity, so the model has nothing to add, and the golden run
# showed it raising that finding from high to critical 4 of 6 times at 104 days out. It is also
# registered in RUNNER_OWNED_TAG_PREFIXES below, so the model can neither drop the tag nor author
# one: the pin reads the candidate's tags, and the stored finding keeps saying why it is pinned.
SEVERITY_PINNED_TAGS = frozenset({"coverage", "summary", "deadline"})


# SEVERITY_CEILING_KEY is defined in .severity, one layer down, so that `Rubric` can stamp a
# ceiling onto a finding without importing this module (which imports .severity). It is
# re-exported here because this is where it is ENFORCED, and every caller already imports it
# from the output contract.
#
# The uses fall in two groups. Reliability-scanner and performance-scanner set one on every
# finding from their `Rubric` tables (#319). The other two are cases where the golden set caught
# the model exceeding a rubric that already capped the finding:
#   - stale IAM roles: `severity_for_stale_role` maxes at `high` even for admin-equivalent roles,
#     and the group severity is ALREADY the worst member, so the admin-ness that set it is then
#     counted a second time by the compliance bump.
#   - EOL engine versions: sunset-scanner's rubric bands by TIME TO FORCED ACTION, and an
#     unsupported version with no forced date is not the same as a runtime AWS has begun blocking.
#     Letting both be critical stops the band discriminating, which is the whole point of the agent.


def finding_ceiling(candidate: Finding) -> Severity | None:
    """The per-finding ceiling a scanner declared, or None. Ignores anything unrecognised."""
    meta = candidate.metadata or {}
    value = meta.get(SEVERITY_CEILING_KEY)
    return value if value in RANK else None


def clamp_severity(
    agent_id: str,
    draft: Severity,
    assigned: Severity,
    ceiling_for_finding: Severity | None = None,
    bump_steps: int = 0,
    bump_cap: Severity | None = None,
) -> tuple[Severity, list[str]]:
    """Return the defensible severity plus the ids of any rules that fired.

    The delta clamp runs BEFORE either ceiling. Applying a ceiling first would let a large upward
    move land on the cap and read as in-band, hiding the delta violation. The per-finding ceiling
    runs LAST because it is the most specific: the scanner that built this finding knows more
    about it than the agent-wide rule does.

    Signal bumps land BETWEEN the two, and both halves of that placement matter. After the delta
    clamp, because `MAX_DELTA` bounds how far the MODEL may move a finding from the scanner's
    draft and the bump is not the model's move: counting it would clamp verdicts that were
    perfectly legal. Before the ceilings, because a ceiling still outranks a bump.
    """
    fired: list[str] = []
    final = assigned

    delta = RANK[final] - RANK[draft]
    max_delta = MAX_DELTA.get(agent_id, DEFAULT_MAX_DELTA)
    if abs(delta) > max_delta:
        step = max_delta if delta > 0 else -max_delta
        final = ORDER[RANK[draft] + step]
        fired.append("severity-out-of-band")

    if bump_steps > 0:
        # The ceilings bound the bump too, and capping HERE rather than letting the checks below
        # catch it is what keeps `severity-above-*-ceiling` meaning "the model overshot". A bump
        # is the contract's own arithmetic; recording it as a violation would make the
        # calibration roll-up report model misbehaviour that never happened.
        cap = bump_cap
        for bound in (MAX_SEVERITY.get(agent_id), ceiling_for_finding):
            if bound is not None and (cap is None or RANK[bound] < RANK[cap]):
                cap = bound
        bumped = bump_severity(final, bump_steps, cap=cap or "critical")
        # Never let a cap DRAG a verdict down: bump_severity is min(base + n, cap), so a model
        # overshoot already above the cap would be silently corrected here and skip the ceiling
        # checks below, which are the ones that record it.
        if RANK[bumped] > RANK[final]:
            final = bumped

    ceiling = MAX_SEVERITY.get(agent_id)
    if ceiling is not None and RANK[final] > RANK[ceiling]:
        final = ceiling
        fired.append("severity-above-ceiling")

    if ceiling_for_finding is not None and RANK[final] > RANK[ceiling_for_finding]:
        final = ceiling_for_finding
        fired.append("severity-above-finding-ceiling")

    return final, fired


# Prefixes the RUNNERS own. A scanner attaches these as structured data and code reads them
# back: commitment-scanner sums dollars per domain off f.tags, the Compute Optimizer
# reconcilers key on source:/resource-type:/direction:, and the dashboard's best-practice
# checklist keys on check: to link a practice to the findings that produced it. They are not
# model output, so they survive the review untouched. Normalizing would strip their colons, and
# the prompts tell the model to keep candidate tags, so it echoes them and they arrive mangled.
# `deadline` is the one bare word: it is a SEVERITY_PINNED_TAGS tag that only a scanner may set,
# and as a prefix it also discards any model tag that starts with it.
RUNNER_OWNED_TAG_PREFIXES = (
    "domain:",
    "source:",
    "resource-type:",
    "direction:",
    "check:",
    "deadline",
)

_TAG_SEPARATORS = re.compile(r"[\s_]+")
_TAG_DISALLOWED = re.compile(r"[^a-z0-9-]")
_TAG_REPEATS = re.compile(r"-{2,}")


def normalize_tag(tag: str) -> str:
    """Lowercase-hyphenated form of a tag. Returns "" when nothing survives."""
    t = _TAG_SEPARATORS.sub("-", tag.strip().lower())
    t = _TAG_DISALLOWED.sub("", t)
    t = _TAG_REPEATS.sub("-", t)
    return t.strip("-")


def normalize_tags(tags: Sequence[str]) -> tuple[list[str], int]:
    """Return the cleaned tag list and how many tags were changed or dropped."""
    out: list[str] = []
    changed = 0
    for t in tags:
        n = normalize_tag(t)
        if not n:
            changed += 1
            continue
        if n != t:
            changed += 1
        out.append(n)
    return out, changed


EM_DASH = "—"

_SEVERITY_WORDS = "critical|high|medium|low|info"

# "one" is excluded on purpose: as a count it is legitimate, but "one of", "no one" and
# "one-off" make it fire far more often than it is right.
_NUMBER_WORDS = (
    "two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirteen|fourteen|"
    "fifteen|sixteen|seventeen|eighteen|nineteen|twenty"
)

_CURRENCY = re.compile(r"\$\s*\d")

# The severity-adjacent branch deliberately matches SPELLED-OUT numbers only. Digits next to
# a severity word cannot be distinguished from a region or version token followed by a
# compound adjective ("us-east-1 high error rate", "Python 3.9 high-traffic functions",
# "Node 22 critical patches"), and this rule DROPS the narrative, so a false positive here
# silently deletes good prose. A digit claim like "2 critical findings" is still caught by
# the report-only count rule below, which is the correct failure direction.
_NUMBER_NEAR_SEVERITY = re.compile(
    rf"\b(?:{_NUMBER_WORDS})\b[\s-]*\b(?:{_SEVERITY_WORDS})\b"
    rf"|\b(?:{_SEVERITY_WORDS})\b[\s-]*\b(?:{_NUMBER_WORDS})\b",
    re.IGNORECASE,
)

# A count is a standalone number followed by a word. The lookarounds exclude a digit glued
# to a letter (IMDSv1, gp2, S3) or sitting in a dotted version (3.9, 1.28). "Node 22 runtime"
# is indistinguishable from a count by shape and is an accepted false positive, which is why
# this rule only reports.
# Known gaps, all in the permissive direction and left uncovered on purpose: percentages
# ("rose 15%"), decimal quantities ("the 1.2 TB volume"), hyphenated number words above
# twenty ("twenty-one instances"), and CVE ids followed by a word ("CVE-2024-1234 on the
# prod hosts" fires, because only the final "-1234" segment is checked against its own
# neighbors, and a trailing space after it looks exactly like a bare count). This one is
# report-only, same as the rest, and threat-scanner's prompt explicitly allows CVE ids in
# the narrative, so it is an accepted false positive rather than a bug. "twenty-two
# instances" fires only because "two" matches inside it, not because the compound is
# understood.
_BARE_COUNT = re.compile(
    rf"(?<![A-Za-z0-9.])\d+(?![A-Za-z0-9.])\s+\w"
    rf"|\b(?:{_NUMBER_WORDS})\b\s+\w",
    re.IGNORECASE,
)

_EM_DASH_RUN = re.compile(rf"\s*{EM_DASH}\s*")


def check_narrative(narrative: str | None) -> tuple[str | None, dict[str, int]]:
    """Apply the three narrative rules. Returns the repaired narrative and the counts.

    Rule 5 short-circuits: when it fires the narrative is dropped, so recording rules 6 and
    7 as well would inflate three counters for one bad sentence.
    """
    if not narrative:
        return narrative, {}

    if _CURRENCY.search(narrative) or _NUMBER_NEAR_SEVERITY.search(narrative):
        return None, {"narrative-numeric-claim": 1}

    violations: dict[str, int] = {}
    repaired = narrative

    if _BARE_COUNT.search(repaired):
        violations["narrative-count"] = 1

    if EM_DASH in repaired:
        violations["narrative-em-dash"] = 1
        repaired = _EM_DASH_RUN.sub(", ", repaired)

    return repaired, violations


# Every rule id this contract can record, enumerated in one place.
#
# NOTE: this module is not the only producer. `resource_audit.audit_resource_ids` writes into the
# same dict, merged by `AgentRun`'s model validator at construction. Register a rule from either
# producer here, and keep _RECORDING_FUNCTIONS in the test beside it in step.
#
# `contract_violations` is a bare dict on the run document, so a reader that aggregates it has to
# know each rule's denominator: the severity, merge and recommendation rules count once per
# finding, the narrative rules once per run. A reader cannot infer that from the value, and one
# that guesses reports a meaningless rate, so an aggregator is expected to fail loudly on a rule
# id it does not know rather than assume.
#
# That makes this set the contract's own published vocabulary, not a convenience: adding a rule
# without adding it here breaks such a reader the first time a real run carries the new rule. The
# test beside this module checks the module against the set in both directions, so it can neither
# record something unregistered nor register something it cannot record.
CONTRACT_RULES: frozenset[str] = frozenset(
    {
        # severity, per finding
        "severity-out-of-band",
        "severity-above-ceiling",
        "severity-above-finding-ceiling",
        "severity-pinned-finding",
        # merge integrity, per finding
        "unknown-finding-id",
        "finding-dropped",  # RETIRED, see RETIRED_RULES
        "tag-not-normalized",
        # narrative, once per run
        "narrative-numeric-claim",
        "narrative-count",
        "narrative-em-dash",
        # recommendation summary, per finding
        "recommendation-numeric-claim",
        "recommendation-em-dash",
        # resource ids, per finding. NOT recorded by this module: `resource_audit` produces it
        # and `AgentRun`'s model validator merges it in at construction, for every run. It is
        # registered here anyway because this set is the contract's whole published vocabulary,
        # and a reader aggregating `contract_violations` cannot tell which module wrote a rule.
        "resource-ids-foreign-service",
    }
)

#: Rule ids nothing can record any more, but which STORED runs may still carry.
#:
#: `finding-dropped` was retired with the model's `drop` verdict itself (#479). Dropping a finding
#: was the one thing the contract let the model do that no code bounded, and it was the exact lever
#: a prompt injection would pull, so the capability was removed rather than fenced. The measurement
#: that justified removing it rather than bounding it: across two independent production
#: accounts, every agent, 552 reviewed runs and 3,922 reviewed findings since 2026-06-01, the
#: model dropped NOTHING. Zero, in both. Re-measure with the contract-violations roll-up before
#: concluding otherwise.
#:
#: It stays in CONTRACT_RULES on purpose. That set is the vocabulary an aggregator needs to know,
#: and an aggregator reads stored run DOCUMENTS, not this source: a run written before the
#: retirement can still carry the key, and the roll-up refuses to guess a denominator for a rule id
#: it does not recognise. Removing it from the vocabulary would convert an old run into a hard
#: failure. So the registry keeps it and the orphan test excludes it.
RETIRED_RULES: frozenset[str] = frozenset({"finding-dropped"})


def check_recommendation(summary: str | None) -> tuple[str | None, dict[str, int]]:
    """Apply the recommendation rules. `None` means reject: the caller keeps the scanner's own
    summary, which the schema guarantees exists.

    The no-counts rule was enforced on `narrative`, a field apply_review can discard, and not on
    this one, which is copied onto the stored finding and reaches users through the dashboard
    detail view, the weekly brief and CSV export. Resource names and tags are authored by
    anyone who can create a resource in a scanned account, so the realistic worst case is
    injected text producing a misleading recommendation on a finding that keeps its real
    severity and evidence.

    The rule set is deliberately NARROWER than check_narrative's. Currency, a number beside a
    severity word, and em dashes fire on 0 of the 47 golden candidate summaries. `_BARE_COUNT`
    fires on 2 and would keep firing on retention periods, EOL years and runtime versions, which
    are the legitimate substance of a recommendation rather than a hallucinated total. Rejecting
    the model's wording on those would trade a real, frequent benefit against a rarer risk.

    Rejection falls back rather than blanking the field, which is why this is safe to apply to
    per-finding content at all: the scanner's draft is deterministic and Python-computed.
    """
    if not summary:
        return summary, {}

    # Short-circuits for the same reason check_narrative does: once the wording is discarded, a
    # style counter would be describing text nobody will ever see.
    if _CURRENCY.search(summary) or _NUMBER_NEAR_SEVERITY.search(summary):
        return None, {"recommendation-numeric-claim": 1}

    if EM_DASH in summary:
        return _EM_DASH_RUN.sub(", ", summary), {"recommendation-em-dash": 1}

    return summary, {}


class ReviewItem(Protocol):
    """One per-finding verdict. Structural, so each agent keeps its own pydantic model:
    the Field(description=...) text on those models is part of the tool schema sent to
    Bedrock, so flattening them into one shared model would change model behavior."""

    finding_id: str
    severity: Severity
    recommendation_summary: str
    tags: list[str]


class Review(Protocol):
    narrative: str
    finding_reviews: Sequence[ReviewItem]


@dataclass(frozen=True)
class ReviewOutcome:
    findings: list[Finding]
    narrative: str | None  # None when a rule dropped it
    violations: dict[str, int]  # rule id -> count; {} when the contract ran clean


def _bump(violations: dict[str, int], rule: str, by: int = 1) -> None:
    violations[rule] = violations.get(rule, 0) + by


def _with_warning(finding: Finding) -> Finding:
    """The finding with its scanner's warning appended to the summary, and `warning` cleared.

    Python adds it, after the review, so the model can neither drop nor reword it, and clearing the
    field keeps a second pass from adding it twice.
    """
    warning = finding.recommendation.warning
    if not warning:
        return finding
    summary = finding.recommendation.summary.rstrip()
    if not summary.endswith((".", "!", "?")):
        summary += "."
    rec = finding.recommendation.model_copy(
        update={"summary": f"{summary} {warning}", "warning": None}
    )
    return finding.model_copy(update={"recommendation": rec})


def _bump_candidate(agent_id: str, candidate: Finding) -> Finding:
    """Apply this agent's signal bump to ONE raw candidate that has no model verdict to merge, and
    add its warning.

    The single place that does this arithmetic, so `bump_candidates` and `apply_review`'s
    no-verdict branch cannot drift into two answers for the same situation: a candidate with no
    verdict, whether that is because Bedrock never ran, Bedrock failed, or the review cap left
    this finding unread.

    Honours `SEVERITY_PINNED_TAGS` first: a coverage/summary finding's severity is a property of
    how the scanner built it, not something either the model or this mechanical bump may move.
    """
    if SEVERITY_PINNED_TAGS.intersection(candidate.tags):
        return _with_warning(candidate)
    steps, cap = signal_bumps(agent_id, candidate)
    if steps <= 0:
        return _with_warning(candidate)
    bounds = [b for b in (cap, MAX_SEVERITY.get(agent_id), finding_ceiling(candidate)) if b]
    limit = min(bounds, key=lambda s: RANK[s]) if bounds else "critical"
    bumped = bump_severity(candidate.severity, steps, cap=limit)
    if RANK[bumped] <= RANK[candidate.severity]:
        return _with_warning(candidate)
    return _with_warning(candidate.model_copy(update={"severity": bumped}))


def bump_candidates(agent_id: str, candidates: list[Finding]) -> list[Finding]:
    """Apply the signal bumps and warnings to raw candidates, for the paths that never reach
    `apply_review`.

    Two of them exist in every runner: Bedrock failed (`[LLM_FALLBACK]`), and the run was asked
    for `--no-llm`. Both ship `findings = candidates` untouched. Once the bump moved out of the
    prompt and into the contract, those paths would silently under-grade every signalled finding
    by a band, and a fallback run looks exactly like a normal one from the outside.

    Returns new findings; the input list is not mutated.
    """
    return [_bump_candidate(agent_id, c) for c in candidates]


def apply_review(agent_id: str, candidates: list[Finding], review: Review) -> ReviewOutcome:
    """Merge the LLM verdicts onto the candidates, repairing what the contract can repair.

    This absorbs the apply_review that used to be duplicated byte for byte in all eight
    agents. It is the only consumer of a review and it already holds every input the rules
    need, so enforcing here makes the contract unbypassable by construction.
    """
    violations: dict[str, int] = {}

    by_id = {r.finding_id: r for r in review.finding_reviews}
    candidate_ids = {c.finding_id for c in candidates}
    unknown = sum(1 for r in review.finding_reviews if r.finding_id not in candidate_ids)
    if unknown:
        _bump(violations, "unknown-finding-id", unknown)

    out: list[Finding] = []
    for c in candidates:
        r = by_id.get(c.finding_id)
        if r is None:
            # No verdict for this candidate. threat-scanner is the only agent that caps its
            # review (`_LLM_REVIEW_CAP` in its agent.py), so on a real capped run this is the
            # common case, not an edge case: a candidate past the cap never reaches the model at
            # all. Treat it exactly like the `--no-llm` and `[LLM_FALLBACK]` paths, which call
            # `bump_candidates` for the same reason, so the SAME finding does not carry two
            # different severities depending on whether Bedrock happened to succeed. Not counted
            # as a contract violation: a missing verdict is not model misbehavior.
            out.append(_bump_candidate(agent_id, c))
            continue
        if SEVERITY_PINNED_TAGS.intersection(c.tags):
            # Pinned, not clamped: the scanner's severity is the answer, whatever the model said.
            severity = c.severity
            if r.severity != c.severity:
                _bump(violations, "severity-pinned-finding")
        else:
            steps, cap = signal_bumps(agent_id, c)
            severity, fired = clamp_severity(
                agent_id,
                c.severity,
                r.severity,
                ceiling_for_finding=finding_ceiling(c),
                bump_steps=steps,
                bump_cap=cap,
            )
            for rule in fired:
                _bump(violations, rule)

        model_tags = [t for t in r.tags if not t.lower().startswith(RUNNER_OWNED_TAG_PREFIXES)]
        tags, changed = normalize_tags(model_tags)
        if changed:
            _bump(violations, "tag-not-normalized", changed)
        for t in c.tags:
            if t.startswith(RUNNER_OWNED_TAG_PREFIXES) and t not in tags:
                tags.append(t)

        # The model's wording is checked before it is stored, not after. A rejected summary
        # or blank one falls back to the candidate's own, so the finding always keeps an actionable
        # recommendation and the rest of this verdict (severity, tags) still applies.
        summary, rec_violations = check_recommendation(r.recommendation_summary)
        for rule, n in rec_violations.items():
            _bump(violations, rule, n)
        if summary is None or not summary.strip():
            summary = c.recommendation.summary

        rec = c.recommendation.model_copy(update={"summary": summary})
        merged = c.model_copy(update={"severity": severity, "recommendation": rec, "tags": tags})
        out.append(_with_warning(merged))

    narrative, narrative_violations = check_narrative(review.narrative)
    violations.update(narrative_violations)

    return ReviewOutcome(findings=out, narrative=narrative, violations=violations)
