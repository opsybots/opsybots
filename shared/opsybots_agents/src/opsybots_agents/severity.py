# SPDX-License-Identifier: Apache-2.0
"""Shared severity helpers. Each agent supplies its own rubric on top of these primitives."""

from __future__ import annotations

from dataclasses import dataclass

from .schema import Severity

ORDER: list[Severity] = ["info", "low", "medium", "high", "critical"]
RANK = {s: i for i, s in enumerate(ORDER)}

# Metadata key by which a SCANNER declares the highest severity a specific finding may reach,
# whatever the model says (#190 follow-up). `output_contract.finding_ceiling` reads it back
# during review and `clamp_severity` enforces it; it is defined at this layer, below the output
# contract, so `Rubric` can stamp it without importing the module that consumes it.
#
# It exists because the agent-wide MAX_SEVERITY cannot express a per-check bound. iam-auditor
# legitimately reaches critical for `iam:PassRole` on `Resource:*`, and sunset-scanner for a
# blocked runtime, so capping either agent whole would suppress real findings. The ceiling has
# to be per finding, and the scanner is the only thing that knows it.
SEVERITY_CEILING_KEY = "severity_ceiling"

#: The highest severity a resource COUNT may reach on its own, regardless of a check's ceiling.
#:
#: `critical` does not mean "a lot of this"; it means this account is in danger now, and
#: deciding that takes the production and regulated context the review step judges and a scanner
#: counting resources does not have. Without this bound, three databases with backups off would
#: draft `critical` on nothing but arithmetic, and the delta clamp would then anchor the model
#: to it. A check whose base already sits at this cap is count-insensitive by construction,
#: which is why those declare `widespread=None`.
ESCALATION_CAP: Severity = "high"


def bump_severity(base: Severity, levels: int = 1, *, cap: Severity = "critical") -> Severity:
    idx = RANK[base]
    cap_idx = RANK[cap]
    return ORDER[min(idx + levels, cap_idx)]


def max_severity(*severities: Severity) -> Severity:
    if not severities:
        return "info"
    return max(severities, key=lambda s: RANK[s])


@dataclass(frozen=True)
class Rubric:
    """One posture check's severity band: where it starts, what moves it, and where it stops.

    For agents whose findings are CONFIGURATION GAPS rather than a measurable quantity. The
    dollar-banded agents (cost-watchdog, commitment-scanner) and the time-banded one
    (sunset-scanner) already have a continuous magnitude to map, so they band it directly; a
    check like "this bucket has no versioning" has no such number, and before #319 that meant
    reliability-scanner and performance-scanner drafted every severity as a bare string
    constant. A constant draft is worse than it sounds, because the output contract's delta
    clamp is anchored to it: plus or minus two levels off a constant `low` spans `info..high`,
    so the clamp bounded nothing about the account and the severity a customer saw was in
    practice produced entirely by the LLM.

    The three fields restore deterministic control at three points, and each agent's severity.py
    holds the table of instances.
    """

    #: The severity at a SINGLE affected resource.
    base: Severity
    #: The highest severity this check can justify in the worst real account, stamped onto the
    #: finding by `with_ceiling` so the output contract enforces it against the model.
    #:
    #: Not free: every level a ceiling removes is a level the model can no longer use for the
    #: production and regulated context it is there to judge. Set it to the worst DEFENSIBLE
    #: case, never to the worst observed one.
    ceiling: Severity
    #: The count at which the same gap stops reading as one neglected resource and starts
    #: reading as an absent practice. Reaching it moves the draft up one level. None means count
    #: carries no signal for this check, which is a claim about the check and should say why.
    widespread: int | None
    #: Why this check stops where it does. Read by nobody at runtime and by everybody in review.
    why_ceiling: str

    def severity(self, count: int, *, acute: bool = False) -> Severity:
        """The draft severity for `count` affected resources.

        `acute` is for checks where the scanner holds a per-resource measurement showing the gap
        is at its worst end: a one-day backup window rather than a six-day one, a p95 CPU at 97%
        rather than 81%. It escalates the same single level a widespread count does, and the two
        do not stack. Severity is a five-point scale and the scanner knows two things (how many,
        and how bad the worst one is); pretending those compose into a two-level move claims
        resolution the inputs do not have. Anything past one level is the model's contextual
        judgment, bounded by `ceiling`.
        """
        if not (acute or (self.widespread is not None and count >= self.widespread)):
            return self.base
        cap = self.ceiling if RANK[self.ceiling] < RANK[ESCALATION_CAP] else ESCALATION_CAP
        # max_severity guards the escalation against ever moving DOWNWARD, which is what a naive
        # bump would do for a check whose base already sits above the cap.
        return max_severity(self.base, bump_severity(self.base, 1, cap=cap))

    def with_ceiling(self, metadata: dict) -> dict:
        """Attach this check's ceiling to the scanner's existing metadata signals.

        The scanner is the only thing that knows a check is definitionally bounded, so the
        ceiling travels with the finding rather than living in an agent-wide table.
        """
        return {**metadata, SEVERITY_CEILING_KEY: self.ceiling}
