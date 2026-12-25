# SPDX-License-Identifier: Apache-2.0
"""Reliability Scanner severity rubric (#319).

Before this module every draft severity in the agent was a hardcoded string literal at the
scanner call site. That is worse than it sounds, because the output contract's delta clamp is
anchored to the DRAFT: ±2 off a constant `low` spans `info..high`, so the clamp bounded nothing
about the customer's account and the severity a customer saw was in practice produced entirely
by the LLM. #300's draft-vs-final diff measured it, and this agent moved most of any in the
fleet: 5 of 8 findings regraded, all upward, twice at the full +2.

The machinery is `opsybots_agents.severity.Rubric`, shared with performance-scanner; this module
is only the table of instances. Read `Rubric` for what base / widespread / ceiling each mean.

What the table is FOR is comparability. Every base here is close to the constant it replaced,
because those were defensible one at a time. What they were not was comparable, because they
lived in six different files and nothing put them side by side. Collected, the scale can be
argued about: whether a volume with no snapshot really belongs two levels under a database
with no backups is now a question with one place to answer it.

The ceilings are the half that closes the golden set's `rel-cfn-no-termination-protection` gap.
The prompt's rubric put that check at `low` and then let the prod and compliance bumps STACK,
which is how a guardrail gap reached `high`, above findings describing something already broken.
The ceiling says a gap that needs someone to deliberately run `delete-stack` is a missing
guardrail rather than an active risk, whatever else is true about the account.
"""

from __future__ import annotations

from opsybots_agents.severity import Rubric

# --- Recoverability: the data is gone and there is nothing to restore from -------------------

RDS_BACKUPS_DISABLED = Rubric(
    base="high",
    ceiling="critical",
    # None because the base already sits at ESCALATION_CAP: one database with automated backups
    # off is high on its own, and finding four of them does not make any single one worse. What
    # it makes more likely is that one of them is production, and that is the review step's
    # judgment to make, not arithmetic's.
    widespread=None,
    why_ceiling=(
        "A production or regulated database with automated backups off has no recovery path at "
        "all, which is the definition of the critical tier."
    ),
)

RDS_BACKUPS_SHORT = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "The recovery window is narrow, not absent. Short of critical because a restore point "
        "still exists."
    ),
)

DYNAMODB_PITR_DISABLED = Rubric(
    base="medium",
    ceiling="high",
    widespread=20,
    why_ceiling=(
        "No continuous recovery after a bad write, but tables are usually rebuildable from an "
        "upstream source and on-demand backups may still exist."
    ),
)

EFS_BACKUP_DISABLED = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling="A file system with no managed recovery point, same shape as PITR being off.",
)

EBS_NO_SNAPSHOT = Rubric(
    base="low",
    ceiling="high",
    widespread=25,
    why_ceiling=(
        "Starts low because not every attached volume holds data worth keeping, but an account "
        "with no snapshot discipline at all over data-bearing volumes genuinely reaches high."
    ),
)

# --- Availability: one failure takes something offline ---------------------------------------

RDS_SINGLE_AZ = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "An AZ outage means downtime and a slower manual recovery, not data loss. The critical "
        "tier belongs to findings with no recovery path."
    ),
)

ELASTICACHE_NO_FAILOVER = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling="A cache node loss degrades or drops traffic; the backing store survives it.",
)

ASG_SINGLE_POINT = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling="Capacity loss without redundancy is downtime, not an unrecoverable state.",
)

ELB_SINGLE_AZ = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling="The load balancer is a single point of failure for reachability only.",
)

# --- Change safety: nothing breaks until somebody runs a destructive command ------------------
#
# These four are the reason the ceiling mechanism exists. They describe a MISSING GUARDRAIL, and
# a missing guardrail is not an active risk: the account is fine until a human or a pipeline
# issues a delete. Left uncapped, the prod and compliance bumps stack on top of an already-low
# base and land a stack without termination protection on `high`, above findings that describe
# something already wrong.

RDS_NO_DELETION_PROTECTION = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "Higher base and ceiling than its three siblings because the resource destroyed is a "
        "database, and an accidental drop of one is not recoverable from the guardrail's absence."
    ),
)

ELB_NO_DELETION_PROTECTION = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling="A deleted load balancer costs an endpoint and its listener config, and is rebuildable.",
)

DYNAMODB_NO_DELETION_PROTECTION = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling=(
        "Capped with the other guardrails rather than with the data findings: the table's "
        "recoverability is what PITR and backups measure, and those are separate checks."
    ),
)

CFN_NO_TERMINATION_PROTECTION = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling=(
        "Deleting a root stack destroys everything it manages at once, which is why it is not "
        "`info`, but it takes a deliberate delete-stack to happen. The golden set records the "
        "model grading this `high` off the old constant draft; the ceiling is what stops it."
    ),
)

# --- Fault tolerance: failures are absorbed rather than dropped -------------------------------

SQS_NO_DLQ = Rubric(
    base="medium",
    ceiling="high",
    widespread=20,
    why_ceiling=(
        "A poison message is retried until it expires and is then silently lost, so this is real "
        "data loss, bounded by the fact that it takes a repeatedly-failing consumer to trigger."
    ),
)

LAMBDA_NO_FAILURE_HANDLING = Rubric(
    base="low",
    ceiling="high",
    # Still None, and for the SAME reason as before #322: the number of flagged functions carries
    # no severity signal, because the check only applies to async-invoked ones. What changed is
    # that the scanner can now confirm a subset of those from the resource policy, so the signal
    # moved to `acute` (see scan_lambda_dlq): at least one CONFIRMED async-invoked function is
    # positive evidence that something is being dropped, where a count of 187 flagged functions
    # never was. A function the scanner cannot classify stays unknown and never raises severity.
    widespread=None,
    why_ceiling=(
        "Base stays `low` because zero confirmed async-invoked functions means the check may not "
        "apply at all, which is the honest default. It reaches `high` rather than capping lower "
        "because a production function silently dropping failed events is a real data-loss path, "
        "and the confirmation now makes that a claim the scanner can support."
    ),
)

# --- OpsyBots' own resources ------------------------------------------------------------------

OPSYBOTS_OWN = Rubric(
    base="info",
    ceiling="info",
    widespread=None,
    why_ceiling=(
        "OpsyBots created the resource and its next update would undo any change, so there is no "
        "gap here for the customer to close, however many there are."
    ),
)
