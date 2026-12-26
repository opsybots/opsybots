# SPDX-License-Identifier: Apache-2.0
"""Performance Scanner severity rubric (#319).

The machinery is `opsybots_agents.severity.Rubric`, shared with reliability-scanner; this module
is only the table of instances plus the thresholds that decide `acute`. Read `Rubric` for what
base / widespread / ceiling each mean, and why a constant draft severity left the output
contract's delta clamp bounding nothing.

**The split that matters here is measured versus posture.** Half this agent's checks report an
observed runtime condition: a p95 CPU figure, a count of throttled requests, the age of the
oldest queued message. The other half report a configuration opinion: no auto scaling target, no
stage caching, no CDN. Before this module both drafted a flat `medium` or `low`, so a database
at 97% CPU and one at 81% were the same finding, and #300 measured the consequence: 4 of 6
findings regraded by the model, all upward.

So the measured checks take their escalation from the MEASUREMENT (`acute`, thresholds below)
rather than from how many resources tripped, which is the more honest reading: one database
pinned at 97% is worse than five sitting at 81%. The posture checks have no measurement and
escalate on count, which for them is the only signal there is.

**Ceilings here mostly restate the agent-wide cap.** `MAX_SEVERITY["performance-scanner"]` is
already `high` (performance findings never reach critical; that tier belongs to data-risk and
single-point-of-failure findings owned by other agents), so a `high` ceiling below is
documentation rather than enforcement. The one that does real work is CLOUDFRONT_ABSENT's `low`,
which holds a piece of advice down where the golden set says it belongs.
"""

from __future__ import annotations

from opsybots_agents.severity import Rubric

# Thresholds separating "this measurement tripped the scanner" from "this measurement is at its
# worst end". They sit here rather than beside the detection thresholds in scanners/ because
# what they mean is a severity judgment, not a detection one.

#: p95 CPU at which a database is not merely busy but has no headroom left at all.
RDS_CPU_ACUTE_PCT = 90.0
#: Throttled DynamoDB requests over the lookback that make this sustained rather than a blip.
DYNAMODB_THROTTLE_ACUTE_EVENTS = 1000
#: Seconds an SQS message has waited when consumers are not merely behind but losing ground.
SQS_BACKLOG_ACUTE_SECONDS = 3600
#: CPU credit balance at which a burstable instance is fully starved, not just running low.
EC2_CREDIT_ACUTE_BALANCE = 0.0


# --- Measured: an observed runtime condition, escalating on the measurement -------------------

RDS_CPU_SATURATION = Rubric(
    base="medium",
    ceiling="high",
    # Count is a weak signal for a measured check, so it is set well above the acute threshold's
    # sensitivity: five saturated databases is a capacity problem even if none is at the cliff.
    widespread=5,
    why_ceiling=(
        "Sustained CPU saturation degrades latency and can stall a workload, but it is a "
        "capacity problem with a known fix rather than a data-loss or availability emergency."
    ),
)

DYNAMODB_THROTTLING = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "Throttled requests are real failures the caller sees, bounded by retry behaviour and "
        "by the fix being a capacity or key-design change rather than a recovery."
    ),
)

LAMBDA_THROTTLE_TIMEOUT = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "Concurrency throttles drop invocations outright. Capped with the rest of the pillar; "
        "whether those invocations were recoverable is reliability-scanner's question."
    ),
)

EC2_BURST_CREDIT = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "A starved burstable instance is throttled to its baseline, which is slow rather than "
        "unavailable, and the fix is a credit-mode or instance-type change."
    ),
)

SQS_BACKLOG = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    why_ceiling=(
        "A growing backlog means work is late, and late work becomes lost work only once "
        "messages reach their retention limit, which is a further step this check does not see."
    ),
)

CO_UNDERPROVISIONED = Rubric(
    base="medium",
    ceiling="high",
    widespread=5,
    # No `acute` for this one on purpose. Compute Optimizer's `performanceRisk` is the risk that
    # the RECOMMENDED size will not meet the workload's needs, not a measure of how badly the
    # current size is failing it, so escalating on it would read the field backwards.
    why_ceiling=(
        "AWS has observed utilization exceeding the current size, which is evidence rather than "
        "opinion, but it describes headroom rather than an outage."
    ),
)

# --- Posture: a configuration gap with no observed load pressure, escalating on count ---------

ASG_NO_HEADROOM = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling=(
        "Nothing is wrong until load rises. A group that cannot grow is a risk under load, and "
        "the pillar reserves its upper tiers for load that has actually arrived."
    ),
)

ECS_NO_AUTOSCALING = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling="Same shape as the ASG case: a prediction about load, not a report of it.",
)

DYNAMODB_NO_AUTOSCALING = Rubric(
    base="low",
    ceiling="medium",
    widespread=10,
    why_ceiling=(
        "Provisioned capacity without auto scaling throttles once a spike exceeds it, which is "
        "a risk this check cannot show has been realised. When it has, the throttling check "
        "fires separately and carries the higher band."
    ),
)

APIGW_NO_CACHING = Rubric(
    base="low",
    ceiling="medium",
    widespread=20,
    why_ceiling=(
        "Caching is deliberately off for most APIs, since a cached response is wrong for "
        "anything write-through or per-user. Only reaches medium where it is widespread enough "
        "to suggest nobody considered it."
    ),
)

CLOUDFRONT_ABSENT = Rubric(
    base="low",
    ceiling="low",
    # None, and the tightest ceiling in either agent, because this is the one check in the fleet
    # that reports no defect at all: serving an origin directly is a legitimate architecture,
    # and the finding is advice. The golden set independently bands it `info..low`. Counting
    # more origins does not make good advice into a problem.
    widespread=None,
    why_ceiling=(
        "Advice, not a defect. Anything above `low` would put an architectural preference into "
        "the same sorted list as findings describing something broken."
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
