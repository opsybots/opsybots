# SPDX-License-Identifier: Apache-2.0
"""Cost Watchdog severity rubric: `$/mo` waste bands, capped at `high`.

**No cost finding is critical-tier**, and that is now true of the bands themselves rather than
only of the compliance bump (#300). The docstring here claimed it while the top band returned
`critical` above $500/mo, so the claim was false for any single waste item over that line.

The reason for the cap is cross-agent, not local. Severity is one scale shared by all nine
agents: the dashboard sorts and rolls up across pillars, so `critical` has to mean the same
thing whichever agent emitted it. A dollar figure is an OPPORTUNITY, and ranking "you are
wasting $600/mo" above a public snapshot or `iam:PassRole` on `Resource:*` in the same list is
not a judgment the product should make on the customer's behalf. Cost findings still lead their
own pillar, where they are ranked against each other and the dollars order them fine.

The cap is enforced in TWO places and needs both: here, and as `MAX_SEVERITY["cost-watchdog"]`
in `opsybots_agents.output_contract`. Capping only the band leaves the LLM free to bump a
`high` draft to `critical`, which is inside its permitted delta.
"""

from __future__ import annotations

from opsybots_agents.schema import Severity
from opsybots_agents.severity import bump_severity


def severity_from_active_waste(monthly_usd: float) -> Severity:
    if monthly_usd >= 100:
        return "high"
    if monthly_usd >= 25:
        return "medium"
    if monthly_usd > 0:
        return "low"
    return "info"


def bump_severity_for_compliance_signal(base: Severity) -> Severity:
    """Compliance-adjacent findings (e.g., infinite-retention logs) bump 1 level, capped at high."""
    return bump_severity(base, 1, cap="high")
