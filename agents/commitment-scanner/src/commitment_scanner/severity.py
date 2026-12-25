# SPDX-License-Identifier: Apache-2.0
"""Commitment Scanner severity rubric. Dollar-banded like cost-watchdog, and capped at `high`
for the same reason. There is NO compliance or prod bump: these are purchasing-posture
opportunities and waste, judged purely on the monthly dollars at stake.

**Capped at `high` (#300).** This agent and cost-watchdog are the two cost-pillar agents and
the dashboard sums them, so their bands must agree; they did not. cost-watchdog's docstring
already declared no cost finding critical-tier while both files returned `critical` above
$500/mo, and on a live account this made an RI-utilization finding the ONLY deterministic
critical in the whole fleet, outranking every security finding in the same sorted list.
Severity is one scale shared by all nine agents, so `critical` has to mean the same thing
whoever emitted it, and a dollar figure is an opportunity rather than an emergency.

Enforced here AND as `MAX_SEVERITY["commitment-scanner"]` in
`opsybots_agents.output_contract`; the band alone is not a cap, since the LLM may move a
finding within its permitted delta.
"""

from __future__ import annotations

from opsybots_agents.schema import Severity


def severity_from_monthly_usd(monthly_usd: float) -> Severity:
    if monthly_usd >= 100:
        return "high"
    if monthly_usd >= 25:
        return "medium"
    if monthly_usd > 0:
        return "low"
    return "info"
