# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Cost Watchdog suppressions (thin wrapper around shared factory).

Usage:
    python -m cost_watchdog.suppress list --bucket opsybots-agent-findings
    python -m cost_watchdog.suppress add cw-eip-unassociated-us-east-1 \\
        --reason "Hold for tenant re-onboarding" --bucket opsybots-agent-findings
    python -m cost_watchdog.suppress add cw-elb-idle-us-east-1 \\
        --resource-ids "arn1,arn2" --reason "Pentest LBs" --bucket ...
    python -m cost_watchdog.suppress remove cw-eip-unassociated-us-east-1 --bucket opsybots-agent-findings
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Cost Watchdog suppressions CLI")


if __name__ == "__main__":
    main()
