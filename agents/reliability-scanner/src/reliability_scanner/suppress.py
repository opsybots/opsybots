# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Reliability Scanner suppressions (thin wrapper around shared factory).

Usage:
    python -m reliability_scanner.suppress list --bucket opsybots-agent-findings
    python -m reliability_scanner.suppress add rel-rds-backups-disabled-us-east-1 \\
        --reason "dev-only sandbox db, intentional" --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Reliability Scanner suppressions CLI")


if __name__ == "__main__":
    main()
