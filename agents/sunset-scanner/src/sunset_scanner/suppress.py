# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Sunset Scanner suppressions (thin wrapper around shared factory).

Usage:
    python -m sunset_scanner.suppress list --bucket opsybots-agent-findings
    python -m sunset_scanner.suppress add sun-rds-ca-expiry-rds-ca-2019-us-east-1 \\
        --reason "cert rotation scheduled in the March change window" --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Sunset Scanner suppressions CLI")


if __name__ == "__main__":
    main()
