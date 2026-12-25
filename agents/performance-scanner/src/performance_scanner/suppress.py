# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Performance Scanner suppressions (thin wrapper around shared factory).

Usage:
    python -m performance_scanner.suppress list --bucket opsybots-agent-findings
    python -m performance_scanner.suppress add perf-rds-cpu-saturation-us-east-1 \\
        --reason "batch job, expected saturation window" --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Performance Scanner suppressions CLI")


if __name__ == "__main__":
    main()
