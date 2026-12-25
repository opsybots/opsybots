# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Quantum Scanner suppressions (thin wrapper around shared factory).

Usage:
    python -m quantum_scanner.suppress list --bucket opsybots-agent-findings
    python -m quantum_scanner.suppress add <finding_id> --reason "..." --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Quantum Scanner suppressions CLI")


if __name__ == "__main__":
    main()
