# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Threat Digest suppressions (thin wrapper around shared factory).

Usage:
    python -m threat_scanner.suppress list --bucket opsybots-agent-findings
    python -m threat_scanner.suppress add threat-gd-abc123 \\
        --reason "known vendor scanner, expected" --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Threat Digest suppressions CLI")


if __name__ == "__main__":
    main()
