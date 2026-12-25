# SPDX-License-Identifier: Apache-2.0
"""CLI for managing Guardrail Auditor suppressions (thin wrapper around shared factory).

Usage:
    python -m security_scanner.suppress list --bucket opsybots-agent-findings
    python -m security_scanner.suppress add sec-sg-broad-internet-us-east-1 \\
        --reason "Palo Alto firewall mgmt VPC, intentional" --expires 1y
    python -m security_scanner.suppress remove sec-ec2-imdsv1-us-east-1 --bucket ...
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Guardrail Auditor suppressions CLI")


if __name__ == "__main__":
    main()
