# SPDX-License-Identifier: Apache-2.0
"""CLI for managing drift-watcher suppressions (thin wrapper around shared factory)."""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="Drift Watcher suppressions CLI")


if __name__ == "__main__":
    main()
