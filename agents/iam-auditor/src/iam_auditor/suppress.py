# SPDX-License-Identifier: Apache-2.0
"""CLI for managing IAM Auditor suppressions (thin wrapper around shared factory).

Usage:
    python -m iam_auditor.suppress list --bucket opsybots-agent-findings
    python -m iam_auditor.suppress add iam-roles-cross-account-no-externalid \\
        --reason "SecureFrame trust accepted for compliance" --bucket opsybots-agent-findings
    python -m iam_auditor.suppress add iam-roles-stale-human-managed \\
        --resource-ids "role-A,role-B" --reason "Pending Q3 cleanup"
    python -m iam_auditor.suppress remove iam-mfa-orphans --bucket opsybots-agent-findings
"""

from opsybots_agents.suppress_cli import build_main

from . import AGENT_ID

main = build_main(AGENT_ID, description="IAM Auditor suppressions CLI")


if __name__ == "__main__":
    main()
