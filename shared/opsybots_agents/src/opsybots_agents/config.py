# SPDX-License-Identifier: Apache-2.0
"""Per-deployment configuration sourced from the environment."""

from __future__ import annotations

import os

# Used when ORG_CONTEXT is unset. Deliberately generic — it makes no compliance
# assumptions; a regulated org (e.g. HIPAA) sets its own via ORG_CONTEXT.
DEFAULT_ORG_CONTEXT = "an organization running on AWS"


def org_context() -> str:
    """Short description of the organization being scanned.

    Woven into each agent's system prompt so the LLM's risk / compliance
    reasoning fits the deployment. Set ORG_CONTEXT per deployment, e.g.
    "Acme Health — a HIPAA-regulated telehealth platform".
    """
    return os.environ.get("ORG_CONTEXT") or DEFAULT_ORG_CONTEXT
