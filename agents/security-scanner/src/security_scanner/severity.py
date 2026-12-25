# SPDX-License-Identifier: Apache-2.0
"""Guardrail Auditor v0.1 severity rubric.

Risk-based, capped at critical (like IAM Auditor, since security findings can legitimately be
existential). A finding whose resource name or tags match `looks_phi_adjacent` records
`metadata.phi_signal=true`, and output_contract adds one band for it (capped at critical) on a
reviewed run and a fallback run alike. So a scanner drafts the rubric's base and never raises it
for the name itself: a draft raised by hand counted the name twice on a fallback run.
"""

from __future__ import annotations

import re


PHI_NAME_PATTERN = re.compile(
    r"(phi|hl7|patient|medical|census|hhs|doc[-_]?mgmt|document[-_]?manager|"
    r"archives|chart|encounter|visit|claim|hipaa)",
    re.IGNORECASE,
)


def looks_phi_adjacent(name_or_tag: str) -> bool:
    """Heuristic: the resource name or tag suggests it contains/processes PHI."""
    return bool(PHI_NAME_PATTERN.search(name_or_tag or ""))
