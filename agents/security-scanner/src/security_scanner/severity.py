# SPDX-License-Identifier: BUSL-1.1
"""Guardrail Auditor v0.1 severity rubric.

Risk-based, capped at critical (like IAM Auditor — security findings can legitimately be
existential). PHI-bump (+1, capped at critical) for any finding whose `metadata.phi_signal`
is true (resource name/tags match patterns suggesting PHI containment).
"""

from __future__ import annotations

import re

from opsybots_agents.schema import Severity
from opsybots_agents.severity import bump_severity

PHI_NAME_PATTERN = re.compile(
    r"(phi|hl7|patient|medical|census|hhs|doc[-_]?mgmt|document[-_]?manager|"
    r"archives|chart|encounter|visit|claim|hipaa)",
    re.IGNORECASE,
)


def looks_phi_adjacent(name_or_tag: str) -> bool:
    """Heuristic: the resource name or tag suggests it contains/processes PHI."""
    return bool(PHI_NAME_PATTERN.search(name_or_tag or ""))


def bump_for_phi(base: Severity) -> Severity:
    """PHI-adjacent findings bump 1 level, capped at critical."""
    return bump_severity(base, 1, cap="critical")


def severity_for_data_exposure(*, public: bool, sensitive_port: bool, on_phi: bool) -> Severity:
    """Network-exposure rubric. The PHI bump applies on top via bump_for_phi when called."""
    if public and sensitive_port:
        return "critical" if on_phi else "high"
    if public:
        return "high" if on_phi else "medium"
    if sensitive_port:
        return "medium"
    return "low"
