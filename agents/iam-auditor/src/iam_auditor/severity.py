# SPDX-License-Identifier: BUSL-1.1
"""IAM Auditor severity rubric (v0.1).

Unlike Cost Watchdog, IAM findings don't translate to a $/mo number, so the rubric is risk-based.

Tiers:
- critical: stale credentials with admin power, or root-account exposure (root keys, MFA disabled,
  unrestricted external trust on a privileged role)
- high:     standing risks on active human or privileged service principals — keys >365d, cross-account
  trust without ExternalId, wildcard `*:*` on attached policies, MFA-less console users
- medium:   stale users >90d (no admin), keys 180-365d, inline `*` policies on non-privileged roles,
  unattached customer policies (cleanup), role unused >180d (non-admin)
- low:      orphan virtual MFA devices, unused customer-managed policies <30d old, individual unused
  service-linked roles
- info:     inventory snapshots (group maps, IdP inventory, SCP coverage)

Compliance bump: any finding touching root, cross-account trust, or wildcard admin gets +1 severity
(capped at critical) and `metadata.compliance_signal=true`. Applied AFTER the base rubric.
"""

from __future__ import annotations

from opsybots_agents.schema import Severity
from opsybots_agents.severity import bump_severity


def bump_severity_for_compliance_signal(base: Severity) -> Severity:
    """Compliance-adjacent findings (root, cross-account trust, wildcard admin) bump 1 level,
    capped at critical (NOT high — these are the highest-stakes findings the agent produces)."""
    return bump_severity(base, 1, cap="critical")


def severity_for_key_age(days: int, *, on_admin_principal: bool = False) -> Severity:
    """Access-key-age rubric. Admin principals get a one-level bump because of blast radius."""
    if days >= 730:
        base: Severity = "critical" if on_admin_principal else "high"
    elif days >= 365:
        base = "high" if on_admin_principal else "medium"
    elif days >= 180:
        base = "medium" if on_admin_principal else "low"
    else:
        base = "info"
    return base


def severity_for_stale_user(
    days_since_last_use: int | None, *, has_admin: bool = False
) -> Severity:
    """Stale-user rubric. `None` means a console-enabled user has never logged in."""
    d = days_since_last_use if days_since_last_use is not None else 10_000
    if d >= 365:
        return "high" if has_admin else "medium"
    if d >= 180:
        return "medium" if has_admin else "low"
    if d >= 90:
        return "low"
    return "info"


def severity_for_stale_role(
    days_since_last_use: int | None, *, has_admin: bool = False
) -> Severity:
    d = days_since_last_use if days_since_last_use is not None else 10_000
    if has_admin and d >= 90:
        return "high"
    if d >= 365:
        return "medium"
    if d >= 180:
        return "low"
    return "info"
