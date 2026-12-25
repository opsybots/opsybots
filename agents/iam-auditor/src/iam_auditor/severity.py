# SPDX-License-Identifier: Apache-2.0
"""IAM Auditor severity rubric (v0.1).

Unlike Cost Watchdog, IAM findings don't translate to a $/mo number, so the rubric is risk-based.

Tiers:
- critical: console users with admin power not signed in for over 90 days, or root-account
  exposure (root keys, MFA disabled, unrestricted external trust on a privileged role)
- high:     standing risks on active human or privileged service principals: access keys >365d on
  admin principals, cross-account trust without ExternalId, wildcard `*:*` on attached policies,
  MFA-less console users
- medium:   console users without admin not signed in for over 90 days, access keys >180d on
  non-admin principals (any age) and 180-365d on admin ones, inline `*` policies on non-privileged
  roles, unattached customer policies (cleanup), roles unused >180d (admin-equivalent or not), a
  weak or missing password policy, an old root signing certificate
- low:      orphan virtual MFA devices, unused customer-managed policies <30d old, individual unused
  service-linked roles
- info:     inventory snapshots (group maps, IdP inventory, SCP coverage)

Compliance bump: any finding touching root, cross-account trust, wildcard admin, the account
password policy, or a stale credential with admin power gets +1 severity (capped at critical) and
`metadata.compliance_signal=true`. Applied AFTER the base rubric, in output_contract, on a reviewed
run and a fallback run alike, so these functions return the rubric line's BASE and nothing more:
a draft above or below its line would show one grade with a review and another without.
"""

from __future__ import annotations

from opsybots_agents.schema import Severity
from opsybots_agents.severity import bump_severity


def bump_severity_for_compliance_signal(base: Severity) -> Severity:
    """Compliance-adjacent findings (root, cross-account trust, wildcard admin) bump 1 level,
    capped at critical (NOT high — these are the highest-stakes findings the agent produces)."""
    return bump_severity(base, 1, cap="critical")


def severity_for_key_age(days: int, *, on_admin_principal: bool = False) -> Severity:
    """Access-key-age BASE. Only an admin key past a year has a line above medium; the admin
    compliance signal adds its band in code."""
    if days < 180:
        return "info"
    if on_admin_principal and days >= 365:
        return "high"
    return "medium"


def severity_for_stale_user(
    days_since_last_use: int | None, *, has_admin: bool = False
) -> Severity:
    """Stale-console-user BASE. `None` means a console-enabled user has never logged in.

    An admin is critical from the 90th day, not by age: a dormant password that can do anything
    is the compromise the rubric's critical line names, on day 91 as on day 900.
    """
    d = days_since_last_use if days_since_last_use is not None else 10_000
    if d < 90:
        return "info"
    return "critical" if has_admin else "medium"


def severity_for_stale_role(days_since_last_use: int | None) -> Severity:
    """Unused-role BASE, admin-equivalent or not. Admin-ness is the compliance signal, added in
    code; a base that counted it too is what the role finding's severity ceiling had to hold."""
    d = days_since_last_use if days_since_last_use is not None else 10_000
    if d >= 180:
        return "medium"
    return "info"
