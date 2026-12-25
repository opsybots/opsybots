# SPDX-License-Identifier: Apache-2.0
"""Quantum Scanner severity table.

The machinery is `opsybots_agents.severity.Rubric`; this module is only the table of instances.

Key-exchange gaps (a TLS policy, a VPN tunnel or a database that could negotiate a hybrid
post-quantum exchange and does not) start at medium and stop at high: no deadline binds a company
today and the fix is a setting. A public-facing resource is the acute case and moves one level.
An AWS API client is not an endpoint, so its gap stops at the medium draft.
Signature keys stop at medium, because a signature cannot be forged retroactively the way
recorded traffic can be decrypted later. Public certificates are the one place a date is fixed.
"""

from __future__ import annotations

from datetime import date

from opsybots_agents.severity import Rubric, Severity

# Load balancer, API Gateway, OpenSearch and Transfer endpoints.
ENDPOINT_KEY_EXCHANGE = Rubric(
    base="medium",
    ceiling="high",
    widespread=None,
    why_ceiling=(
        "No deadline binds a company today and the fix is a policy setting, so a key-exchange "
        "gap stops at high."
    ),
)

# Site-to-site VPN tunnels.
VPN_KEY_EXCHANGE = Rubric(
    base="medium",
    ceiling="high",
    widespread=None,
    why_ceiling=(
        "No deadline binds a company today and the fix is a tunnel option, so a key-exchange "
        "gap stops at high."
    ),
)

# RDS and Aurora PostgreSQL connections.
DATABASE_KEY_EXCHANGE = Rubric(
    base="medium",
    ceiling="high",
    widespread=None,
    why_ceiling=(
        "No deadline binds a company today and the fix is a parameter setting, so a "
        "key-exchange gap stops at high."
    ),
)

# AWS API calls made with classical-only TLS.
AWS_API_CLASSICAL = Rubric(
    base="medium",
    ceiling="medium",
    widespread=None,
    why_ceiling=(
        "The review raises a key-exchange gap only for an internet-facing endpoint or tunnel, "
        "and an AWS API client is neither. A CloudTrail sample shows that a principal called "
        "AWS with a classical exchange, never where it runs or what its calls carry, so "
        "nothing the agent sees can justify more than the medium draft."
    ),
)

# KMS keys that encrypt with RSA or EC (data harvested now can be decrypted later).
KMS_ENCRYPTION_KEYS = Rubric(
    base="high",
    ceiling="high",
    widespread=None,
    why_ceiling=(
        "Asymmetric encryption is the harvest-now case, but no deadline binds a company today, "
        "so it stops at high; the base already sits at the cap, so count carries no signal."
    ),
)

# Signing keys and non-public certificates.
SIGNATURE_KEYS = Rubric(
    base="low",
    ceiling="medium",
    widespread=None,
    why_ceiling=("A signature cannot be forged retroactively, so a signature gap stops at medium."),
)

# Public ACM certificates on P-256, which Chrome stops trusting on a fixed date.
PUBLIC_CERT_P256 = Rubric(
    base="high",
    ceiling="critical",
    widespread=None,
    why_ceiling=(
        "The date is fixed and browsers will refuse the site, so this check may reach critical."
    ),
)

CHROME_P256_DISTRUST = date(2027, 3, 15)


def chrome_deadline_severity(days_left: int) -> Severity:
    """Critical within 30 days of the distrust date (or past it), otherwise high."""
    return "critical" if days_left <= 30 else "high"
