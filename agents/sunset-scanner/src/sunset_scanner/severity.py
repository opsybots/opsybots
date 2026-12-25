# SPDX-License-Identifier: Apache-2.0
"""Sunset Scanner severity rubric. The base band is a pure function of urgency
(time-to-forced-action); the LLM applies the prod / regulated bumps afterward (see
agent.py). This mirrors reliability-scanner's scanner-sets-base / LLM-bumps split.

Contract:
  days_until is None  -> advisory, no forced date (e.g. a previous-gen instance) -> low
  days_until <= 30    -> passed (<=0) or imminent -> critical if forced else high
  days_until <= 90    -> high
  days_until <= 180   -> medium
  otherwise           -> low
"""

from __future__ import annotations

from opsybots_agents.schema import Severity


def base_severity(days_until: int | None, forced: bool) -> Severity:
    if days_until is None:
        return "low"
    if days_until <= 30:
        return "critical" if forced else "high"
    if days_until <= 90:
        return "high"
    if days_until <= 180:
        return "medium"
    return "low"
