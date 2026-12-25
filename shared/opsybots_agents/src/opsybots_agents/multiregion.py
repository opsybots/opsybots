# SPDX-License-Identifier: Apache-2.0
"""Multi-region Lambda dispatch for the zip-deployed (self-deploy) agents.

The container Lambdas run one region per invocation (region/mode arrive in the
EventBridge input). For the self-deploy path we deploy a single Lambda per agent
and fan out across the customer's chosen regions inside one invocation, driven by
the REGIONS env var. This wraps an agent's existing per-invocation `handler` and
calls it once per region, aggregating the per-region results. A region that raises
is isolated so the remaining regions still run.
"""

from __future__ import annotations

import logging
import os
from datetime import datetime, timezone
from typing import Any, Callable

log = logging.getLogger(__name__)

Handler = Callable[[dict, Any], dict]

# Floor for "is there time for another region", used until one region in THIS invocation has
# actually finished. Sized against the worst measured single-region cost in the fleet:
# threat-scanner's Bedrock review ceiling is roughly 130-136s (tuned live), so 150s covers it.
REGION_BUDGET_FLOOR_MS = 150_000
# Headroom applied to the slowest region observed so far in this invocation.
REGION_BUDGET_SAFETY = 1.2


def regions_from_env(default: str = "us-east-1") -> list[str]:
    raw = os.environ.get("REGIONS", "")
    regions = [r.strip() for r in raw.split(",") if r.strip()]
    return regions or [default]


def rotated_regions(regions: list[str], week: int) -> list[str]:
    """Rotate scan order by `week` so a starved region is not starved forever.

    With a fixed order, an account that never has time for every region leaves the SAME
    trailing region unscanned on every run. Rotating by ISO week is deterministic and needs
    no stored state, turning a permanent blind spot into at-worst delayed coverage.
    """
    if not regions:
        return []
    offset = week % len(regions)
    return regions[offset:] + regions[:offset]


def budget_allows(remaining_ms: int, observed_ms: list[int]) -> bool:
    """Is there enough time left to start another region?"""
    need = max(observed_ms) * REGION_BUDGET_SAFETY if observed_ms else REGION_BUDGET_FLOOR_MS
    return remaining_ms > need


def _remaining_ms(context: Any) -> int | None:
    """Milliseconds left on the Lambda clock, or None when there is no clock.

    Local runs and tests pass context=None. No clock means no budget to enforce.
    """
    fn = getattr(context, "get_remaining_time_in_millis", None)
    if fn is None:
        return None
    try:
        return int(fn())
    except Exception:
        return None


def _iso_week(now: datetime | None = None) -> int:
    return (now or datetime.now(timezone.utc)).isocalendar().week


def run_multiregion(
    handler: Handler,
    event: dict,
    context: Any,
    *,
    account_global: bool = False,
    week: int | None = None,
) -> dict:
    """Invoke ``handler`` once per region in REGIONS, aggregating results.

    For account-global agents (iam-auditor) REGIONS is ignored and the handler runs exactly
    once with the event unchanged.

    When a Lambda clock is present the region order is rotated by ISO week and the fan-out
    stops cleanly once there is not enough time for another region, reporting the remainder
    in ``skipped``. Without a clock every region runs in declared order: there is no budget
    to enforce, so there is no starvation for rotation to mitigate.
    """
    if account_global:
        return {
            "runs": [handler(dict(event), context)],
            "errors": [],
            "regions": ["global"],
            "skipped": [],
        }

    regions = regions_from_env()
    budgeted = _remaining_ms(context) is not None
    if budgeted:
        regions = rotated_regions(regions, _iso_week() if week is None else week)

    runs: list[dict] = []
    errors: list[dict] = []
    skipped: list[str] = []
    observed: list[int] = []

    for i, region in enumerate(regions):
        before = _remaining_ms(context)
        if before is not None and not budget_allows(before, observed):
            skipped = list(regions[i:])
            log.warning(
                "time budget exhausted after %d region(s), skipping: %s",
                len(runs) + len(errors),
                ", ".join(skipped),
            )
            break
        try:
            runs.append(handler({**event, "region": region}, context))
        except Exception as e:  # one region failing must not abort the others
            log.exception("region %s failed: %s", region, e)
            errors.append({"region": region, "error": str(e)})
        after = _remaining_ms(context)
        if before is not None and after is not None:
            observed.append(before - after)

    return {"runs": runs, "errors": errors, "regions": regions, "skipped": skipped}
