# SPDX-License-Identifier: Apache-2.0
"""The handler must constrain event-derived values before they reach a log record (#464).

Representative coverage for one agent. The structural guard that every OTHER handler does the
same lives in `tools/manifest/check_agents.py`, because the pattern is verbatim-identical
across all nine and Inspector's own detector proved an unreliable inventory of it.
"""

from __future__ import annotations

import pytest

from cost_watchdog import lambda_handler

FORGED_REGION = "us-east-1\r\n2026-09-01 ERROR forged-record account=000000000000"


def test_handler_rejects_a_forged_region_before_touching_aws():
    # No AWS env is set up here on purpose: validation has to happen at the top of the
    # handler, before FINDINGS_BUCKET is read or a session is built. If this raises KeyError
    # instead of ValueError, the check landed too late to protect the log line.
    with pytest.raises(ValueError):
        lambda_handler.handler({"region": FORGED_REGION}, None)


def test_rejection_does_not_echo_the_forged_value():
    with pytest.raises(ValueError) as exc:
        lambda_handler.handler({"region": FORGED_REGION}, None)
    assert "forged-record" not in str(exc.value)
    assert "\n" not in str(exc.value)
