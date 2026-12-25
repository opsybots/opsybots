# SPDX-License-Identifier: Apache-2.0
"""Validation for the two invocation-payload values every agent handler reads.

`region` and `environment` arrive from the Lambda event, so any principal holding
`lambda:InvokeFunction` in the scanned account controls them. Both are then written to the
agent's log line and carried onto `Scope`, which is what makes them a CWE-117 log-injection
surface (#464): a CRLF payload forges a second record in the customer's own log group, and a
customer forwarding agent logs to a SIEM ingests the forgery as real. `lambda:InvokeFunction`
does not imply `logs:PutLogEvents`, so this is a real, if narrow, capability gain.

The two are handled differently on purpose, because a bad value costs different things:

- `region` selects WHAT WE SCAN and labels the findings that come back. Coercing a malformed
  region to a default would silently scan one region and file the results under another, so it
  is rejected outright. That also preserves today's behavior, where a malformed region already
  fails (boto3 builds an unresolvable endpoint from it), just earlier and with a clear reason.
- `environment` is a free-text label carried on `Scope` and nothing else. Every deployment path
  sets it from a customer-controlled env var, and today ANY string is accepted, so rejecting it
  would turn a cosmetic config oddity into a hard failure on every run. It falls back to the
  default instead.

Neither path echoes the rejected value, in the message or the log. Doing so would re-open the
same hole through the runtime's error output, which CloudWatch records just as faithfully as a
logging call.
"""

from __future__ import annotations

import logging
import re

log = logging.getLogger(__name__)

# Covers every current AWS region shape, including the multi-part partitions: us-east-1,
# ap-southeast-4, il-central-1, cn-north-1, us-gov-west-1.
REGION_RE = re.compile(r"^[a-z]{2}(?:-[a-z]+)+-\d{1,2}$")

# Deliberately permissive: any label a real deployment might plausibly use (prod, prod-eu,
# staging_2, prod.us) while excluding whitespace and control characters entirely.
ENVIRONMENT_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")

DEFAULT_ENVIRONMENT = "prod"


def clean_region(value: object) -> str:
    """Return `value` if it is a well-formed AWS region id, else raise.

    Raises `ValueError` rather than falling back, because the region decides which account
    region gets scanned and how the resulting findings are labeled.
    """
    if isinstance(value, str) and REGION_RE.match(value):
        return value
    raise ValueError("region must be an AWS region id such as us-east-1")


def clean_environment(value: object, default: str = DEFAULT_ENVIRONMENT) -> str:
    """Return `value` if it is a well-formed environment label, else `default`."""
    if isinstance(value, str) and ENVIRONMENT_RE.match(value):
        return value
    log.warning("environment failed validation, falling back to %s", default)
    return default
