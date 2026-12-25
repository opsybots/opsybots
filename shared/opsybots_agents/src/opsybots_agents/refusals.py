# SPDX-License-Identifier: Apache-2.0
"""A per-scan record of the AWS reads the scan's role was refused.

A scanner that meets an access-denied answer on one resource skips it and keeps going. Skipping
silently is the false green: the check then reports "nothing wrong" about a thing it never
read. A scanner therefore records each refusal here, by IAM action and count, and the runner
reads the record when the scan ends so the check can say "not verified" instead of "pass".

The record lives in a context variable that exists only while `capture_refusals()` is open.
Recording outside one raises `NoScanRunning` rather than dropping the refusal: a silent drop is
exactly the false green this module exists to stop.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar

from botocore.exceptions import ClientError

# The three shapes AWS uses to say "you may not read this resource". S3 answers AccessDenied,
# most modern JSON services AccessDeniedException, EC2-family APIs UnauthorizedOperation.
ACCESS_DENIED_CODES: frozenset[str] = frozenset(
    {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation"}
)

# The error kind recorded on a check that could not read everything it needed.
UNREAD_ERROR_KIND: str = "AccessDenied"

_ACTION_IN_MESSAGE = re.compile(r"not authorized to perform: ([a-z0-9-]+:[A-Za-z0-9]+)(?=[\s.,]|$)")
_ACTION_SHAPE = re.compile(r"^[a-z0-9-]+:[A-Za-z0-9]+$")

_record: ContextVar[dict[str, int] | None] = ContextVar("opsybots_refusals", default=None)


class NoScanRunning(RuntimeError):
    """A refusal was recorded while no scan was capturing them."""


class ScanRefused(Exception):
    """Raised by a scan that recorded a refusal and has nothing more it can read.

    `run_scan` treats it as no error: the recorded refusals carry the verdict. It must follow a
    recorded refusal: raised with nothing recorded, `run_scan` treats it as a crash, since
    reading it as a pass would be the false green this module exists to stop.
    """


def is_access_denied(err: ClientError) -> bool:
    """True when the caller is not permitted to read THIS resource.

    Callers skip those (recording the refusal) and keep scanning; any other ClientError
    (throttling, a genuine API failure) is re-raised so a real problem still surfaces as a
    scanner error. Losing the whole scanner to one denied resource is the false all-clear
    shape, since it reports zero findings for every OTHER resource too.
    """
    return err.response.get("Error", {}).get("Code", "") in ACCESS_DENIED_CODES


def refused_action(err: ClientError) -> str:
    """The IAM action the refusal names, or the API operation name when it names none.

    Only a token of the exact `service:Action` shape is returned, never a fragment of the
    message, so an ARN or an account id in the text can never reach the record.
    """
    message = str(err.response.get("Error", {}).get("Message", ""))
    match = _ACTION_IN_MESSAGE.search(message)
    if match and _ACTION_SHAPE.match(match.group(1)):
        return match.group(1)
    return err.operation_name


def record_refusal(action: str, count: int = 1) -> None:
    """Add `count` refused reads of `action` to the running scan's record."""
    if count < 1:
        raise ValueError(f"refusal of {action} must count at least one read, got {count}")
    rec = _record.get()
    if rec is None:
        raise NoScanRunning(f"refusal of {action} recorded outside a scan")
    rec[action] = rec.get(action, 0) + count


def skip_if_refused(err: ClientError, action: str, count: int = 1) -> bool:
    """Record the refusal and return True when `err` is an access denial, else False."""
    if not is_access_denied(err):
        return False
    record_refusal(action, count)
    return True


@contextmanager
def capture_refusals() -> Iterator[dict[str, int]]:
    """Open the record for one scan; yields the dict the refusals accumulate in."""
    if _record.get() is not None:
        raise RuntimeError("capture_refusals is already open; scans do not nest")
    rec: dict[str, int] = {}
    token = _record.set(rec)
    try:
        yield rec
    finally:
        _record.reset(token)
