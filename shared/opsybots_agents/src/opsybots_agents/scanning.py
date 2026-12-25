# SPDX-License-Identifier: Apache-2.0
"""Running a scan plan, and recording what it did.

Every runner had its own byte-identical ScannerResult and _run_one. Eight copies is eight chances
for the ninth agent to be forgotten, which is the same reasoning that put apply_review and the
run-level audit in shared.

The check tag is what makes a finding self-describing about which scan produced it, so the
dashboard can link a best-practice row to its evidence. "check:" is registered in
output_contract.RUNNER_OWNED_TAG_PREFIXES, so it survives LLM review by construction rather than
by trusting the model not to mangle it.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass, field

from botocore.exceptions import ClientError

from .refusals import (
    UNREAD_ERROR_KIND,
    ScanRefused,
    capture_refusals,
    is_access_denied,
    record_refusal,
    refused_action,
)
from .schema import CheckResult, Finding, RunStatus, Severity
from .severity import max_severity

CHECK_TAG_PREFIX = "check:"
DOMAIN_TAG_PREFIX = "domain:"


@dataclass(frozen=True)
class PlannedScan:
    """One entry in a runner's plan: a stable name and the call that produces its findings.

    `domain` is the agent's own grouping (security-scanner's "detection"/"network",
    reliability-scanner's backup/availability families), emitted as a `domain:` tag exactly as
    before this module existed. It is nullable because two agents group nothing, but it carries no
    DEFAULT: the field order matches the positional form the six grouping agents already use, so
    their call sites are unchanged, and the two that pass None say so out loud.
    """

    name: str
    domain: str | None
    fn: Callable[[], list[Finding]]


@dataclass
class ScannerResult:
    """The outcome of one PlannedScan, including a failure that must not sink the run."""

    name: str
    findings: list[Finding] = field(default_factory=list)
    error: str | None = None
    error_kind: str | None = None
    duration_s: float = 0.0
    # AWS reads the scan was refused, by IAM action and count (see refusals.py).
    unread: dict[str, int] = field(default_factory=dict)


def run_scan(scan: PlannedScan) -> ScannerResult:
    """Run one scan, tag its findings, and turn any exception into a per-check error.

    A scanner that throws must never crash the run: the other checks still have answers worth
    writing, and a customer's account is the wrong place to be brittle.
    """
    t0 = time.perf_counter()
    with capture_refusals() as unread:
        try:
            findings = scan.fn()
        except ScanRefused:
            if not unread:
                # Raised with nothing recorded: a misuse, and reading it as a pass would be the
                # false green this machinery exists to stop. Treat it as the crash it is.
                return _crashed(scan, ScanRefused("raised with nothing recorded"), unread, t0)
            return ScannerResult(
                name=scan.name, unread=dict(unread), duration_s=time.perf_counter() - t0
            )
        except ClientError as e:
            if not is_access_denied(e):
                return _crashed(scan, e, unread, t0)
            record_refusal(refused_action(e))
            return ScannerResult(
                name=scan.name, unread=dict(unread), duration_s=time.perf_counter() - t0
            )
        except Exception as e:
            return _crashed(scan, e, unread, t0)
        recorded = dict(unread)
    tags = [f"{CHECK_TAG_PREFIX}{scan.name}"]
    if scan.domain:
        tags.append(f"{DOMAIN_TAG_PREFIX}{scan.domain}")
    for f in findings:
        for tag in tags:
            if tag not in f.tags:
                f.tags.append(tag)
    return ScannerResult(
        name=scan.name, findings=findings, unread=recorded, duration_s=time.perf_counter() - t0
    )


def _crashed(scan: PlannedScan, e: Exception, unread: dict[str, int], t0: float) -> ScannerResult:
    return ScannerResult(
        name=scan.name,
        findings=[],
        error=f"{type(e).__name__}: {e}",
        error_kind=type(e).__name__,
        unread=dict(unread),
        duration_s=time.perf_counter() - t0,
    )


def check_name_of(f: Finding) -> str | None:
    """The check that produced this finding, or None for one that carries no check tag."""
    for t in f.tags:
        if t.startswith(CHECK_TAG_PREFIX):
            return t[len(CHECK_TAG_PREFIX) :]
    return None


def _by_check(findings: Sequence[Finding]) -> dict[str, list[Finding]]:
    out: dict[str, list[Finding]] = {}
    for f in findings:
        name = check_name_of(f)
        if name:
            out.setdefault(name, []).append(f)
    return out


def _worst(findings: Sequence[Finding]) -> Severity | None:
    return max_severity(*(f.severity for f in findings))


def _actionable(findings: Sequence[Finding]) -> list[Finding]:
    """The findings that describe a gap, which is every finding except the info ones."""
    return [f for f in findings if f.severity != "info"]


def build_check_results(
    results: Sequence[ScannerResult],
    reviewed: Sequence[Finding],
    final: Sequence[Finding],
) -> list[CheckResult]:
    """What each planned scan concluded, in plan order.

    `reviewed` is the finding list AFTER LLM review and BEFORE suppression. Both halves are
    load-bearing. After review, because a false positive the model dropped must not leave its
    check reading `fail`. Before suppression, because suppression removes wholly-suppressed
    findings from the list, so without this list an accepted gap is indistinguishable from a pass.

    `final` is the list actually written to S3. Taking both lists rather than the applied
    suppression entries means this function needs to know nothing about how suppression matching
    works, and gets partial suppression right for free: some findings survive, so the check is
    still a fail.

    **Info-severity findings do not make a check fail.** In this codebase `info` means
    informational and not actionable: the dashboard's own `deriveAgentStatus` already counts only
    `critical` and `high` towards risk, and an info finding's recommendation is routinely "no
    action required". A check whose only findings are info has run and found no gap, so it reads
    `pass`. Grading it `fail` made a best-practice row permanently red for a customer who had done
    everything right: `iam-root-recent-login` is emitted, at info, precisely BECAUSE root
    credentials were centrally removed, which turned `root-user-protected` (four CIS and FSBP
    references) into a red X on a correctly configured Organizations member account.

    `findings_count` and `worst_severity` describe what the status is about, so they count the
    actionable findings only. Suppression is unaffected: it is applied to the same filtered lists,
    so a check whose actionable findings all vanish under suppression still reads `accepted`.

    **A refused read outranks `accepted` and `pass`, never `fail`.** A scan that was refused any
    AWS read did not look at everything, so a check with no remaining actionable findings reads
    `error` with kind `AccessDenied` ("not verified") rather than a green tick. It also outranks
    `accepted`: accepting a gap claims every resource was checked and the gap was chosen, which is
    false when something went unread, so a refusal can never be accepted away. A found gap stays
    `fail` (a gap is real whatever else went unread) and carries the record.
    """
    reviewed_by = _by_check(reviewed)
    final_by = _by_check(final)

    out: list[CheckResult] = []
    for r in results:
        if r.error:
            out.append(
                CheckResult(
                    name=r.name, status="error", error_kind=r.error_kind, unread=dict(r.unread)
                )
            )
            continue
        rev = _actionable(reviewed_by.get(r.name, []))
        fin = _actionable(final_by.get(r.name, []))
        if fin:
            out.append(
                CheckResult(
                    name=r.name,
                    status="fail",
                    findings_count=len(fin),
                    worst_severity=_worst(fin),
                    unread=dict(r.unread),
                )
            )
        elif r.unread:
            out.append(
                CheckResult(
                    name=r.name,
                    status="error",
                    error_kind=UNREAD_ERROR_KIND,
                    unread=dict(r.unread),
                )
            )
        elif rev:
            out.append(
                CheckResult(
                    name=r.name,
                    status="accepted",
                    findings_count=len(rev),
                    worst_severity=_worst(rev),
                    unread={},
                )
            )
        else:
            out.append(CheckResult(name=r.name, status="pass", unread={}))
    return out


def _refusal_summary(unread: dict[str, int]) -> str:
    return ", ".join(
        f"{action} on {n} resource{'' if n == 1 else 's'}" for action, n in sorted(unread.items())
    )


def run_status_of(
    errors: Sequence[ScannerResult], denominator: int, checks: Sequence[CheckResult]
) -> RunStatus:
    """The run's status, the one rule every runner shares.

    `errors` is the runner's list of failed entries, which includes its llm_review and
    suppressions entries, and `denominator` is the count it has always compared against, so the
    arithmetic is today's, kept exactly (a quirk: those extra entries count towards "failure").

    A refused read makes the run `partial` even with no error, because a check that could not
    read everything did not verify everything. It is never `failure` on refusals alone: the
    checks that did read still have answers worth writing.
    """
    if errors:
        return "failure" if len(errors) == denominator else "partial"
    if any(c.unread for c in checks):
        return "partial"
    return "success"


def run_error_of(errors: Sequence[ScannerResult], checks: Sequence[CheckResult]) -> str | None:
    """The run's one-line error: each failed entry, then each check that was refused a read."""
    parts = [f"{r.name}: {r.error}" for r in errors]
    parts += [f"{c.name}: refused {_refusal_summary(c.unread)}" for c in checks if c.unread]
    return "; ".join(parts) or None
