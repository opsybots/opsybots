# SPDX-License-Identifier: BUSL-1.1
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

from .schema import CheckResult, Finding, Severity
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


def run_scan(scan: PlannedScan) -> ScannerResult:
    """Run one scan, tag its findings, and turn any exception into a per-check error.

    A scanner that throws must never crash the run: the other checks still have answers worth
    writing, and a customer's account is the wrong place to be brittle.
    """
    t0 = time.perf_counter()
    try:
        findings = scan.fn()
    except Exception as e:
        return ScannerResult(
            name=scan.name,
            findings=[],
            error=f"{type(e).__name__}: {e}",
            error_kind=type(e).__name__,
            duration_s=time.perf_counter() - t0,
        )
    tags = [f"{CHECK_TAG_PREFIX}{scan.name}"]
    if scan.domain:
        tags.append(f"{DOMAIN_TAG_PREFIX}{scan.domain}")
    for f in findings:
        for tag in tags:
            if tag not in f.tags:
                f.tags.append(tag)
    return ScannerResult(name=scan.name, findings=findings, duration_s=time.perf_counter() - t0)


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
    """
    reviewed_by = _by_check(reviewed)
    final_by = _by_check(final)

    out: list[CheckResult] = []
    for r in results:
        if r.error:
            out.append(CheckResult(name=r.name, status="error", error_kind=r.error_kind))
            continue
        rev = _actionable(reviewed_by.get(r.name, []))
        fin = _actionable(final_by.get(r.name, []))
        if not rev:
            out.append(CheckResult(name=r.name, status="pass"))
        elif not fin:
            out.append(
                CheckResult(
                    name=r.name,
                    status="accepted",
                    findings_count=len(rev),
                    worst_severity=_worst(rev),
                )
            )
        else:
            out.append(
                CheckResult(
                    name=r.name,
                    status="fail",
                    findings_count=len(fin),
                    worst_severity=_worst(fin),
                )
            )
    return out
