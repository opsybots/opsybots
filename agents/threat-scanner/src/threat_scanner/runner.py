# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import time
from datetime import datetime, timezone

import boto3
from ulid import ULID

from opsybots_agents import inference
from opsybots_agents import output_contract
from opsybots_agents import suppressions as suppressions_module
from opsybots_agents.own_resources import OwnResources
from opsybots_agents.scanning import (
    PlannedScan,
    ScannerResult,
    build_check_results,
    run_error_of,
    run_scan,
    run_status_of,
)
from opsybots_agents.schema import (
    AgentRun,
    Finding,
    RunMetrics,
    RunStatus,
    RunSummary,
    Scope,
    SeverityCounts,
)
from opsybots_agents.session import build_session

from . import AGENT_ID, __version__
from . import agent as agent_module
from . import scanners as scanners

UTC = timezone.utc


def _build_plan(
    region: str, session: boto3.Session, account_id: str | None = None
) -> list[PlannedScan]:
    own = OwnResources.from_env(account_id)
    gd = session.client("guardduty", region_name=region)
    inspector = session.client("inspector2", region_name=region)
    sh = session.client("securityhub", region_name=region)
    return [
        PlannedScan(
            "guardduty_threats", "threats", lambda: scanners.scan_guardduty_threats(region, gd)
        ),
        PlannedScan(
            "inspector_vulnerabilities",
            "vulnerabilities",
            lambda: scanners.scan_inspector_vulnerabilities(region, inspector, own),
        ),
        PlannedScan(
            "securityhub_controls",
            "controls",
            lambda: scanners.scan_securityhub_controls(region, sh, own),
        ),
    ]


def run_region(
    account_id: str,
    region: str,
    environment: str = "prod",
    use_llm: bool = True,
    findings_bucket: str | None = None,
    session: boto3.Session | None = None,
) -> tuple[AgentRun, list[ScannerResult]]:
    started = datetime.now(UTC)
    session = session or boto3.Session(region_name=region)
    plan = _build_plan(region, session, account_id=account_id)
    results = [run_scan(s) for s in plan]
    candidates: list[Finding] = [f for r in results for f in r.findings]
    errors = [r for r in results if r.error]
    scope = Scope(aws_account_id=account_id, aws_region=region, environment=environment)

    violations: dict[str, int] | None = None
    candidate_count = reviewed_count = 0
    model_id: str | None = None
    inference_region: str | None = None
    llm_status = "disabled"
    if use_llm:
        try:
            review, llm_metrics = agent_module.review_findings_with_llm(candidates, scope)
            outcome = output_contract.apply_review(AGENT_ID, candidates, review)
            findings = outcome.findings
            narrative = outcome.narrative
            violations = outcome.violations
            tokens_in = llm_metrics["input_tokens"]
            tokens_out = llm_metrics["output_tokens"]
            model_cost = llm_metrics["model_cost_usd"]
            model_id = llm_metrics["model_id"]
            inference_region = llm_metrics["inference_region"]
            llm_status = "reviewed"
            # .get, not [], on purpose: these two drive an advisory disclosure only, so a
            # missing key must cost the disclosure and not the whole review. Indexing would
            # raise into the fallback branch below and discard a review that succeeded.
            candidate_count = llm_metrics.get("candidate_count", 0)
            reviewed_count = llm_metrics.get("reviewed_count", 0)
        except Exception as e:
            findings = output_contract.bump_candidates(AGENT_ID, candidates)
            narrative = f"[LLM_FALLBACK: {type(e).__name__}]"
            tokens_in = tokens_out = 0
            model_cost = 0.0
            llm_status = "fallback"
            detail = f"{type(e).__name__}: {e}"
            if type(e).__name__ in ("AccessDeniedException", "AccessDenied"):
                # Bedrock answers AccessDeniedException for several different situations, and the
                # only thing separating them is the message text, so the generic branch names the
                # likely causes rather than claiming to know which one applies. The Region named
                # is always where INFERENCE runs, never the scan region: the verification gate is
                # per Region, and the inference Region decides which destination Regions an SCP
                # has to allow. Findings still shipped either way; they are just un-reviewed.
                if "being verified" in str(e) or "until your account is verified" in str(e).lower():
                    # AWS's first-call-in-a-Region gate. Sending the operator to the use-case form
                    # here would send them to fix something already correct, and it clears on its
                    # own, so say so instead. Kept separate rather than appended to the message
                    # below because the two remedies are opposites.
                    detail += (
                        " | Findings were written WITHOUT model review. AWS is still verifying"
                        f" this account for Bedrock in {inference.env_region()}, which is normal"
                        " on the first call in a Region and usually clears within two hours."
                        " Nothing needs changing."
                    )
                else:
                    # Since October 2025 there is no per-Region grant to make: Bedrock enables its
                    # serverless models by default, and Anthropic's use-case form is once per
                    # account. The first call still has to complete the account's AWS Marketplace
                    # subscription, which needs aws-marketplace permissions this role lacks.
                    detail += (
                        " | Findings were written WITHOUT model review. Bedrock refused the call"
                        f" from {inference.env_region()}. If this AWS account has not used Claude"
                        " on Bedrock before, an administrator must open Claude Sonnet 4.6 in the"
                        " Bedrock console playground, submit Anthropic's one-time use-case form if"
                        " asked, and send one prompt, which also completes the AWS Marketplace"
                        " subscription that this agent's role has no permission to make."
                        " Otherwise look for an SCP or IAM policy denying Bedrock in that Region or"
                        " a Region its inference profile routes to, or update the CloudFormation"
                        " stack if it predates the Bedrock permission."
                    )
            errors.append(ScannerResult(name="llm_review", findings=[], error=detail))
    else:
        findings = output_contract.bump_candidates(AGENT_ID, candidates)
        narrative = None
        tokens_in = tokens_out = 0
        model_cost = 0.0

    if candidate_count > reviewed_count:
        findings.append(_llm_cap_notice(region, candidate_count, reviewed_count))

    # After LLM review (and the cap-notice append above), before suppression. build_check_results
    # needs both: after review so a dropped false positive does not leave its check reading
    # `fail`, before suppression so an accepted gap stays distinguishable from a pass.
    reviewed = list(findings)

    if findings_bucket:
        try:
            doc = suppressions_module.load(findings_bucket, AGENT_ID)
            findings, applied, expired, partial_summaries = suppressions_module.apply(findings, doc)
            notice = suppressions_module.build_notice_finding(
                AGENT_ID, findings_bucket, applied, expired, partial_summaries
            )
            if notice:
                findings.append(notice)
        except Exception as e:
            errors.append(
                ScannerResult(name="suppressions", findings=[], error=f"{type(e).__name__}: {e}")
            )

    checks = build_check_results(results, reviewed, findings)

    headline = _compose_headline(findings, region, narrative)

    completed = datetime.now(UTC)
    status: RunStatus = run_status_of(errors, len(results), checks)
    error_msg = run_error_of(errors, checks)

    counts = SeverityCounts.from_findings(findings)

    run = AgentRun(
        agent_id=AGENT_ID,
        agent_version=__version__,
        run_id=str(ULID()),
        run_started_at=started,
        run_completed_at=completed,
        run_status=status,
        run_error=error_msg,
        contract_violations=violations,
        checks=checks,
        scope=scope,
        summary=RunSummary(findings_count=len(findings), severity_counts=counts, headline=headline),
        metrics=RunMetrics(
            tokens_input=tokens_in,
            tokens_output=tokens_out,
            model_cost_usd=round(model_cost, 6),
            duration_seconds=(completed - started).total_seconds(),
            model_id=model_id,
            inference_region=inference_region,
            llm_status=llm_status,
        ),
        findings=findings,
    )
    return run, results


def _llm_cap_notice(region: str, candidates: int, reviewed: int) -> Finding:
    """Disclose the findings that shipped without LLM triage because the review cap bound.

    The cap is a Bedrock latency bound, so everything past it keeps its draft severity (native for
    the threats/controls lenses, this agent's own unit severity for vulnerabilities), mechanically
    adjusted for the prod/PHI signal, and the scanner's own recommendation wording. Without this
    the tail is invisible: RunMetrics is a fixed four-field contract shared with the dashboard's
    Zod mirror, so the counts have nowhere else to go, and a coverage finding is what actually
    reaches the customer. Mirrors threat-gd-truncated-<region> and threat-controls-truncated-<region>.
    """
    ungraded = candidates - reviewed
    return scanners._candidate(
        finding_id=f"threat-llm-review-cap-{region}",
        severity_str="medium",
        title=f"{ungraded} of {candidates} findings did not receive LLM triage in {region}",
        description=(
            f"The review step reads only the {reviewed} most severe candidates in a region, to "
            f"stay inside the Bedrock read timeout. The other {ungraded} carry their draft "
            "severity (the detector's own for individual threats and controls, this agent's own "
            "for vulnerability units and grouped roll-ups), mechanically adjusted for production "
            "and regulated data where those "
            "apply but not for internet exposure, and with the scanner's own recommendation "
            "wording rather than a reviewed one. "
            "They are reported in full; only the triage is missing."
        ),
        resource_type="aws:threat-scanner:coverage",
        resource_ids=["(run)"],
        region=region,
        evidence_query="threat_scanner.agent.review_findings_with_llm (most severe N reviewed)",
        evidence_raw={"candidates": candidates, "reviewed": reviewed, "ungraded": ungraded},
        rec_summary=(
            "Read the lower-severity findings in this run as detector output rather than triaged "
            "output, and resolve the top findings so a whole region fits inside one review."
        ),
        action_type="informational",
        tags=["threat-scanner", "llm-review", "coverage", "truncated"],
    )


def _compose_headline(findings: list[Finding], region: str, narrative: str | None) -> str:
    if not findings:
        return f"No threat findings in {region}"
    counts = SeverityCounts.from_findings(findings)
    actionable = sum(1 for f in findings if f.severity != "info")
    sev_parts = []
    if counts.critical:
        sev_parts.append(f"{counts.critical} critical")
    if counts.high:
        sev_parts.append(f"{counts.high} high")
    if counts.medium:
        sev_parts.append(f"{counts.medium} medium")
    if counts.low:
        sev_parts.append(f"{counts.low} low")
    if counts.info:
        sev_parts.append(f"{counts.info} info")
    sev_str = ", ".join(sev_parts) if sev_parts else "no findings"
    # NOTE: the em dash below is the dashboard splitHeadline delimiter (code contract), not prose.
    base = f"{len(findings)} threat findings in {region} ({sev_str}) — {actionable} actionable"
    if narrative:
        return f"{base}. {narrative}"
    return base


def main() -> None:
    import argparse
    import os as _os

    p = argparse.ArgumentParser(description="Threat Digest local runner")
    p.add_argument("--region", required=True, help="AWS region to scan")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out",
        default=None,
        help="Output path (default: out/threat-scanner-{region}-{run_id}.json)",
    )
    p.add_argument("--no-llm", action="store_true", help="Skip the Bedrock review step")
    p.add_argument("--findings-bucket", default=None, help="Apply suppressions from this S3 bucket")
    p.add_argument(
        "--assume-role-arn", default=None, help="Assume this role before scanning (cross-account)"
    )
    p.add_argument("--external-id", default=None, help="ExternalId for the assumed role")
    args = p.parse_args()

    session = build_session(
        args.region, assume_role_arn=args.assume_role_arn, external_id=args.external_id
    )
    account_id = args.account_id or session.client("sts").get_caller_identity()["Account"]
    print(
        f"Running Threat Digest v{__version__} against account {account_id} region {args.region} "
        f"(llm={'off' if args.no_llm else 'on'})"
    )
    t0 = time.perf_counter()
    run, results = run_region(
        account_id,
        args.region,
        args.environment,
        use_llm=not args.no_llm,
        findings_bucket=args.findings_bucket,
        session=session,
    )
    elapsed = time.perf_counter() - t0

    print()
    print(f"Status: {run.run_status} ({elapsed:.1f}s)")
    print(f"Headline: {run.summary.headline}")
    print(
        f"Tokens: in={run.metrics.tokens_input}  out={run.metrics.tokens_output}  "
        f"cost=${run.metrics.model_cost_usd:.4f}"
    )
    print()
    print("Per-scanner timing:")
    for r in results:
        flag = "ERR" if r.error else ("HIT" if r.findings else "ok ")
        print(
            f"  {flag} {r.name:28s} {r.duration_s:6.2f}s  findings={len(r.findings)}  {r.error or ''}"
        )

    out_path = args.out or f"out/threat-scanner-{args.region}-{run.run_id}.json"
    _os.makedirs(_os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
