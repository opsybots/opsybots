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
from opsybots_agents.session import build_session
from opsybots_agents.schema import (
    AgentRun,
    Finding,
    RunMetrics,
    RunStatus,
    RunSummary,
    Scope,
    SeverityCounts,
)

from . import AGENT_ID, __version__
from . import agent as agent_module
from . import scanners

UTC = timezone.utc


def _build_plan(
    region: str, session: boto3.Session, account_id: str | None = None
) -> list[PlannedScan]:
    own = OwnResources.from_env(account_id)
    lambda_client = session.client("lambda", region_name=region)
    rds = session.client("rds", region_name=region)
    eks = session.client("eks", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    elasticache = session.client("elasticache", region_name=region)
    opensearch = session.client("opensearch", region_name=region)
    kafka = session.client("kafka", region_name=region)

    plan: list[PlannedScan] = [
        PlannedScan(
            "lambda_runtimes",
            "runtime",
            lambda: scanners.scan_lambda_runtimes(region, lambda_client, own=own),
        ),
        PlannedScan("rds_engine_eol", "engine", lambda: scanners.scan_rds_engine_eol(region, rds)),
        PlannedScan(
            "elasticache_engine_eol",
            "engine",
            lambda: scanners.scan_elasticache_engine_eol(region, elasticache),
        ),
        PlannedScan(
            "eks_version_eol", "engine", lambda: scanners.scan_eks_version_eol(region, eks)
        ),
        PlannedScan(
            "opensearch_engine_eol",
            "engine",
            lambda: scanners.scan_opensearch_engine_eol(region, opensearch),
        ),
        PlannedScan(
            "msk_version_eol", "engine", lambda: scanners.scan_msk_version_eol(region, kafka)
        ),
        PlannedScan(
            "ec2_prev_generation",
            "generation",
            lambda: scanners.scan_ec2_prev_generation(region, ec2),
        ),
        PlannedScan(
            "rds_ca_expiry", "certificate", lambda: scanners.scan_rds_ca_expiry(region, rds)
        ),
        PlannedScan(
            "rds_pending_maintenance",
            "maintenance",
            lambda: scanners.scan_rds_pending_maintenance(region, rds),
        ),
        PlannedScan(
            "ec2_scheduled_events",
            "maintenance",
            lambda: scanners.scan_ec2_scheduled_events(region, ec2),
        ),
        PlannedScan(
            "elasticache_required_updates",
            "maintenance",
            lambda: scanners.scan_elasticache_required_updates(region, elasticache),
        ),
    ]
    if region == "us-east-1":
        # AWS Health is account-global; run it once, in the us-east-1 pass.
        health = session.client("health", region_name="us-east-1")
        plan.append(
            PlannedScan(
                "aws_health_deprecations",
                "maintenance",
                lambda: scanners.scan_aws_health_deprecations(health, own=own),
            )
        )
    return plan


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
    candidates = _fold_health_duplicates(candidates)
    errors = [r for r in results if r.error]
    scope = Scope(aws_account_id=account_id, aws_region=region, environment=environment)

    violations: dict[str, int] | None = None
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

    # After LLM review, before suppression. build_check_results needs both: after review so a
    # dropped false positive does not leave its check reading `fail`, before suppression so an
    # accepted gap stays distinguishable from a pass.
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


# AWS Health event codes whose subject another lens in this agent already owns, mapped to that
# lens's finding-id prefix. Health tells us AWS raised a notice; the owning lens tells us what is
# deployed RIGHT NOW and names the resources to change, so it is the better remediation row.
_HEALTH_OWNED_ELSEWHERE = {
    "AWS_LAMBDA_PLANNED_LIFECYCLE_EVENT": "sun-lambda-runtime-",
}


def _subject(f: Finding, prefix: str) -> tuple[str, bool]:
    """What a finding is about: a lens, and whether its functions are OpsyBots' own. AWS Health also
    names functions in Regions this run did not list, so a notice about the customer's must never
    disappear into the finding about ours."""
    return prefix, "opsybots" in f.tags


def _fold_health_duplicates(candidates: list[Finding]) -> list[Finding]:
    """Drop a Health finding when another lens already reports the same deprecation.

    nodejs18.x was reported twice with disagreeing counts: the Health lens said 25 affected
    entities, the runtime lens said 2, and both carried the same eol_date because they are the
    same event. One remediation should be one finding, and a customer given two numbers has no
    way to tell which is real (#296).

    The runtime lens wins because it reads live state and names the functions to migrate. The
    Health event's deadline and code are folded onto the survivor so nothing AWS told us is
    lost, and the run only ever loses the DUPLICATE row.

    Matching is on (event code, eol_date), not on prose. A Health event with no date, or whose
    date matches no owning finding, is left alone: this may only ever collapse a pair it can
    prove is a pair.
    """
    owning_dates: dict[tuple[str, bool], set[str]] = {}
    for f in candidates:
        eol = (f.metadata or {}).get("eol_date")
        if not eol:
            continue
        for prefix in set(_HEALTH_OWNED_ELSEWHERE.values()):
            if f.finding_id.startswith(prefix):
                owning_dates.setdefault(_subject(f, prefix), set()).add(eol)

    kept: list[Finding] = []
    folded: dict[tuple[str, bool], tuple[str, str]] = {}  # subject -> (event code, eol_date)
    for f in candidates:
        md = f.metadata or {}
        prefix = _HEALTH_OWNED_ELSEWHERE.get(md.get("event_type_code") or "")
        eol = md.get("eol_date")
        if prefix and eol and eol in owning_dates.get(_subject(f, prefix), set()):
            folded[_subject(f, prefix)] = (md["event_type_code"], eol)
            continue
        kept.append(f)

    if not folded:
        return kept

    out: list[Finding] = []
    for f in kept:
        eol = (f.metadata or {}).get("eol_date")
        stamp = next(
            (
                v
                for (prefix, own), v in folded.items()
                if f.finding_id.startswith(prefix) and ("opsybots" in f.tags) is own and eol == v[1]
            ),
            None,
        )
        if stamp is None:
            out.append(f)
            continue
        code, _ = stamp
        out.append(
            f.model_copy(update={"metadata": {**(f.metadata or {}), "aws_health_event": code}})
        )
    return out


def _counts_it(f: Finding) -> bool:
    return not (f.metadata and f.metadata.get("suppressed") is True)


def _forced_days(f: Finding) -> int | None:
    """days_until for a finding that counts toward the forced-action tallies, else None."""
    if not (_counts_it(f) and f.metadata and f.metadata.get("forced") is True):
        return None
    days = f.metadata.get("days_until")
    return days if isinstance(days, int) else None


def _compose_headline(findings: list[Finding], region: str, narrative: str | None) -> str:
    if not findings:
        return f"No end-of-support findings in {region}"
    counts = SeverityCounts.from_findings(findings)
    sev_parts = []
    for level in ("critical", "high", "medium", "low", "info"):
        n = getattr(counts, level)
        if n:
            sev_parts.append(f"{n} {level}")
    sev_str = ", ".join(sev_parts) if sev_parts else "no findings"
    day_vals = [d for d in (_forced_days(f) for f in findings) if d is not None]
    forced_soon = sum(1 for d in day_vals if 0 <= d <= 90)
    past_due = sum(1 for d in day_vals if d < 0)
    # NOTE: the em dash below is the dashboard splitHeadline delimiter (code contract), not prose.
    base = (
        f"Sunset posture: {len(findings)} end-of-support findings in {region} ({sev_str}); "
        f"{forced_soon} forced within 90 days"
    )
    if past_due:
        base = f"{base}, {past_due} already past due"
    if narrative:
        return f"{base} — {narrative}"
    return base


def main() -> None:
    import argparse
    import os as _os

    p = argparse.ArgumentParser(description="Sunset Scanner local runner")
    p.add_argument("--region", required=True, help="AWS region to scan")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out",
        default=None,
        help="Output path (default: out/sunset-scanner-{region}-{run_id}.json)",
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
        f"Running Sunset Scanner v{__version__} against account {account_id} region {args.region} "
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
        f"Tokens: in={run.metrics.tokens_input}  out={run.metrics.tokens_output}  cost=${run.metrics.model_cost_usd:.4f}"
    )
    print()
    print("Per-scanner timing:")
    for r in results:
        flag = "ERR" if r.error else ("HIT" if r.findings else "ok ")
        print(
            f"  {flag} {r.name:32s} {r.duration_s:6.2f}s  findings={len(r.findings)}  {r.error or ''}"
        )

    out_path = args.out or f"out/sunset-scanner-{args.region}-{run.run_id}.json"
    _os.makedirs(_os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
