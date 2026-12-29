# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import time
from datetime import datetime, timezone

import boto3
from ulid import ULID

from opsybots_agents import inference
from opsybots_agents import output_contract
from opsybots_agents import suppressions as suppressions_module
from opsybots_agents.compute_optimizer import resource_key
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
from . import scanners as scanners

UTC = timezone.utc


def _build_plan(region: str, session, account_id: str | None = None) -> list[PlannedScan]:
    own = OwnResources.from_env(account_id)
    rds = session.client("rds", region_name=region)
    dynamodb = session.client("dynamodb", region_name=region)
    lambda_client = session.client("lambda", region_name=region)
    ec2 = session.client("ec2", region_name=region)
    sqs = session.client("sqs", region_name=region)
    ecs = session.client("ecs", region_name=region)
    autoscaling = session.client("autoscaling", region_name=region)
    appscaling = session.client("application-autoscaling", region_name=region)
    apigateway = session.client("apigateway", region_name=region)
    cloudwatch = session.client("cloudwatch", region_name=region)
    compute_optimizer = session.client("compute-optimizer", region_name=region)

    plan: list[PlannedScan] = [
        # saturation (metric-based)
        PlannedScan(
            "rds_cpu_saturation",
            "saturation",
            lambda: scanners.scan_rds_cpu_saturation(region, rds, cloudwatch),
        ),
        PlannedScan(
            "dynamodb_throttling",
            "saturation",
            lambda: scanners.scan_dynamodb_throttling(region, dynamodb, cloudwatch),
        ),
        PlannedScan(
            "lambda_throttle_and_timeout",
            "saturation",
            lambda: scanners.scan_lambda_throttle_and_timeout(
                region, lambda_client, cloudwatch, own
            ),
        ),
        PlannedScan(
            "ec2_burst_credit_exhaustion",
            "saturation",
            lambda: scanners.scan_ec2_burst_credit_exhaustion(region, ec2, cloudwatch),
        ),
        PlannedScan(
            "sqs_backlog", "saturation", lambda: scanners.scan_sqs_backlog(region, sqs, cloudwatch)
        ),
        # scaling (config)
        PlannedScan(
            "asg_no_headroom", "scaling", lambda: scanners.scan_asg_no_headroom(region, autoscaling)
        ),
        PlannedScan(
            "ecs_no_autoscaling",
            "scaling",
            lambda: scanners.scan_ecs_no_autoscaling(region, ecs, appscaling),
        ),
        PlannedScan(
            "dynamodb_provisioned_no_autoscaling",
            "scaling",
            lambda: scanners.scan_dynamodb_provisioned_no_autoscaling(region, dynamodb, appscaling),
        ),
        # caching (config)
        PlannedScan(
            "apigw_stage_no_caching",
            "caching",
            lambda: scanners.scan_apigw_stage_no_caching(region, apigateway),
        ),
        PlannedScan(
            "compute_optimizer_underprovisioned",
            "rightsizing",
            lambda: scanners.scan_compute_optimizer_underprovisioned(
                region, compute_optimizer, own
            ),
        ),
    ]
    if region == "us-east-1":
        # CloudFront + the S3 website check are account-global; run once, on the us-east-1 plan.
        s3 = session.client("s3", region_name="us-east-1")
        cloudfront = session.client("cloudfront", region_name="us-east-1")
        plan.append(
            PlannedScan(
                "cloudfront_absent",
                "caching",
                lambda: scanners.scan_cloudfront_absent(s3, cloudfront),
            )
        )
    return plan


def _dedupe_compute_optimizer(candidates: list[Finding]) -> list[Finding]:
    """Drop Compute Optimizer under-provisioned resources already named by another performance
    finding, so a resource is not reported twice. No dollars are involved; this is noise control."""
    co_tag = "source:compute-optimizer"
    co_findings = [f for f in candidates if co_tag in f.tags]
    others = [f for f in candidates if co_tag not in f.tags]
    if not co_findings:
        return candidates
    flagged = {resource_key(rid) for f in others for rid in f.resource.ids}
    kept: list[Finding] = list(others)
    for f in co_findings:
        dropped = {rid for rid in f.resource.ids if resource_key(rid) in flagged}
        f.resource = f.resource.without(dropped)
        if not f.resource.ids and not f.resource.unlisted_count:
            continue
        if isinstance(f.evidence.raw, list):
            keys = set(map(resource_key, dropped))
            f.evidence.raw = [
                r for r in f.evidence.raw if resource_key(str(r.get("resource", ""))) not in keys
            ]
        kept.append(f)
    return kept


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
    candidates = _dedupe_compute_optimizer(candidates)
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


def _compose_headline(findings: list[Finding], region: str, narrative: str | None) -> str:
    if not findings:
        return f"No performance findings in {region}"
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
    base = f"{len(findings)} performance findings in {region} ({sev_str}) — {actionable} actionable"
    if narrative:
        return f"{base}. {narrative}"
    return base


def main() -> None:
    import argparse
    import os as _os

    p = argparse.ArgumentParser(description="Performance Scanner local runner")
    p.add_argument("--region", required=True, help="AWS region to scan")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out",
        default=None,
        help="Output path (default: out/performance-scanner-{region}-{run_id}.json)",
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
        f"Running Performance Scanner v{__version__} against account {account_id} region {args.region} "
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

    out_path = args.out or f"out/performance-scanner-{args.region}-{run.run_id}.json"
    _os.makedirs(_os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
