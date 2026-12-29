# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import time
from datetime import datetime, timedelta, timezone

import boto3
from ulid import ULID

from opsybots_agents import inference
from opsybots_agents import output_contract
from opsybots_agents import suppressions as suppressions_module
from opsybots_agents.multiregion import regions_from_env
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
from . import reconcile
from . import scanners


def _build_plan(region: str, session: boto3.Session, account_id: str) -> list[PlannedScan]:
    ec2 = session.client("ec2", region_name=region)
    elbv2 = session.client("elbv2", region_name=region)
    cloudwatch = session.client("cloudwatch", region_name=region)
    logs = session.client("logs", region_name=region)
    rds = session.client("rds", region_name=region)
    dms = session.client("dms", region_name=region)
    transfer = session.client("transfer", region_name=region)
    acm_pca = session.client("acm-pca", region_name=region)
    wafv2 = session.client("wafv2", region_name=region)
    ecs = session.client("ecs", region_name=region)
    amplify = session.client("amplify", region_name=region)
    ds = session.client("ds", region_name=region)
    compute_optimizer = session.client("compute-optimizer", region_name=region)

    own = OwnResources.from_env(account_id)
    plan: list[PlannedScan] = [
        PlannedScan(
            "ebs_unattached", None, lambda: scanners.scan_unattached_ebs_volumes(region, ec2)
        ),
        PlannedScan("ebs_gp2", None, lambda: scanners.scan_gp2_volumes(region, ec2)),
        PlannedScan("ebs_old_snapshots", None, lambda: scanners.scan_orphan_snapshots(region, ec2)),
        PlannedScan("eip_unassociated", None, lambda: scanners.scan_unassociated_eips(region, ec2)),
        PlannedScan("elb_idle", None, lambda: scanners.scan_idle_load_balancers(region, elbv2)),
        PlannedScan(
            "natgw_idle", None, lambda: scanners.scan_idle_nat_gateways(region, ec2, cloudwatch)
        ),
        PlannedScan(
            "logs_no_retention",
            None,
            lambda: scanners.scan_log_groups_no_retention(region, logs, own),
        ),
        PlannedScan(
            "logs_long_retention",
            None,
            lambda: scanners.scan_log_groups_long_retention(region, logs),
        ),
        PlannedScan(
            "alarms_stale", None, lambda: scanners.scan_alarms_insufficient_data(region, cloudwatch)
        ),
        PlannedScan(
            "rds_multiaz_nonprod", None, lambda: scanners.scan_rds_multiaz_nonprod(region, rds)
        ),
        PlannedScan(
            "rds_oversized_storage",
            None,
            lambda: scanners.scan_rds_oversized_storage(region, rds, cloudwatch),
        ),
        PlannedScan(
            "rds_idle_cpu", None, lambda: scanners.scan_rds_idle_cpu(region, rds, cloudwatch)
        ),
        PlannedScan(
            "rds_old_snapshots", None, lambda: scanners.scan_rds_old_manual_snapshots(region, rds)
        ),
        PlannedScan(
            "dms_idle", None, lambda: scanners.scan_dms_idle_replication_instances(region, dms)
        ),
        PlannedScan(
            "transfer_idle",
            None,
            lambda: scanners.scan_transfer_family_idle(region, transfer, cloudwatch),
        ),
        PlannedScan("pca_unused", None, lambda: scanners.scan_unused_private_cas(region, acm_pca)),
        PlannedScan(
            "waf_unassoc_regional",
            None,
            lambda: scanners.scan_unassociated_waf_acls(region, wafv2, scope="REGIONAL"),
        ),
        PlannedScan(
            "ecs_empty_clusters", None, lambda: scanners.scan_ecs_empty_clusters(region, ecs)
        ),
        PlannedScan(
            "ecs_idle_services", None, lambda: scanners.scan_ecs_idle_services(region, ecs)
        ),
        PlannedScan(
            "amplify_stale_apps", None, lambda: scanners.scan_amplify_stale_apps(region, amplify)
        ),
        PlannedScan(
            "ds_inventory", None, lambda: scanners.scan_directory_service_inventory(region, ds)
        ),
        PlannedScan(
            "compute_optimizer_rightsizing",
            None,
            lambda: scanners.scan_compute_optimizer_rightsizing(region, compute_optimizer, own),
        ),
    ]

    # Cost Explorer is a GLOBAL service reached on a us-east-1 endpoint, so this is callable
    # from whichever region is being scanned. It used to sit in the us-east-1-only block below
    # on the belief that CE is a us-east-1 service, which meant a deployment that never picked
    # us-east-1 was the one deployment that could not be told it had unscanned spend. Since the
    # finding is about the scan's own coverage, that was backwards. Planning it on the
    # alphabetically-first configured region emits it exactly once per run set for any region
    # set, and unlike "the first entry in REGIONS" it does not move when rotated_regions
    # reorders the scan by ISO week.
    scoped_regions = regions_from_env(default=region)
    if region == sorted(scoped_regions)[0]:
        ce_global = session.client("ce", region_name="us-east-1")
        drift_end = datetime.now(timezone.utc).date().replace(day=1)
        drift_start = (drift_end - timedelta(days=1)).replace(day=1)
        plan.append(
            PlannedScan(
                "cross_region_drift",
                None,
                # The scoped set is the deployment's own, read from the same REGIONS env
                # var the self-deploy fan-out uses. Absent it, the only region we can
                # honestly claim to scan is the one we are scanning.
                lambda: scanners.scan_cross_region_drift(
                    region,
                    ce_global,
                    str(drift_start),
                    str(drift_end),
                    scoped_regions,
                ),
            )
        )

    if region == "us-east-1":
        ce = session.client("ce", region_name="us-east-1")
        ga = session.client("globalaccelerator", region_name="us-west-2")
        qs = session.client("quicksight", region_name="us-east-1")
        # CloudFront is a global service; always call it in us-east-1 regardless of
        # the scanned region (same pattern as the ce/ga/qs clients above).
        cloudfront = session.client("cloudfront", region_name="us-east-1")
        end = datetime.now(timezone.utc).date().replace(day=1)
        start = (end - timedelta(days=1)).replace(day=1)
        plan.extend(
            [
                PlannedScan(
                    "ga_no_endpoints",
                    None,
                    lambda: scanners.scan_global_accelerator_no_endpoints(region, ga),
                ),
                PlannedScan(
                    "waf_unassoc_cloudfront",
                    None,
                    lambda: scanners.scan_unassociated_waf_acls(
                        region, wafv2, scope="CLOUDFRONT", cloudfront=cloudfront
                    ),
                ),
                PlannedScan(
                    "top_spenders",
                    None,
                    lambda: scanners.scan_top_spenders(region, ce, str(start), str(end)),
                ),
                PlannedScan(
                    "quicksight_stale_dashboards",
                    None,
                    lambda: scanners.scan_quicksight_stale_dashboards(account_id, qs),
                ),
                PlannedScan(
                    "quicksight_stale_datasets",
                    None,
                    lambda: scanners.scan_quicksight_stale_datasets(account_id, qs),
                ),
                PlannedScan(
                    "quicksight_users",
                    None,
                    lambda: scanners.scan_quicksight_user_inventory(account_id, qs),
                ),
            ]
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
    started = datetime.now(timezone.utc)
    session = session or boto3.Session(region_name=region)
    plan = _build_plan(region, session, account_id)
    results = [run_scan(s) for s in plan]
    candidates: list[Finding] = [f for r in results for f in r.findings]
    candidates = reconcile.reconcile_compute_optimizer(candidates)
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

    # After LLM review, before suppression. See opsybots_agents.scanning.build_check_results.
    reviewed = list(findings)

    if findings_bucket:
        try:
            doc = suppressions_module.load(findings_bucket, AGENT_ID)
            findings, applied, expired, partial_summaries = suppressions_module.apply(
                findings, doc, rescale_impact=True
            )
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

    completed = datetime.now(timezone.utc)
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
        return f"No cost-waste findings in {region}"
    counts = SeverityCounts.from_findings(findings)
    # An informational finding is a pointer, not money. #457: cw-cross-region-drift booked the
    # entire bill of every unscanned region here, so a customer whose REGIONS is narrower than
    # their spend footprint (the common case, since REGIONS is what you pay to scan) had their
    # own production bill sold back to them as recoverable savings. Filtering on action_type
    # rather than on that one finding_id keeps the next such finding out too.
    total_waste = sum(
        -(f.recommendation.estimated_impact_usd_monthly or 0)
        for f in findings
        if (f.recommendation.estimated_impact_usd_monthly or 0) < 0
        and f.recommendation.action_type != "informational"
        and not (f.metadata and f.metadata.get("suppressed") is True)
    )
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
    base = f"{len(findings)} findings in {region} ({sev_str}) — ~${total_waste:,.0f}/mo identified waste"
    if narrative:
        return f"{base}. {narrative}"
    return base


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="Cost Watchdog local runner (no LLM)")
    p.add_argument("--region", required=True, help="AWS region to scan")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out",
        default=None,
        help="Output path (default: out/cost-watchdog-{region}-{run_id}.json)",
    )
    p.add_argument(
        "--no-llm", action="store_true", help="Skip the Bedrock review step (scanners only)"
    )
    p.add_argument(
        "--findings-bucket",
        default=None,
        help="Apply suppressions from this S3 bucket (also where deployed Lambda writes findings)",
    )
    p.add_argument(
        "--assume-role-arn",
        default=None,
        help="Assume this role before scanning (cross-account); default: ambient credentials",
    )
    p.add_argument(
        "--external-id",
        default=None,
        help="ExternalId for the assumed role (confused-deputy protection)",
    )
    args = p.parse_args()

    session = build_session(
        args.region, assume_role_arn=args.assume_role_arn, external_id=args.external_id
    )
    account_id = args.account_id or session.client("sts").get_caller_identity()["Account"]
    print(
        f"Running Cost Watchdog v{__version__} against account {account_id} region {args.region} (llm={'off' if args.no_llm else 'on'})"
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
            f"  {flag} {r.name:25s} {r.duration_s:6.2f}s  findings={len(r.findings)}  {r.error or ''}"
        )

    out_path = args.out or f"out/cost-watchdog-{args.region}-{run.run_id}.json"
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
