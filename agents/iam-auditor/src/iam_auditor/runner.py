# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import time
from datetime import datetime, timezone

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
from . import scanners

# IAM is account-global; we record the run under us-east-1 because that's where the IAM endpoint
# is hosted and it keeps Athena partitioning consistent across agents.
SCOPE_REGION = "us-east-1"


def _build_plan(ctx: scanners.IamContext) -> list[PlannedScan]:
    own = OwnResources.from_env(ctx.account_id)
    return [
        # Tier 1, root + credential hygiene
        PlannedScan("root_account", None, lambda: scanners.scan_root_account(ctx)),
        PlannedScan("users_stale", None, lambda: scanners.scan_stale_users(ctx)),
        PlannedScan("users_no_mfa", None, lambda: scanners.scan_users_without_mfa(ctx)),
        PlannedScan(
            "users_deprovisioned_zombie", None, lambda: scanners.scan_deprovisioned_users(ctx)
        ),
        PlannedScan("access_keys_stale", None, lambda: scanners.scan_old_access_keys(ctx)),
        PlannedScan("access_keys_unused", None, lambda: scanners.scan_unused_access_keys(ctx)),
        PlannedScan("passwords_old", None, lambda: scanners.scan_password_age(ctx)),
        # Tier 1, trust + privilege anomalies
        PlannedScan(
            "cross_account_trust_no_extid",
            None,
            lambda: scanners.scan_cross_account_trust_no_extid(ctx),
        ),
        PlannedScan(
            "inline_wildcard_admin", None, lambda: scanners.scan_wildcard_admin_attachments(ctx)
        ),
        PlannedScan("passrole_wildcard", None, lambda: scanners.scan_passrole_wildcard(ctx)),
        # Tier 2, hygiene
        PlannedScan(
            "policies_unattached", None, lambda: scanners.scan_unattached_managed_policies(ctx)
        ),
        PlannedScan("roles_unused", None, lambda: scanners.scan_unused_roles(ctx, own=own)),
        PlannedScan("users_inline_policies", None, lambda: scanners.scan_user_inline_policies(ctx)),
        PlannedScan(
            "service_users_with_passwords",
            None,
            lambda: scanners.scan_service_users_with_passwords(ctx),
        ),
        PlannedScan("mfa_orphans", None, lambda: scanners.scan_orphan_virtual_mfa(ctx)),
        PlannedScan("server_certs", None, lambda: scanners.scan_server_certificates(ctx)),
        PlannedScan("password_policy", None, lambda: scanners.scan_password_policy(ctx)),
        # Tier 3, inventory / info
        PlannedScan("identity_providers", None, lambda: scanners.scan_identity_providers(ctx)),
        PlannedScan("groups_inventory", None, lambda: scanners.scan_groups_inventory(ctx)),
        PlannedScan("organization", None, lambda: scanners.scan_organization_state(ctx)),
        PlannedScan("access_analyzer", None, lambda: scanners.scan_access_analyzer_findings(ctx)),
    ]


def run_account(
    account_id: str,
    environment: str = "prod",
    use_llm: bool = True,
    findings_bucket: str | None = None,
    session: boto3.Session | None = None,
) -> tuple[AgentRun, list[ScannerResult]]:
    started = datetime.now(timezone.utc)
    session = session or boto3.Session(region_name=SCOPE_REGION)
    iam = session.client("iam", region_name=SCOPE_REGION)
    organizations = session.client("organizations", region_name=SCOPE_REGION)

    # Access Analyzer is REGIONAL. One us-east-1 client made every analyzer outside that region
    # invisible, so a multi-region gap was indistinguishable from having no analyzer at all.
    # The deployment's own configured region set is the honest scope, the same set the
    # self-deploy fan-out uses; absent it, the single region this agent records runs under.
    aa_regions = sorted(set(regions_from_env(default=SCOPE_REGION)))
    access_analyzer_by_region = {
        r: session.client("accessanalyzer", region_name=r) for r in aa_regions
    }

    ctx_t0 = time.perf_counter()
    ctx = scanners.build_context(
        account_id,
        iam=iam,
        organizations=organizations,
        access_analyzer_by_region=access_analyzer_by_region,
    )
    ctx_duration = time.perf_counter() - ctx_t0

    plan = _build_plan(ctx)
    plan_results = [run_scan(s) for s in plan]
    # _context_prefetch is timing instrumentation, not a scan: it belongs in the run's error and
    # duration accounting but must never reach build_check_results, or every run carries a check
    # no catalog entry can explain.
    results = [
        ScannerResult(name="_context_prefetch", findings=[], duration_s=ctx_duration),
        *plan_results,
    ]
    candidates: list[Finding] = [f for r in results for f in r.findings]
    errors = [r for r in results if r.error]
    scope = Scope(aws_account_id=account_id, aws_region=SCOPE_REGION, environment=environment)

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

    checks = build_check_results(plan_results, reviewed, findings)

    headline = _compose_headline(findings, narrative)

    completed = datetime.now(timezone.utc)
    # -1 for context prefetch entry
    status: RunStatus = run_status_of(errors, len(results) - 1, checks)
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


def _compose_headline(findings: list[Finding], narrative: str | None) -> str:
    actionable = [f for f in findings if f.severity != "info"]
    if not findings:
        return "No IAM findings"
    counts = SeverityCounts.from_findings(findings)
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
    base = f"{len(findings)} IAM findings ({sev_str}) — {len(actionable)} actionable"
    if narrative:
        return f"{base}. {narrative}"
    return base


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="IAM Auditor local runner")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out", default=None, help="Output path (default: out/iam-auditor-{run_id}.json)"
    )
    p.add_argument(
        "--no-llm", action="store_true", help="Skip the Bedrock review step (scanners only)"
    )
    p.add_argument("--findings-bucket", default=None, help="Apply suppressions from this S3 bucket")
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
        SCOPE_REGION, assume_role_arn=args.assume_role_arn, external_id=args.external_id
    )
    account_id = args.account_id or session.client("sts").get_caller_identity()["Account"]
    print(
        f"Running IAM Auditor v{__version__} against account {account_id} (llm={'off' if args.no_llm else 'on'})"
    )
    t0 = time.perf_counter()
    run, results = run_account(
        account_id,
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
            f"  {flag} {r.name:35s} {r.duration_s:6.2f}s  findings={len(r.findings)}  {r.error or ''}"
        )

    out_path = args.out or f"out/iam-auditor-{run.run_id}.json"
    import os as _os

    _os.makedirs(_os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
