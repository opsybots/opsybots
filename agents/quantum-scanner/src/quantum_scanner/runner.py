# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone

import boto3
from ulid import ULID

from opsybots_agents import inference
from opsybots_agents import output_contract
from opsybots_agents import suppressions as suppressions_module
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
    CheckResult,
    Finding,
    RunMetrics,
    RunStatus,
    RunSummary,
    Scope,
    SeverityCounts,
)

from . import AGENT_ID, __version__
from . import agent as agent_module
from .inventory import InventoryItem
from .scanners.api_clients import scan_aws_api_client_key_exchange
from .scanners.api_gateway import scan_api_gateway_key_exchange
from .scanners.certificates import scan_private_ca_algorithms, scan_public_cert_p256_chains
from .scanners.cognito import scan_cognito_domain_key_exchange
from .scanners.database import scan_database_key_exchange
from .scanners.kms import scan_kms_encryption_keys, scan_kms_signing_keys
from .scanners.load_balancers import scan_elb_listener_key_exchange
from .scanners.opensearch import scan_opensearch_key_exchange
from .scanners.tracked import (
    scan_cloudfront_key_exchange,
    scan_iot_domain_key_exchange,
    scan_signing_profiles,
)
from .scanners.transfer import scan_transfer_key_exchange
from .scanners.vpn import scan_vpn_key_exchange

UTC = timezone.utc

KEY_EXCHANGE = "key-exchange"
KEYS_AND_CERTS = "keys-and-certificates"

# A narrative that says any of these is dropped: nothing this agent can see supports a claim that
# an account is safe against a quantum computer, and the headline is the line people quote.
_FORBIDDEN_CLAIMS = ("quantum-safe", "quantum safe", "quantum-proof", "quantum proof")

# Said only when every planned check passed: an empty run with a refused or crashed check has not
# looked everywhere, so it gets a count of what was not verified instead of an all-clear.
_CLEAN_NARRATIVE = "Scanners ran cleanly; no post-quantum readiness gaps were found."


@dataclass
class RegionResult:
    run: AgentRun
    inventory: list[InventoryItem]
    results: list[ScannerResult]


def _build_plan(
    region: str,
    session: boto3.Session,
    inventory: list[InventoryItem] | None = None,
    resource_prefix: str | None = None,
    dashboard_principal_arn: str | None = None,
    account_id: str | None = None,
) -> list[PlannedScan]:
    """`resource_prefix` is this deployment's own prefix and `dashboard_principal_arn` its
    dashboard's role, so the CloudTrail check can tell OpsyBots' own principals from the
    customer's; unset, it classifies none of them that way. `account_id` is the scanned account."""
    inv: list[InventoryItem] = inventory if inventory is not None else []

    def client(name: str):
        return session.client(name, region_name=region)

    elbv2, elb = client("elbv2"), client("elb")
    apigateway, apigatewayv2 = client("apigateway"), client("apigatewayv2")
    transfer, ec2, opensearch = client("transfer"), client("ec2"), client("opensearch")
    cognito, rds, elasticache = client("cognito-idp"), client("rds"), client("elasticache")
    cloudtrail, iot, kms = client("cloudtrail"), client("iot"), client("kms")
    acmpca, acm, signer = client("acm-pca"), client("acm"), client("signer")

    # Each lambda reads its own clients from the enclosing scope, which is never rebound, so no
    # entry can pick up another's. The names are literals, not the scanners' CHECK_* constants,
    # because check-agents reads them statically to match the best-practice catalog; a test pins
    # each literal to its constant.
    plan: list[PlannedScan] = [
        PlannedScan(
            "elb_listener_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_elb_listener_key_exchange(region, elbv2, elb, inv),
        ),
        PlannedScan(
            "api_gateway_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_api_gateway_key_exchange(region, apigateway, apigatewayv2, inv),
        ),
        PlannedScan(
            "transfer_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_transfer_key_exchange(region, transfer, inv),
        ),
        PlannedScan(
            "vpn_key_exchange", KEY_EXCHANGE, lambda: scan_vpn_key_exchange(region, ec2, inv)
        ),
        PlannedScan(
            "opensearch_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_opensearch_key_exchange(region, opensearch, inv),
        ),
        PlannedScan(
            "cognito_domain_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_cognito_domain_key_exchange(region, cognito, inv),
        ),
        PlannedScan(
            "database_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_database_key_exchange(region, rds, elasticache, inv),
        ),
        PlannedScan(
            "aws_api_client_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_aws_api_client_key_exchange(
                region,
                cloudtrail,
                inv,
                resource_prefix=resource_prefix,
                dashboard_principal_arn=dashboard_principal_arn,
                account_id=account_id,
            ),
        ),
        PlannedScan(
            "iot_domain_key_exchange",
            KEY_EXCHANGE,
            lambda: scan_iot_domain_key_exchange(region, iot, inv),
        ),
        PlannedScan(
            "kms_encryption_keys",
            KEYS_AND_CERTS,
            lambda: scan_kms_encryption_keys(region, kms, inv),
        ),
        PlannedScan(
            "kms_signing_keys", KEYS_AND_CERTS, lambda: scan_kms_signing_keys(region, kms, inv)
        ),
        PlannedScan(
            "private_ca_algorithms",
            KEYS_AND_CERTS,
            lambda: scan_private_ca_algorithms(region, acmpca, inv),
        ),
        PlannedScan(
            "public_cert_p256_chains",
            KEYS_AND_CERTS,
            lambda: scan_public_cert_p256_chains(region, acm, inv),
        ),
        PlannedScan(
            "signing_profiles", KEYS_AND_CERTS, lambda: scan_signing_profiles(region, signer, inv)
        ),
    ]
    if region == "us-east-1":
        # CloudFront is account-global; run it once, in the us-east-1 pass, against its home region.
        cloudfront = session.client("cloudfront", region_name="us-east-1")
        plan.append(
            PlannedScan(
                "cloudfront_key_exchange",
                KEY_EXCHANGE,
                lambda: scan_cloudfront_key_exchange(cloudfront, inv),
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
    resource_prefix: str | None = None,
    dashboard_principal_arn: str | None = None,
) -> RegionResult:
    started = datetime.now(UTC)
    session = session or boto3.Session(region_name=region)
    # The onboarding template sets both, from ResourcePrefix and DashboardPrincipalArn; empty means
    # unset.
    if resource_prefix is None:
        resource_prefix = os.environ.get("RESOURCE_PREFIX") or None
    if dashboard_principal_arn is None:
        dashboard_principal_arn = os.environ.get("DASHBOARD_PRINCIPAL_ARN") or None
    inventory: list[InventoryItem] = []
    plan = _build_plan(
        region, session, inventory, resource_prefix, dashboard_principal_arn, account_id
    )
    results = [run_scan(s) for s in plan]
    candidates: list[Finding] = [f for r in results for f in r.findings]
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

    headline = _compose_headline(findings, region, narrative, checks)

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
    return RegionResult(run=run, inventory=inventory, results=results)


def _counts_it(f: Finding) -> bool:
    return not (f.metadata and f.metadata.get("suppressed") is True)


def _narrative_ok(text: str) -> bool:
    lowered = text.lower()
    return not any(claim in lowered for claim in _FORBIDDEN_CLAIMS)


def _compose_headline(
    findings: list[Finding],
    region: str,
    narrative: str | None,
    checks: list[CheckResult] | None = None,
) -> str:
    if not findings:
        planned = checks or []
        unverified = sum(1 for c in planned if c.status == "error")
        if unverified:
            # No all-clear: a refused or crashed check may hide exactly the gap it reads.
            base = (
                f"Quantum readiness: {unverified} of {len(planned)} checks in {region} could "
                "not be verified"
            )
        elif all(c.status == "pass" for c in planned):
            base = f"No post-quantum findings in {region}"
            if narrative == "":
                # The review had nothing to read and said nothing (agent.py); only here, with
                # every check known to have passed, is the clean sentence true.
                narrative = _CLEAN_NARRATIVE
        else:
            base = f"Quantum readiness: no open post-quantum findings in {region}"
    else:
        counts = SeverityCounts.from_findings(findings)
        sev_parts = []
        for level in ("critical", "high", "medium", "low", "info"):
            n = getattr(counts, level)
            if n:
                sev_parts.append(f"{n} {level}")
        sev_str = ", ".join(sev_parts) if sev_parts else "no findings"
        base = f"Quantum readiness: {len(findings)} post-quantum findings in {region} ({sev_str})"
        chrome = [
            f for f in findings if f.finding_id.startswith("qr-acm-p256-chrome") and _counts_it(f)
        ]
        if chrome:
            n = sum(f.resource.total_count or len(f.resource.ids) for f in chrome)
            base = f"{base}; {n} certificates before Chrome's P-256 cutoff"
    if narrative and _narrative_ok(narrative):
        # NOTE: the em dash below is the dashboard splitHeadline delimiter (code contract).
        return f"{base} — {narrative}"
    return base


def main() -> None:
    import argparse

    p = argparse.ArgumentParser(description="Quantum Scanner local runner")
    p.add_argument("--region", required=True, help="AWS region to scan")
    p.add_argument("--account-id", default=None, help="AWS account id (default: from STS)")
    p.add_argument("--environment", default="prod", help="Environment label for scope.environment")
    p.add_argument(
        "--out",
        default=None,
        help="Output path (default: out/quantum-scanner-{region}-{run_id}.json)",
    )
    p.add_argument("--no-llm", action="store_true", help="Skip the Bedrock review step")
    p.add_argument("--findings-bucket", default=None, help="Apply suppressions from this S3 bucket")
    p.add_argument(
        "--assume-role-arn", default=None, help="Assume this role before scanning (cross-account)"
    )
    p.add_argument("--external-id", default=None, help="ExternalId for the assumed role")
    p.add_argument(
        "--resource-prefix",
        default=None,
        help=(
            "This deployment's ResourcePrefix, so OpsyBots' own roles are not reported "
            "(default: RESOURCE_PREFIX from the environment, else unset)"
        ),
    )
    p.add_argument(
        "--dashboard-principal-arn",
        default=None,
        help=(
            "This deployment's dashboard role ARN, so the dashboard's own roles are not reported "
            "(default: DASHBOARD_PRINCIPAL_ARN from the environment, else unset)"
        ),
    )
    args = p.parse_args()

    session = build_session(
        args.region, assume_role_arn=args.assume_role_arn, external_id=args.external_id
    )
    account_id = args.account_id or session.client("sts").get_caller_identity()["Account"]
    print(
        f"Running Quantum Scanner v{__version__} against account {account_id} region {args.region} "
        f"(llm={'off' if args.no_llm else 'on'})"
    )
    t0 = time.perf_counter()
    result = run_region(
        account_id,
        args.region,
        args.environment,
        use_llm=not args.no_llm,
        findings_bucket=args.findings_bucket,
        session=session,
        resource_prefix=args.resource_prefix,
        dashboard_principal_arn=args.dashboard_principal_arn,
    )
    elapsed = time.perf_counter() - t0
    run, results = result.run, result.results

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

    out_path = args.out or f"out/quantum-scanner-{args.region}-{run.run_id}.json"
    os.makedirs(os.path.dirname(out_path) or ".", exist_ok=True)
    with open(out_path, "w") as f:
        f.write(run.model_dump_json(indent=2))
    print(f"\nWrote {out_path}")


if __name__ == "__main__":
    main()
