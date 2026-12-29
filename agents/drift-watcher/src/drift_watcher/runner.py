# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import datetime, timezone

import boto3
from ulid import ULID

from opsybots_agents import suppressions as suppressions_module
from opsybots_agents.own_resources import OwnResources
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
from . import diff as diff_module
from . import snapshot as snapshot_module
from .inventory import enumerate_resources, own_arns

UTC = timezone.utc


def _affected(f: Finding) -> int:
    """How many resources a drift finding covers, before `Resource.capped` truncated its ids.

    Findings are built with `Resource.capped`, which stores at most RESOURCE_ID_CAP ids and
    records the real count in `total_count` (#226). Summing `len(resource.ids)` therefore
    undercounted the headline the moment an account crossed the cap: 814 new resources read as
    "200 resource(s) appeared", so the headline got QUIETER the bigger the drift was, which is
    the opposite of what this agent is for (#297).

    `total_count` is None on every finding written before v0.15.0, and absent means unknown
    rather than zero, so the id count is the right fallback. Same rule as the dashboard's
    `affectedTotal`, which keeps the headline and the Affected panel in agreement.
    """
    return f.resource.total_count if f.resource.total_count is not None else len(f.resource.ids)


def _headline(findings: list[Finding], region: str, baseline: bool, errors: list[dict]) -> str:
    if errors:
        return f"Drift scan incomplete for {region} (errors)"
    if baseline:
        return f"Baseline established for {region}"
    added = sum(_affected(f) for f in findings if f.finding_id.startswith("drift-added-"))
    removed = sum(_affected(f) for f in findings if f.finding_id.startswith("drift-removed-"))
    if not added and not removed:
        if any(f.finding_id.startswith("drift-opsybots-") for f in findings):
            return f"Only OpsyBots' own resources changed in {region}"
        return f"No resource changes in {region}"
    return f"{added} resource(s) appeared, {removed} disappeared in {region}"


def run_region(
    account_id: str,
    region: str,
    environment: str = "prod",
    *,
    findings_bucket: str,
    kms_key_id: str | None = None,
    session: boto3.Session | None = None,
    tagging=None,
    s3=None,
) -> tuple[AgentRun, list[dict]]:
    started = datetime.now(UTC)
    session = session or boto3.Session(region_name=region)
    tagging = tagging or session.client("resourcegroupstaggingapi", region_name=region)
    s3 = s3 or session.client("s3")
    errors: list[dict] = []
    baseline = False

    try:
        resources = enumerate_resources(region, tagging)
    except Exception as e:
        errors.append({"stage": "enumerate", "error": f"{type(e).__name__}: {e}"})
        return _build_run(account_id, region, environment, [], started, errors), errors

    try:
        prior = snapshot_module.read_snapshot(findings_bucket, account_id, region, s3)
    except Exception as e:
        errors.append({"stage": "read_snapshot", "error": f"{type(e).__name__}: {e}"})
        return _build_run(account_id, region, environment, [], started, errors), errors

    current = set(resources)
    own = OwnResources.from_env(account_id)
    current_own = own_arns(resources, own)
    if prior is None:
        baseline = True
        findings = [diff_module.build_baseline_finding(len(current), region)]
    else:
        added, removed = diff_module.diff_inventory(prior.arns, current)
        own_added = [a for a in added if a in current_own]
        own_removed = [a for a in removed if a in prior.own or own.resource(a)]
        findings = diff_module.build_added_findings(
            [a for a in added if a not in current_own], region
        )
        removed_f = diff_module.build_removed_finding(
            [a for a in removed if a not in own_removed], region
        )
        if removed_f:
            findings.append(removed_f)
        findings += diff_module.build_own_findings(own_added, own_removed, region)

    try:
        snapshot_module.write_snapshot(
            findings_bucket,
            account_id,
            region,
            current,
            started.isoformat(),
            s3,
            kms_key_id=kms_key_id,
            own=current_own,
        )
    except Exception as e:
        errors.append({"stage": "write_snapshot", "error": f"{type(e).__name__}: {e}"})

    try:
        doc = suppressions_module.load(findings_bucket, AGENT_ID, s3=s3)
        findings, applied, expired, partials = suppressions_module.apply(findings, doc)
        notice = suppressions_module.build_notice_finding(
            AGENT_ID, findings_bucket, applied, expired, partials
        )
        if notice:
            findings.append(notice)
    except Exception as e:
        errors.append({"stage": "suppressions", "error": f"{type(e).__name__}: {e}"})

    return _build_run(
        account_id, region, environment, findings, started, errors, baseline=baseline
    ), errors


def _build_run(
    account_id, region, environment, findings, started, errors, baseline=False
) -> AgentRun:
    completed = datetime.now(UTC)
    status: RunStatus = "partial" if errors else "success"
    scope = Scope(aws_account_id=account_id, aws_region=region, environment=environment)
    return AgentRun(
        agent_id=AGENT_ID,
        agent_version=__version__,
        run_id=str(ULID()),
        run_started_at=started,
        run_completed_at=completed,
        run_status=status,
        run_error=None if not errors else "; ".join(f"{e['stage']}: {e['error']}" for e in errors),
        scope=scope,
        summary=RunSummary(
            findings_count=len(findings),
            severity_counts=SeverityCounts.from_findings(findings),
            headline=_headline(findings, region, baseline, errors),
        ),
        metrics=RunMetrics(
            tokens_input=0,
            tokens_output=0,
            model_cost_usd=0.0,
            duration_seconds=(completed - started).total_seconds(),
            llm_status="disabled",
        ),
        # Empty, not None. This agent has no scan plan: it diffs an inventory snapshot, so it
        # contributes no best-practice checks. None would claim the run predates the field.
        checks=[],
        findings=findings,
    )
