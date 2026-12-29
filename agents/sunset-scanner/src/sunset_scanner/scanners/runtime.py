# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import date, datetime, timezone

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.schema import Finding

from ..eol_tables import LAMBDA_RUNTIME_DEPRECATION
from ..severity import base_severity
from ._common import _candidate, own_deadline, signals_for


def _own_functions_finding(
    region: str, rt: str, dep: date, days_until: int, versions_by_function: dict[str, list[str]]
) -> list[Finding]:
    """OpsyBots' own functions on this runtime. A release moves them, never the customer."""
    if not versions_by_function:
        return []
    names = sorted(versions_by_function)
    past = days_until <= 0
    graded = own_deadline(days_until)
    return [
        _candidate(
            **{**graded, "metadata": {**graded["metadata"], "eol_date": dep.isoformat()}},
            finding_id=f"sun-lambda-runtime-opsybots-{rt}-{region}",
            title=(
                f"{len(names)} of OpsyBots' own Lambda functions "
                f"{'runs' if len(names) == 1 else 'run'} on {rt} in {region}, which AWS "
                f"{'deprecated' if past else 'deprecates'} on {dep.isoformat()}"
            ),
            description=(
                "OpsyBots created these functions, and its releases move them to newer runtimes. "
                + (
                    "That date has passed, so AWS may no longer patch the runtime they use."
                    if past
                    else "Nothing changes for them before that date."
                )
            ),
            resource_type="aws:lambda:function",
            resource_ids=names,
            region=region,
            evidence_query=(
                "lambda.list_functions(FunctionVersion=ALL) filter Runtime in deprecated-runtime "
                "table, OpsyBots' own functions"
            ),
            evidence_raw={
                "runtime": rt,
                "deprecation_date": dep.isoformat(),
                "versions_by_function": versions_by_function,
            },
            tags=["lambda", "runtime", "end-of-support", "opsybots"],
        )
    ]


def scan_lambda_runtimes(
    region: str,
    lambda_client,
    now: date | None = None,
    table: dict | None = None,
    own: OwnResources = OwnResources(),
) -> list[Finding]:
    """Lambda functions on a deprecated (or soon-to-be-deprecated) runtime, grouped by runtime."""
    now = now or datetime.now(timezone.utc).date()
    table = table if table is not None else LAMBDA_RUNTIME_DEPRECATION

    # FunctionVersion="ALL" includes every PUBLISHED VERSION, not just $LATEST. Without it this
    # lens saw only $LATEST, so a function whose $LATEST had been migrated but whose alias still
    # pointed at a published version on the old runtime was invisible: that version still runs,
    # and AWS still blocks it on its own schedule. It is also what made this lens disagree with
    # the AWS Health notice for the same deprecation, 2 against 25 on a live account, since
    # Health counts versions (#296).
    #
    # The REMEDIATION unit is still the function, so versions are aggregated per function name
    # and resource_ids stays a list of functions. A customer migrates a function, not a version,
    # and a 25-row Affected list of version ARNs is not a checklist.
    by_runtime: dict[str, dict[str, list[str]]] = {}
    for page in lambda_client.get_paginator("list_functions").paginate(FunctionVersion="ALL"):
        for fn in page.get("Functions", []):
            rt = fn.get("Runtime")
            if rt in table:
                versions = by_runtime.setdefault(rt, {}).setdefault(fn["FunctionName"], [])
                versions.append(fn.get("Version") or "$LATEST")

    out: list[Finding] = []
    for rt, by_function in sorted(by_runtime.items()):
        dep = table[rt]
        days_until = (dep - now).days
        versions = {n: sorted(set(v)) for n, v in sorted(by_function.items())}
        ours = {n: v for n, v in versions.items() if own.named(n)}
        out += _own_functions_finding(region, rt, dep, days_until, ours)
        versions_by_function = {n: v for n, v in versions.items() if n not in ours}
        if not versions_by_function:
            continue
        names = list(versions_by_function)
        version_count = sum(len(v) for v in versions_by_function.values())
        forced = True  # a deprecated runtime blocks code updates on AWS's schedule
        past = days_until <= 0
        # Only worth saying when versions outnumber functions; otherwise it restates the count.
        version_note = (
            f" ({version_count} published versions affected)" if version_count > len(names) else ""
        )
        out.append(
            _candidate(
                finding_id=f"sun-lambda-runtime-{rt}-{region}",
                severity_str=base_severity(days_until, forced),
                title=(
                    f"{len(names)} Lambda function(s) on "
                    f"{'deprecated' if past else 'soon-deprecated'} runtime {rt} in {region}"
                    f"{version_note}"
                ),
                description=(
                    f"{len(names)} function(s) in {region} run on {rt}, which AWS "
                    f"{'deprecated on' if past else 'deprecates on'} {dep.isoformat()}. "
                    "From its deprecation date AWS may no longer patch the runtime and the Lambda "
                    "console stops creating or updating functions on it; later, on dates AWS "
                    "publishes per runtime, Lambda blocks creating functions on it and then updating "
                    "them, except to move them to a supported runtime."
                ),
                resource_type="aws:lambda:function",
                resource_ids=names,
                region=region,
                evidence_query=(
                    "lambda.list_functions(FunctionVersion=ALL) filter Runtime in "
                    "deprecated-runtime table"
                ),
                evidence_raw={
                    "runtime": rt,
                    "deprecation_date": dep.isoformat(),
                    "functions": names,
                    "affected_versions": version_count,
                    "versions_by_function": versions_by_function,
                },
                rec_summary=f"Migrate these functions off {rt} to a supported runtime before {dep.isoformat()}.",
                tags=["lambda", "runtime", "end-of-support"],
                metadata={
                    **signals_for(names),
                    "forced": forced,
                    "days_until": days_until,
                    "eol_date": dep.isoformat(),
                },
            )
        )
    return out
