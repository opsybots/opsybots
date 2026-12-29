# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding
from opsybots_agents.severity import SEVERITY_CEILING_KEY

from ._aggregations import (
    fetch_aggregation,
    severity_from_counts,
    sum_counts,
    unit_draft_severity,
)
from ._common import MINOR_TIERS, _candidate, stable_id

# Fleet precedent for the prod-signal token set: reliability-scanner, performance-scanner and
# sunset-scanner each define this in their scanners/_common.py and match by substring, not
# equality, so "production-web" or "Environment: prd" still reads as production. Their
# `looks_prod` takes an AWS tag LIST; Inspector's `instanceTags` is a plain dict, so the
# semantics are mirrored here rather than imported (the two agents are separate uv projects).
# Only the tag half of the fleet predicate is mirrored. The name half is reachable, since
# `instanceTags` carries every tag including the conventional `Name`, and is deliberately left
# out: the fleet's `looks_prod` substring-matches a name against tokens as short as "prod", and
# an instance name is free text, so "prod-data-reprocessor" or "liveness-probe-host" would read
# as production on nothing but a coincidence. A tag is a deliberate statement; a name is not.
# For the same reason matching is scoped to environment-like tag KEYS, the way the fleet scopes
# its _PROD_TAG_VALUES check, so an unrelated tag whose VALUE happens to contain a token
# ("Team: product", "CostCenter: delivery") cannot read as production.
_ENV_TAG_KEYS = ("environment", "env", "stage", "tier")
# Deliberate divergence from the fleet's narrower _PROD_TAG_VALUES (which omits "live"): once
# matching is key-scoped, "live" can only match an environment-like key's value
# (Environment: live-1), never an unrelated tag, so including it is safe here.
_PROD_TOKENS = ("prod", "production", "prd", "live")
_PHI_TAG_KEYS = ("compliance", "dataclassification")
_PHI_TAG_VALUES = {"hipaa", "phi", "pii", "hitrust"}


def _is_prod(tags: dict) -> bool:
    for key, value in (tags or {}).items():
        if key.strip().lower().replace("_", "").replace("-", "") in _ENV_TAG_KEYS:
            if any(pv in str(value).strip().lower() for pv in _PROD_TOKENS):
                return True
    return False


def _is_phi(tags: dict) -> bool:
    for key, value in (tags or {}).items():
        if key.strip().lower().replace("_", "").replace("-", "") in _PHI_TAG_KEYS:
            if str(value).strip().lower() in _PHI_TAG_VALUES:
                return True
    return False


def _unit_finding(
    *,
    region: str,
    kind: str,
    unit_id: str,
    counts: dict,
    resource_type: str,
    noun: str,
    rec_summary: str,
    extra_evidence: dict | None = None,
    metadata: dict | None = None,
    resource_ids: list[str] | None = None,
    unit_phrase: str | None = None,
    description: str | None = None,
) -> Finding:
    """One finding for one remediation unit.

    `unit_phrase` and `description` exist for the shared-layer case, where the counts belong to
    the member functions rather than to the unit the finding is titled after. Every other caller
    takes the defaults.
    """
    sev = unit_draft_severity(counts)
    critical = counts.get("critical") or 0
    high = counts.get("high") or 0
    subject = unit_phrase or f"{noun} {unit_id}"
    return _candidate(
        finding_id=stable_id(f"threat-vuln-{kind}", unit_id, region),
        severity_str=sev,
        title=f"{subject}: {critical} critical, {high} high vulnerabilities in {region}",
        description=description
        or (
            f"Inspector reports {counts.get('all') or 0} active findings on this {noun.lower()}, "
            f"of which {critical} are critical and {high} are high. Counts are complete for the "
            f"unit, not a sample."
        ),
        resource_type=resource_type,
        resource_ids=resource_ids or [unit_id],
        region=region,
        evidence_query=f"inspector2.list_finding_aggregations({kind})",
        evidence_raw={
            "critical": critical,
            "high": high,
            "medium": counts.get("medium") or 0,
            "all": counts.get("all") or 0,
            **(extra_evidence or {}),
        },
        rec_summary=rec_summary,
        tags=["inspector", "vulnerability", kind],
        metadata=metadata,
    )


def _minor_summary(region: str, kind: str, units: list[str], counts: dict) -> Finding:
    return _candidate(
        finding_id=f"threat-vuln-minor-{kind}-{region}",
        severity_str=severity_from_counts(counts),
        title=f"{len(units)} {kind} unit(s) with only lower-severity vulnerabilities in {region}",
        description=(
            "These units carry no critical or high Inspector findings. Address them on the "
            "normal patching cadence."
        ),
        resource_type="aws:inspector2:coverage",
        resource_ids=sorted(units),
        region=region,
        evidence_query=f"inspector2.list_finding_aggregations({kind}) (minor bucket)",
        # `severity_from_counts` falls medium -> low -> info, so BOTH tiers decide the grade
        # and recording only the medium count left low indistinguishable from info in a
        # stored run (#390). Same shape as the other two roll-ups, so a corpus sweep can read
        # all three the same way.
        evidence_raw={
            "units": len(units),
            "by_severity": {tier: counts.get(tier) or 0 for tier in MINOR_TIERS},
        },
        rec_summary="Patch the lower-severity findings during routine maintenance.",
        tags=["inspector", "vulnerability", kind, "summary"],
    )


def _split(rows: list[dict], counts_of) -> tuple[list[dict], list[dict]]:
    """(units carrying critical or high, the rest)."""
    major, minor = [], []
    for row in rows:
        c = counts_of(row) or {}
        (major if ((c.get("critical") or 0) > 0 or (c.get("high") or 0) > 0) else minor).append(row)
    return major, minor


def _repository_findings(region: str, rows: list[dict]) -> list[Finding]:
    major, minor = _split(rows, lambda r: r.get("severityCounts"))
    out = [
        _unit_finding(
            region=region,
            kind="repository",
            unit_id=r.get("repository") or "(unknown)",
            counts=r.get("severityCounts") or {},
            resource_type="aws:ecr:repository",
            noun="ECR repository",
            rec_summary=(
                "Rebuild the images in this repository on a current base and repush, redeploy "
                "the workloads that consume them, then delete superseded images nothing still "
                "runs, since Inspector keeps an image's findings open until the image is deleted "
                "or no longer scanned."
            ),
            extra_evidence={"affected_images": r.get("affectedImages") or 0},
        )
        for r in major
    ]
    if minor:
        out.append(
            _minor_summary(
                region,
                "repository",
                [r.get("repository") or "(unknown)" for r in minor],
                sum_counts(minor),
            )
        )
    return out


def _ec2_findings(region: str, rows: list[dict]) -> list[Finding]:
    major, minor = _split(rows, lambda r: r.get("severityCounts"))
    out = []
    for r in major:
        tags = r.get("instanceTags") or {}
        out.append(
            _unit_finding(
                region=region,
                kind="ec2",
                unit_id=r.get("instanceId") or "(unknown)",
                counts=r.get("severityCounts") or {},
                resource_type="aws:ec2:instance",
                noun="EC2 instance",
                rec_summary=(
                    "Patch the instance or replace it from a current AMI, then confirm Inspector "
                    "reports the findings closed."
                ),
                extra_evidence={"ami": r.get("ami")},
                metadata={"prod_signal": _is_prod(tags), "phi_signal": _is_phi(tags)},
            )
        )
    if minor:
        out.append(
            _minor_summary(
                region,
                "ec2",
                [r.get("instanceId") or "(unknown)" for r in minor],
                sum_counts(minor),
            )
        )
    return out


def _layer_assignment(layers: list[dict]) -> dict[str, str]:
    """function name -> the one layer ARN it is reported under.

    A function can appear under several layers. Pick the layer with the most attributed
    criticals, breaking ties on the ARN so the choice is deterministic and finding ids stay
    stable between runs.
    """
    best: dict[str, tuple[int, str]] = {}
    for row in layers:
        fn = row.get("functionName")
        arn = row.get("layerArn")
        if not fn or not arn:
            continue
        critical = (row.get("severityCounts") or {}).get("critical") or 0
        current = best.get(fn)
        if (
            current is None
            or critical > current[0]
            or (critical == current[0] and arn < current[1])
        ):
            best[fn] = (critical, arn)
    return {fn: arn for fn, (_, arn) in best.items()}


def _own_functions_finding(region: str, rows: list[dict]) -> list[Finding]:
    """OpsyBots' own functions, whose code only an OpsyBots release can change.

    A critical or high one is graded like the customer's own, because an update can fix it and the
    dashboard's web function answers the internet. Below that it is information.
    """
    if not rows:
        return []
    counts = sum_counts(rows)
    names = sorted(r.get("functionName") or "(unknown)" for r in rows)
    serious = counts["critical"] + counts["high"] > 0
    return [
        _candidate(
            finding_id=f"threat-vuln-lambda-opsybots-{region}",
            severity_str=unit_draft_severity(counts) if serious else "info",
            title=(
                f"{len(names)} of OpsyBots' own Lambda functions "
                f"{'has' if len(names) == 1 else 'have'} vulnerabilities in {region}: "
                f"{counts['critical']} critical, {counts['high']} high"
            ),
            description=(
                f"OpsyBots created these functions. Inspector reports {counts['all']} active "
                "findings on them. Only an OpsyBots release can change their code."
            ),
            resource_type="aws:lambda:function",
            resource_ids=names,
            region=region,
            evidence_query=(
                "inspector2.list_finding_aggregations(lambda), OpsyBots' own functions"
            ),
            evidence_raw={
                **{k: counts[k] for k in ("critical", "high", "medium", "all")},
                "functions": len(names),
            },
            rec_summary=(
                "Update OpsyBots to its latest release. If it is already on that release, the fix "
                "has to come in a later one."
                if serious
                else "No change needed beyond keeping OpsyBots up to date."
            ),
            action_type="manual_review" if serious else "informational",
            tags=["inspector", "vulnerability", "lambda", "opsybots"],
            metadata=None if serious else {SEVERITY_CEILING_KEY: "info"},
        )
    ]


def _lambda_findings(
    region: str, functions: list[dict], layers: list[dict], own: OwnResources
) -> list[Finding]:
    """Group vulnerable functions by shared layer, falling back to a single-function group.

    Counts always come from the AWS_LAMBDA_FUNCTION rows, never the LAMBDA_LAYER rows: a layer
    row describes only the layer-attributable share of a function's findings, so summing layer
    rows would undercount a function with its own stale bundled dependencies, and summing both
    would double count. The layer aggregation decides grouping only, never magnitude.
    """
    ours = [r for r in functions if own.named(r.get("functionName"))]
    functions = [r for r in functions if r not in ours]
    assignment = _layer_assignment(layers)
    groups: dict[str, list[dict]] = {}
    for row in functions:
        fn = row.get("functionName") or "(unknown)"
        groups.setdefault(assignment.get(fn, f"function:{fn}"), []).append(row)

    out: list[Finding] = _own_functions_finding(region, ours)
    minor_units: list[str] = []
    minor_rows: list[dict] = []
    for key, rows in sorted(groups.items()):
        counts = sum_counts(rows)
        names = sorted(r.get("functionName") or "(unknown)" for r in rows)
        if (counts["critical"] or 0) <= 0 and (counts["high"] or 0) <= 0:
            minor_units.extend(names)
            minor_rows.extend(rows)
            continue
        shared = not key.startswith("function:")
        unit_id = key if shared else names[0]
        # A layer group is titled after the layer but counted over its member functions, and
        # those totals include each function's own bundled-dependency CVEs, which the layer does
        # not explain and rebuilding it will not fix. Prose reading "N active findings on this
        # lambda layer" therefore overstates the layer: Inspector's own console, filtered to that
        # layer, reports fewer, and a customer cross-checking concludes the agent inflates counts.
        # Name the function scope in both the title and the description instead. Grouping and
        # counts are unchanged; only the attribution is.
        out.append(
            _unit_finding(
                region=region,
                kind="lambda",
                unit_id=unit_id,
                counts=counts,
                resource_type="aws:lambda:function",
                noun="Lambda layer" if shared else "Lambda function",
                unit_phrase=(
                    f"Lambda layer {unit_id} across {len(names)} functions" if shared else None
                ),
                description=(
                    (
                        f"Inspector reports {counts.get('all') or 0} active findings across the "
                        f"{len(names)} functions that share this layer, of which "
                        f"{counts.get('critical') or 0} are critical and "
                        f"{counts.get('high') or 0} are high. The total is the functions' own, so "
                        "it also covers findings in their individually bundled dependencies, "
                        "which rebuilding the layer will not clear. Counts are complete for those "
                        "functions, not a sample."
                    )
                    if shared
                    else None
                ),
                rec_summary=(
                    "Rebuild and republish the shared layer and update every function that uses "
                    "it, then refresh any dependencies those functions bundle themselves."
                    if shared
                    else "Update the function's bundled dependencies and redeploy it."
                ),
                extra_evidence={"functions": len(names), "shared_layer": key if shared else None},
                resource_ids=names,
            )
        )
    if minor_units:
        out.append(_minor_summary(region, "lambda", minor_units, sum_counts(minor_rows)))
    return out


def _reconcile(region: str, inspector, accounted: dict[str, int]) -> Finding | None:
    """Compare what the lens accounted for against Inspector's own account total.

    Advisory by design. A shortfall means findings exist that this lens did not describe, which
    the customer must be told; raising instead would turn a reporting gap into a lost region.
    """
    try:
        rows = fetch_aggregation(inspector, "ACCOUNT")
    except Exception as e:
        # A refusal is recorded so the check reads "not verified"; the unit findings survive.
        if isinstance(e, ClientError):
            skip_if_refused(e, "inspector2:ListFindingAggregations")
        # Broad on purpose: this call is advisory only, and its sole output is one Finding or
        # None. A narrower ClientError catch missed BotoCoreError subclasses (ReadTimeoutError,
        # ConnectTimeoutError, EndpointConnectionError), which would otherwise propagate out of
        # scan_inspector_vulnerabilities and discard every repository/EC2/Lambda finding already
        # computed for the region over a transient network blip on a check whose whole point is
        # to be non-fatal.
        return None
    if not rows:
        return None
    total = sum_counts(rows)
    if not total.get("all"):
        # A present ACCOUNT row with no severityCounts (or all-zero counts) is a broken
        # reference, not evidence the account has no findings. Treat it the same as no rows at
        # all: never claim reconciled from an empty reference, and never derive a shortfall from
        # one either.
        return None
    missing = {k: (total.get(k) or 0) - (accounted.get(k) or 0) for k in total}
    code_repo_total: dict[str, int] = {}
    if any(v > 0 for v in missing.values()):
        # The ACCOUNT aggregation is UNFILTERED, so it counts every resource type Inspector
        # scans for the account, including CODE_REPOSITORY. Inspector Code Security is a real,
        # separately-activated capability this lens does not describe as a remediation unit,
        # so its findings showed up as a permanent, unresolvable shortfall on every run, and
        # the recommendation blamed the agent.
        #
        # Deliberately an "exclude from the ACCOUNT side" fix rather than "add to the emitted
        # side": starting to emit per-code-repository findings is a separate feature decision.
        # Fetched only when a shortfall exists, so an account without Code Security pays
        # nothing, and a failure to read it leaves the gap reported rather than assumed away.
        try:
            code_repo_total = sum_counts(fetch_aggregation(inspector, "CODE_REPOSITORY"))
        except Exception as e:
            if isinstance(e, ClientError):
                skip_if_refused(e, "inspector2:ListFindingAggregations")
            code_repo_total = {}
        missing = {k: v - (code_repo_total.get(k) or 0) for k, v in missing.items()}
    if all(v <= 0 for v in missing.values()):
        return None
    return _candidate(
        finding_id=f"threat-vuln-reconciliation-{region}",
        severity_str="medium",
        title=f"Vulnerability reporting is incomplete in {region}",
        description=(
            "The per-resource Inspector roll-ups this agent read do not account for every "
            "active finding Inspector reports for the account. The findings above are accurate "
            "for the resources named; treat them as a lower bound rather than the whole picture."
        ),
        resource_type="aws:inspector2:coverage",
        resource_ids=["(account)"],
        region=region,
        evidence_query="inspector2.list_finding_aggregations(ACCOUNT) vs the emitted roll-ups",
        evidence_raw={
            "accounted": accounted,
            "account_total": total,
            "unaccounted": missing,
            "code_repository_excluded": code_repo_total,
        },
        rec_summary=(
            "Review Inspector directly for the full finding set, and report this as an agent "
            "coverage gap."
        ),
        action_type="informational",
        tags=["inspector", "vulnerability", "coverage", "reconciliation"],
    )


def scan_inspector_vulnerabilities(
    region: str, inspector, own: OwnResources = OwnResources()
) -> list[Finding]:
    try:
        status = inspector.batch_get_account_status()
    except ClientError as e:
        if skip_if_refused(e, "inspector2:BatchGetAccountStatus"):
            return []
        raise
    accounts = status.get("accounts", [])
    state = (accounts[0].get("state", {}) or {}).get("status") if accounts else None
    if state not in (None, "DISABLED", "SUSPENDED", "ENABLED"):
        # ENABLING, DISABLING and SUSPENDING are in-flight states, each with its own
        # _IN_PROGRESS error code, not steady states a customer leaves an account in. Telling
        # an account mid-activation to "Enable Amazon Inspector in this region" recommends
        # something already under way, and one mid-suspension that scanning is off while it may
        # still be materially active.
        #
        # This is NOT the same shape as the GuardDuty superseded-feature skip: that skip avoids a
        # false positive on a gap security-scanner's own replacement check already covers, so no
        # coverage is lost. Here real vulnerability coverage genuinely goes silent for this run,
        # with no replacement anywhere, for as long as AWS leaves the account in this state (it
        # publishes no maximum transition duration). Returning [] outright would be exactly the
        # "digest looks complete and is not" failure this agent exists to avoid: an empty list
        # reads as `pass` to build_check_results, indistinguishable from a genuinely clean
        # account. Every other incompleteness in this lens already discloses itself (the
        # reconciliation shortfall below, the truncation notices in threats.py/controls.py), so
        # this one does too, which is what makes the silence on VULNERABILITY findings acceptable:
        # a coverage-tagged disclosure fires instead, naming the state, so the lens says it did
        # not look rather than implying it looked and found nothing.
        return [
            _candidate(
                finding_id=f"threat-inspector-transitional-{region}",
                # `low`, matching threat-inspector-disabled, not `medium` (an earlier version of
                # this finding wrongly matched threat-vuln-reconciliation instead). Reconciliation
                # is `medium` because it means the counts already reported are WRONG; this finding
                # means something different: a transient AWS state that this run's own rec_summary
                # says needs no customer action. At `medium` it ranked ABOVE the disabled finding,
                # which is a real, persistent, customer-fixable posture gap, so an inert transient
                # state outranked a genuine switched-off scanner. Same inversion shape as the
                # switched-off-GuardDuty-feature defect #378 already removed from this agent:
                # something requiring no action must not rank above something that does.
                severity_str="low",
                title=f"Amazon Inspector is transitioning in {region}; vulnerability coverage not assessed",
                description=(
                    f"Inspector reports a {state} status in this region, an in-flight transition "
                    "rather than a steady state that a customer leaves an account in. This run "
                    "did not read Inspector's vulnerability data for this region, so no coverage "
                    "is reported here this run. Treat the absence of findings as unassessed, not "
                    "as clean; the next scheduled run assesses this region again once the "
                    "transition clears."
                ),
                resource_type="aws:inspector2:coverage",
                resource_ids=["(account)"],
                region=region,
                evidence_query="inspector2.batch_get_account_status",
                evidence_raw={"state": state},
                rec_summary=(
                    "No customer action needed. The transition clears on its own; this agent "
                    "reassesses vulnerability coverage for this region on its next scheduled run."
                ),
                action_type="informational",
                tags=["inspector", "vulnerability", "coverage", "transitional"],
            )
        ]
    if state != "ENABLED":
        return [
            _candidate(
                finding_id=f"threat-inspector-disabled-{region}",
                severity_str="low",
                title=f"Amazon Inspector not enabled in {region}",
                description=(
                    "Inspector is off in this region, so no vulnerability data is available. Enabling "
                    "it surfaces EC2, ECR, and Lambda CVEs continuously."
                ),
                resource_type="aws:inspector2:coverage",
                resource_ids=["(none)"],
                region=region,
                evidence_query="inspector2.batch_get_account_status",
                evidence_raw={"state": state or "unknown"},
                rec_summary=(
                    "Enable Amazon Inspector in this region for continuous EC2/ECR/Lambda "
                    "vulnerability scanning."
                ),
                action_type="informational",
                tags=["inspector", "vulnerability", "coverage", "disabled"],
            )
        ]

    # Deliberately unguarded, unlike the account-status call above. Inspector is ENABLED here,
    # verified through a different permission, so a failure on these reads is a failed read and
    # never an absence of data. Swallowing it would return [], which the runner records as a
    # clean lens: run_status success, no scanner error, zero vulnerabilities, on an account that
    # may hold six figures of active findings. That is the false all-clear this lens exists to
    # eliminate, and inspector2:ListFindingAggregations is new in this release, so an account
    # whose role has not picked it up yet is the expected case. Letting it propagate puts the
    # region at partial with the error named, and the threats and controls lenses still emit.
    # Same direction as the suppressions.load() 403, which was made to raise for this reason.
    repos = fetch_aggregation(inspector, "REPOSITORY")
    instances = fetch_aggregation(inspector, "AWS_EC2_INSTANCE")
    functions = fetch_aggregation(inspector, "AWS_LAMBDA_FUNCTION")
    layers = fetch_aggregation(inspector, "LAMBDA_LAYER")

    out: list[Finding] = []
    out += _repository_findings(region, repos)
    out += _ec2_findings(region, instances)
    out += _lambda_findings(region, functions, layers, own)

    accounted = sum_counts(repos + instances + functions)
    gap = _reconcile(region, inspector, accounted)
    if gap:
        out.append(gap)
    return out
