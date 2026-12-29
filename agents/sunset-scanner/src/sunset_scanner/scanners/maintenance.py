# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import hashlib
from datetime import date, datetime, timezone

from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding, Severity

from ..severity import base_severity
from ._common import EC2_STOP_WARNING, _candidate, own_deadline, signals_for, stable_id


def _as_date(value) -> date | None:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    return None


# describe_affected_entities and describe_event_details both accept at most 10 event ARNs
# per call. Passing more raises ValidationException.
_HEALTH_ARN_BATCH = 10
_ACCOUNT_ENTITY_SENTINEL = "AWS_ACCOUNT"
_SEVERITY_ORDER: tuple[Severity, ...] = ("info", "low", "medium", "high", "critical")


def _is_account_level_entity(value: str) -> bool:
    """True when an entity value names the account itself rather than a resource to act on.

    Both forms occur live: a bare 12-digit account id, and the literal sentinel AWS_ACCOUNT.
    """
    return value == _ACCOUNT_ENTITY_SENTINEL or (value.isdigit() and len(value) == 12)


def _cap_severity(sev: Severity, ceiling: Severity) -> Severity:
    """Lower sev to ceiling when it sits above it, else leave it alone."""
    return sev if _SEVERITY_ORDER.index(sev) <= _SEVERITY_ORDER.index(ceiling) else ceiling


def _chunks(items: list[str], size: int):
    for i in range(0, len(items), size):
        yield items[i : i + size]


def _fetch_event_details(health, arns: list[str]) -> dict[str, str]:
    """Event ARN to AWS's own description. A refused chunk is recorded and simply absent."""
    out: dict[str, str] = {}
    for chunk in _chunks(arns, _HEALTH_ARN_BATCH):
        try:
            resp = health.describe_event_details(eventArns=chunk)
        except ClientError as e:
            if skip_if_refused(e, "health:DescribeEventDetails", len(chunk)):
                continue
            raise
        for item in resp.get("successfulSet", []):
            arn = item.get("event", {}).get("arn")
            if arn:
                out[arn] = item.get("eventDescription", {}).get("latestDescription", "")
    return out


def _fetch_affected_entities(health, arns: list[str]) -> tuple[dict[str, list[str]], set[str]]:
    """Event ARN to its affected entity values, plus the ARNs whose lookup was refused.

    The paginator is required, not optional: describe_affected_entities returns 10 results by
    default, so a single call reports 10 of 27 on real data.
    """
    resolved: dict[str, list[str]] = {a: [] for a in arns}
    unresolved: set[str] = set()
    for chunk in _chunks(arns, _HEALTH_ARN_BATCH):
        try:
            paginator = health.get_paginator("describe_affected_entities")
            for page in paginator.paginate(filter={"eventArns": chunk}):
                for ent in page.get("entities", []):
                    arn = ent.get("eventArn")
                    value = ent.get("entityValue")
                    if arn in resolved and value:
                        resolved[arn].append(value)
        except ClientError as e:
            if skip_if_refused(e, "health:DescribeAffectedEntities", len(chunk)):
                unresolved.update(chunk)
                continue
            raise
    return resolved, unresolved


def scan_rds_pending_maintenance(region: str, rds, now: date | None = None) -> list[Finding]:
    """RDS pending maintenance actions, grouped by action type.

    Graded on ForcedApplyDate, the field that distinguishes an action AWS will apply on its own
    from one that waits for you. AWS documents an `available` action as one that "will not be
    applied to the resource automatically", and this loop used to never read the field, so every
    pending action was marked forced and a near CurrentApplyDate read critical for something
    optional.
    """
    now = now or datetime.now(timezone.utc).date()
    grouped: dict[str, list[tuple[str, int | None, bool]]] = {}
    for page in rds.get_paginator("describe_pending_maintenance_actions").paginate():
        for res in page.get("PendingMaintenanceActions", []):
            ident = res.get("ResourceIdentifier", "")
            for det in res.get("PendingMaintenanceActionDetails", []):
                action = det.get("Action", "maintenance")
                forced_on = _as_date(det.get("ForcedApplyDate"))
                apply_on = forced_on or _as_date(
                    det.get("CurrentApplyDate") or det.get("AutoAppliedAfterDate")
                )
                days_until = (apply_on - now).days if apply_on else None
                grouped.setdefault(action, []).append((ident, days_until, forced_on is not None))

    out: list[Finding] = []
    for action, rows in sorted(grouped.items()):
        ids = sorted(r[0] for r in rows)
        forced = any(r[2] for r in rows)
        # When any resource in the group carries a forced date, grade on the soonest FORCED
        # date; otherwise on the soonest advisory one.
        relevant = [r[1] for r in rows if r[1] is not None and (r[2] or not forced)]
        soonest = min(relevant) if relevant else None
        metadata = {
            **signals_for(ids),
            "forced": forced,
            "days_until": soonest,
            "eol_date": None,
        }
        if not forced:
            metadata["severity_ceiling"] = "high"
        out.append(
            _candidate(
                finding_id=f"sun-rds-pending-{action}-{region}",
                severity_str=base_severity(soonest, forced),
                title=f"{len(ids)} RDS resource(s) with pending '{action}' maintenance in {region}",
                description=(
                    f"{len(ids)} RDS resource(s) in {region} have a pending '{action}' maintenance "
                    "action. RDS applies a required action automatically and cannot defer it "
                    "indefinitely, while an available one waits until you apply it; applying it "
                    "yourself in a planned window avoids a surprise."
                ),
                resource_type="aws:rds:db",
                resource_ids=ids,
                region=region,
                evidence_query="rds.describe_pending_maintenance_actions",
                evidence_raw={"action": action, "resources": ids, "soonest_days": soonest},
                rec_summary=f"Apply the pending '{action}' action in a planned maintenance window (apply-pending-maintenance-action).",
                tags=["rds", "maintenance", "forced"],
                metadata=metadata,
            )
        )
    return out


def scan_ec2_scheduled_events(region: str, ec2, now: date | None = None) -> list[Finding]:
    """EC2 scheduled instance events (retirement/stop/reboot), grouped by event code."""
    now = now or datetime.now(timezone.utc).date()
    grouped: dict[str, list[tuple[str, int | None]]] = {}
    for page in ec2.get_paginator("describe_instance_status").paginate(IncludeAllInstances=True):
        for st in page.get("InstanceStatuses", []):
            iid = st.get("InstanceId", "")
            for ev in st.get("Events", []):
                # A COMPLETED event keeps being described for up to a week, and botocore
                # documents the "[Completed]" description prefix as the only signal: there is
                # no status field. Its NotBefore is in the past, so days_until is negative and
                # base_severity(negative, True) returns critical, which made a finished reboot
                # resurface as a brand-new critical every run for a week.
                if str(ev.get("Description") or "").startswith("[Completed]"):
                    continue
                code = ev.get("Code", "event")
                not_before = _as_date(ev.get("NotBefore"))
                days_until = (not_before - now).days if not_before else None
                grouped.setdefault(code, []).append((iid, days_until))

    out: list[Finding] = []
    for code, rows in sorted(grouped.items()):
        ids = sorted(r[0] for r in rows)
        day_vals = [r[1] for r in rows if r[1] is not None]
        soonest = min(day_vals) if day_vals else None
        out.append(
            _candidate(
                finding_id=f"sun-ec2-event-{code}-{region}",
                severity_str=base_severity(soonest, True),
                title=f"{len(ids)} EC2 instance(s) with scheduled '{code}' event in {region}",
                description=(
                    f"{len(ids)} instance(s) in {region} have a scheduled '{code}' event. AWS performs it on the "
                    "posted schedule; a retirement or stop can interrupt the workload if not handled first."
                ),
                resource_type="aws:ec2:instance",
                resource_ids=ids,
                region=region,
                evidence_query="ec2.describe_instance_status Events[]",
                evidence_raw={"code": code, "instances": ids, "soonest_days": soonest},
                rec_summary=(
                    f"Handle the scheduled '{code}' event before its date: reschedule it where EC2 "
                    "allows, stop and start an instance with an EBS root volume to move it to a new "
                    "host, or replace the instance."
                ),
                rec_warning=EC2_STOP_WARNING,
                tags=["ec2", "maintenance", "forced"],
                metadata={
                    **signals_for(ids),
                    "forced": True,
                    "days_until": soonest,
                    "eol_date": None,
                },
            )
        )
    return out


def _auto_update_by_name(elasticache) -> dict[str, bool]:
    """ServiceUpdateName -> AutoUpdateAfterRecommendedApplyByDate.

    The flag exists ONLY on DescribeServiceUpdates. DescribeUpdateActions, which this scanner
    already pages, carries nothing that distinguishes an update ElastiCache applies for you
    from one that simply expires, which is why every update was marked forced.

    A refused read is recorded and yields an empty map. elasticache:DescribeServiceUpdates was
    added later than the other reads, so an account that has not yet upgraded its stack cannot
    read it, and the caller then keeps
    the pre-fix `forced=True`: with no data the check cannot tell the two apart, and the
    cautious answer is the one it already shipped.
    """
    out: dict[str, bool] = {}
    try:
        for page in elasticache.get_paginator("describe_service_updates").paginate():
            for service_update in page.get("ServiceUpdates", []) or []:
                name = service_update.get("ServiceUpdateName")
                if name:
                    out[name] = bool(service_update.get("AutoUpdateAfterRecommendedApplyByDate"))
    except ClientError as e:
        if skip_if_refused(e, "elasticache:DescribeServiceUpdates"):
            return {}
        raise
    return out


def scan_elasticache_required_updates(
    region: str, elasticache, now: date | None = None
) -> list[Finding]:
    """ElastiCache service updates not yet applied, grouped by update name."""
    now = now or datetime.now(timezone.utc).date()
    auto_update = _auto_update_by_name(elasticache)
    grouped: dict[str, list[tuple[str, int | None]]] = {}
    for page in elasticache.get_paginator("describe_update_actions").paginate():
        for ua in page.get("UpdateActions", []):
            if ua.get("UpdateActionStatus") in ("complete", "not-applicable"):
                continue
            name = ua.get("ServiceUpdateName", "service-update")
            target = ua.get("CacheClusterId") or ua.get("ReplicationGroupId") or ""
            apply_by = _as_date(ua.get("ServiceUpdateRecommendedApplyByDate"))
            days_until = (apply_by - now).days if apply_by else None
            grouped.setdefault(name, []).append((target, days_until))

    out: list[Finding] = []
    for name, rows in sorted(grouped.items()):
        ids = sorted({r[0] for r in rows if r[0]})
        day_vals = [r[1] for r in rows if r[1] is not None]
        soonest = min(day_vals) if day_vals else None
        # Default True: an update absent from DescribeServiceUpdates, or a service-update list
        # that could not be read at all, leaves the check unable to tell an optional update
        # from a required one, and the cautious answer is the pre-fix behaviour.
        forced = auto_update.get(name, True)
        metadata = {
            **signals_for(ids),
            "forced": forced,
            "days_until": soonest,
            "eol_date": None,
        }
        if not forced:
            metadata["severity_ceiling"] = "high"
        out.append(
            _candidate(
                finding_id=f"sun-elasticache-update-{name}-{region}",
                severity_str=base_severity(soonest, forced),
                title=f"{len(ids)} ElastiCache resource(s) with unapplied update '{name}' in {region}",
                description=(
                    f"{len(ids)} ElastiCache resource(s) in {region} have the service update "
                    f"'{name}' outstanding. ElastiCache applies an update with auto-update enabled "
                    "in a maintenance window after its auto-update start date; an update without "
                    "auto-update is not applied automatically and is marked complete once it "
                    "expires."
                ),
                resource_type="aws:elasticache:cluster",
                resource_ids=ids,
                region=region,
                evidence_query=(
                    "elasticache.describe_update_actions UpdateActionStatus!=complete + "
                    "describe_service_updates AutoUpdateAfterRecommendedApplyByDate"
                ),
                evidence_raw={
                    "service_update": name,
                    "resources": ids,
                    "soonest_days": soonest,
                    "auto_update_after_apply_by_date": forced,
                },
                rec_summary=f"Apply the '{name}' service update (batch-apply-update-action) in a planned window.",
                tags=["elasticache", "maintenance", "forced"],
                metadata=metadata,
            )
        )
    return out


_HEALTH_NO_ACCESS = {"SubscriptionRequiredException"}

# The dashboard labels a finding by the last segment of resource.type, so the kind has to be a
# real noun. Health events name entities for many services; map the ones this lens actually
# sees and fall back to a generic kind for the rest (AWS_SDK, for one, names regions).
_HEALTH_RESOURCE_KIND = {
    "lambda": "function",
    "rds": "db",
    "ecs": "task",
    "amplify": "app",
    "elasticache": "node",
    "ec2": "instance",
    "workmail": "organization",
}


def _own_event_finding(
    code: str, arn: str, start: date | None, days_until: int | None, entities: list[str]
) -> Finding:
    """What an event says about resources OpsyBots created. A release makes any change they need."""
    graded = own_deadline(days_until)
    return _candidate(
        **{
            **graded,
            "metadata": {
                **graded["metadata"],
                "eol_date": start.isoformat() if start else None,
                "event_type_code": code,
            },
        },
        finding_id=stable_id("sun-health-opsybots", arn),
        title=(
            f"AWS Health scheduled change for OpsyBots' own resources: {code}"
            + (f" (effective {start.isoformat()})" if start else "")
        ),
        description=(
            f"AWS Health has an open or upcoming '{code}' scheduled-change event that affects "
            f"{len(entities)} resource(s) OpsyBots created. Its releases make any change they need."
        ),
        resource_type="aws:lambda:function",
        resource_ids=entities,
        region=None,
        evidence_query="health.describe_events(eventTypeCategories=[scheduledChange])",
        evidence_raw={
            "event_type_code": code,
            "event_arn": arn,
            "days_until": days_until,
            "entity_count": len(entities),
        },
        tags=["health", "maintenance", "opsybots"],
    )


def scan_aws_health_deprecations(
    health, now: date | None = None, own: OwnResources = OwnResources()
) -> list[Finding]:
    """AWS Health scheduled-change / deprecation events (account-global; us-east-1 pass only).

    One finding per event, because the event is the remediation unit. Grouping by eventTypeCode
    merged unrelated waves carrying different deadlines under the oldest one's severity.
    Affected entities are resolved so an account-level notice, which names nothing to act on,
    is distinguishable from an event touching real resources.

    Requires a Business/Enterprise support plan. When the account lacks it, the Health API raises
    SubscriptionRequiredException; we catch that and return [] so the run stays healthy. Any other
    error propagates (becomes a per-scanner 'partial' in the runner).
    """
    now = now or datetime.now(timezone.utc).date()
    events: list[dict] = []
    try:
        paginator = health.get_paginator("describe_events")
        for page in paginator.paginate(
            filter={
                "eventTypeCategories": ["scheduledChange"],
                "eventStatusCodes": ["open", "upcoming"],
            }
        ):
            events.extend(page.get("events", []))
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") in _HEALTH_NO_ACCESS:
            return []
        raise

    if not events:
        return []

    arns = [e["arn"] for e in events if e.get("arn")]
    details = _fetch_event_details(health, arns)
    entities, unresolved = _fetch_affected_entities(health, arns)

    out: list[Finding] = []
    for ev in sorted(events, key=lambda e: e.get("arn", "")):
        arn = ev.get("arn", "")
        code = ev.get("eventTypeCode", "health-event")
        service = (ev.get("service") or "health").lower()
        start = _as_date(ev.get("startTime"))
        days_until = (start - now).days if start else None
        desc = details.get(arn, "")

        failed = arn in unresolved
        values = entities.get(arn, [])
        # Lambda only: a function is the one thing we create that a Health event names in a way
        # that says it is ours, and a runtime change is the event it is named in. Never from a list
        # that was not read to the end, because the rest of it could be the customer's.
        ours = [v for v in values if service == "lambda" and not failed and own.resource(v)]
        if ours:
            out.append(_own_event_finding(code, arn, start, days_until, ours))
            values = [v for v in values if v not in ours]
            if not values:
                continue
        account_level = not failed and (
            not values or all(_is_account_level_entity(v) for v in values)
        )

        if account_level:
            forced = False
            if days_until is None or days_until < 0:
                severity = "info"
            else:
                severity = _cap_severity(base_severity(days_until, False), "medium")
            ids = [arn]
            resource_type = "aws:health:event"
            tags = ["health", "maintenance", "account-notice"]
            signals = {"prod_signal": False, "compliance_signal": False}
            scope_note = "It applies to the account and names no specific resource to change."
            rec = "Read the AWS Health notice and confirm nothing in this account depends on it."
        else:
            forced = True
            severity = base_severity(days_until, True)
            ids = [arn] if failed else values
            resource_type = (
                "aws:health:event"
                if failed
                else f"aws:{service}:{_HEALTH_RESOURCE_KIND.get(service, 'resource')}"
            )
            tags = ["health", "maintenance", "forced"]
            if failed:
                tags.append("entities-unresolved")
                signals = {"prod_signal": False, "compliance_signal": False}
                scope_note = "The affected-resource list could not be read on this run."
            else:
                signals = signals_for(list(values))
                scope_note = f"It affects {len(values)} resource(s) in this account."
            rec = "Act on the affected resources named in this AWS Health event before its date."

        out.append(
            _candidate(
                finding_id=f"sun-health-{code}-{hashlib.sha256(arn.encode()).hexdigest()[:10]}",
                severity_str=severity,
                title=(
                    f"AWS Health scheduled change: {code}"
                    + (f" (effective {start.isoformat()})" if start else "")
                ),
                description=(
                    f"AWS Health has an open or upcoming '{code}' scheduled-change event. {scope_note} "
                    f"{desc[:400] if desc else 'See the AWS Health Dashboard for timing.'}"
                ),
                resource_type=resource_type,
                resource_ids=list(ids),
                region=None,
                evidence_query="health.describe_events(eventTypeCategories=[scheduledChange])",
                evidence_raw={
                    "event_type_code": code,
                    "event_arn": arn,
                    "days_until": days_until,
                    "entity_count": len(values),
                },
                rec_summary=rec,
                tags=tags,
                metadata={
                    **signals,
                    "forced": forced,
                    "days_until": days_until,
                    # The event's own effective date. This was hardcoded None, which made the
                    # field useless on every Health finding and left nothing to match a Health
                    # event against the lens that already owns its subject (#296).
                    "eol_date": start.isoformat() if start else None,
                    "event_type_code": code,
                },
            )
        )
    return out
