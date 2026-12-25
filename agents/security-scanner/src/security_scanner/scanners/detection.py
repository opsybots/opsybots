# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from dataclasses import dataclass

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding, Severity

from ._common import EXTERNAL_ACCESS_ANALYZER_TYPES, _candidate

# ============ Tier 1: detection posture (per-region) ============


def _management_read_write_types(selectors: dict) -> set[str] | None:
    """The ReadWriteType of every MANAGEMENT event selector on a trail.

    Both shapes matter and only reading one is how this gap survives. The classic
    `EventSelectors` list carries `ReadWriteType` directly; `AdvancedEventSelectors`, which AWS
    defaults new trails to, expresses the same restriction as a field selector on `readOnly`,
    so a trail created in the last few years has no ReadWriteType field at all.

    An EMPTY set means every selector was understood and none covers management events, so the
    trail records data or network activity events only. None means the selectors are missing or
    in a shape this code does not know, which is evidence of nothing and must not be reported.
    AWS requires `eventCategory` on every advanced selector, allows only `Equals` on it, and
    gives management events one value, `Management` (AdvancedFieldSelector, API Reference), so
    any other value is an answer and a missing one is not.
    """
    out: set[str] = set()
    classic = selectors.get("EventSelectors") or []
    advanced = selectors.get("AdvancedEventSelectors") or []
    understood = bool(classic or advanced)
    for sel in classic:
        if sel.get("IncludeManagementEvents", True):
            out.add(sel.get("ReadWriteType", "All"))
    for adv in advanced:
        fields = {f.get("Field"): f for f in adv.get("FieldSelectors") or []}
        category = (fields.get("eventCategory") or {}).get("Equals") or []
        if not category:
            understood = False
        if "Management" not in category:
            continue
        read_only = fields.get("readOnly")
        if read_only is None:
            out.add("All")
        else:
            out.add("ReadOnly" if (read_only.get("Equals") or []) == ["true"] else "WriteOnly")
    return out if out or understood else None


# The settings the posture finding asks for, by the issue recorded when one is missing.
_TRAIL_CONTROLS = {
    "log_file_validation_disabled": "log file validation",
    "not_kms_encrypted": "encryption with a KMS key",
    "no_cwlogs_integration": "delivery to CloudWatch Logs",
}

# Why each one matters, said only when it is missing.
_CONTROL_REASONS = {
    "log_file_validation_disabled": (
        "CIS AWS Foundations Benchmark v3.0 expects log file validation (3.2)."
    ),
    "not_kms_encrypted": "CIS AWS Foundations Benchmark v3.0 expects KMS encryption (3.5).",
    "no_cwlogs_integration": (
        "Delivery to CloudWatch Logs makes API activity queryable in near real time."
    ),
}

# Said wherever following the advice, or the obvious way round it, could buy a second copy. It is
# in the description as well as the advice, because the review rewrites only the advice.
_COPY_CHARGE = (
    "CloudTrail delivers the first copy of management events in each Region free and charges for "
    "every further copy"
)

# put-event-selectors writes the whole list: AWS says to read the current selectors first and
# match their coverage in the new ones ("Logging data events", CloudTrail User Guide).
_SELECTORS_REPLACED = (
    "Setting event selectors replaces every selector a trail already has, so include the current "
    "ones in the change, or the trail stops recording the events they cover."
)


@dataclass(frozen=True)
class _Trail:
    """One trail, as this account sees it. The check reads neither the status nor the selectors
    of a single-region trail, so both are None on one."""

    name: str
    owner: str | None  # the account that owns it, when that is not the scanned account
    missing: list[str]  # keys of _TRAIL_CONTROLS
    logging: bool | None = None
    # The ReadWriteType of each management event selector: empty when it has none, and None when
    # its selectors could not be interpreted.
    records: set[str] | None = None


def _missing_controls(trail: dict) -> list[str]:
    missing = []
    if not trail.get("LogFileValidationEnabled"):
        missing.append("log_file_validation_disabled")
    if not trail.get("KmsKeyId"):
        missing.append("not_kms_encrypted")
    if not trail.get("CloudWatchLogsLogGroupArn"):
        missing.append("no_cwlogs_integration")
    return missing


def _owned_elsewhere(trail: dict, account_id: str) -> str | None:
    """The account that owns an organization trail this account can see but not change.

    Every member account lists its organization's trails, under the management account's ARN.
    Only the management account or a CloudTrail delegated administrator can change one or turn
    it on or off ("Creating a trail for an organization", CloudTrail User Guide). None for the
    account's own trails, which is what an organization trail is in the management account.
    """
    arn = (trail.get("TrailARN") or "").split(":")
    if not trail.get("IsOrganizationTrail") or len(arn) < 5 or arn[4] == account_id:
        return None
    return arn[4]


def _reads_and_writes(records: set[str]) -> bool:
    return "All" in records or {"ReadOnly", "WriteOnly"} <= records


def _join(parts: list[str], word: str = "and") -> str:
    return f" {word} ".join([", ".join(parts[:-1]), parts[-1]] if len(parts) > 1 else parts)


def _one_of(trails: list[_Trail]) -> str:
    """The trail to change, said so that nobody changes them all and pays for every copy."""
    names = _join([t.name for t in trails], "or")
    return names if len(trails) == 1 else f"one trail only, {names},"


def _to_restart(stopped: list[_Trail]) -> list[_Trail]:
    """The stopped trails that would each restore the record of management events, for a caller to
    name one of: those that record reads and writes, or failing that those that record either."""
    recording = [t for t in stopped if t.records]
    return [t for t in recording if _reads_and_writes(t.records)] or recording


def _start_logging(restart: list[_Trail]) -> str:
    name = restart[0].name if len(restart) == 1 else "<trail>"
    return f"Restart logging on {_one_of(restart)} (start-logging --name {name})"


def _by_owner(trails: list[_Trail]) -> dict[str | None, list[_Trail]]:
    """The account's own trails first (under None), then each other owner's."""
    owners = sorted({t.owner for t in trails}, key=lambda owner: owner or "")
    return {owner: [t for t in trails if t.owner == owner] for owner in owners}


def _ownership_note(trails: list[_Trail]) -> str:
    return "".join(
        f" {t.name} is an organization trail owned by account {t.owner}: only that account or a "
        "CloudTrail delegated administrator can change it."
        for t in trails
        if t.owner
    )


def _narrowed(trail: _Trail, recorded: set[str]) -> bool:
    """Whether the trail leaves out reads or writes that no logging trail records either."""
    return bool(trail.records) and not _reads_and_writes(trail.records | recorded)


def _not_logging_finding(region: str, stopped: list[_Trail], recorded: set[str]) -> Finding:
    """Stays `high` beside a trail that is logging: somebody turned this one off."""
    names = [t.name for t in stopped]
    advice = []
    for owner, group in _by_owner(stopped).items():
        if owner:
            trails = _join([t.name for t in group])
            advice.append(f"Ask account {owner} to restart logging on organization trail {trails}.")
        elif recorded:
            advice.append(
                "Restart logging on each trail you still need (start-logging --name <trail>) and "
                "confirm IsLogging reads true afterwards; CloudTrail charges for every copy of "
                "management events after the first."
            )
        elif sum(bool(t.records) for t in group) > 1:
            advice.append(
                f"{_start_logging(_to_restart(group))} and confirm IsLogging reads true "
                "afterwards. Restart another only if you still need it, since CloudTrail charges "
                "for every copy of management events after the first in each Region."
            )
        else:
            advice.append(
                "Restart logging on each trail (start-logging --name <trail>) and confirm "
                "IsLogging reads true afterwards."
            )
    notes = _ownership_note(stopped)
    if recorded:
        notes = (
            " Another multi-region trail is logging, so restarting one can add a second copy of "
            f"the same events: {_COPY_CHARGE}.{notes}"
        )
    elif sum(bool(t.records) for t in stopped) > 1:
        notes = (
            " More than one of them records management events, so restarting them all can add a "
            f"second copy of the same events: {_COPY_CHARGE}.{notes}"
        )
    return _candidate(
        finding_id=f"sec-cloudtrail-not-logging-{region}",
        severity_str="high",
        title=f"{len(stopped)} multi-region CloudTrail trail(s) are configured but not logging",
        description=(
            f"{len(stopped)} multi-region trail(s) exist and are configured, but CloudTrail "
            "reports IsLogging=false, so they record nothing. A stopped trail is harder to notice "
            "than a missing one: it satisfies every check that reads only the trail's "
            f"configuration.{notes}"
        ),
        resource_type="aws:cloudtrail:trail",
        resource_ids=names,
        region=region,
        evidence_query="cloudtrail.get_trail_status filter IsLogging=false",
        evidence_raw={"stopped_trails": names},
        rec_summary=" ".join(advice),
        tags=["cloudtrail", "compliance", "detection"],
        metadata={"compliance_signal": True},
    )


def _posture_finding(region: str, flagged: list[_Trail], recorded: set[str]) -> Finding:
    """Description and advice name only what is missing. The review writes from both, so a list of
    every control has it tell an account to turn on what that account already has."""
    rows = []
    for t in flagged:
        issues = list(t.missing)
        if _narrowed(t, recorded):
            issues.append(f"management_events_{'_'.join(sorted(t.records))}_only")
        row = {"name": t.name, "issues": issues}
        rows.append({**row, "owner_account": t.owner} if t.owner else row)

    missing = [key for key in _TRAIL_CONTROLS if any(key in t.missing for t in flagged)]
    gaps = [_TRAIL_CONTROLS[key] for key in missing]
    notes = "".join(f" {_CONTROL_REASONS[key]}" for key in missing)
    if any(_narrowed(t, recorded) for t in flagged):
        unrecorded = _join(
            [
                kind
                for kind, selector in (("read", "ReadOnly"), ("write", "WriteOnly"))
                if selector not in recorded
            ]
        )
        gaps.append(f"a record of {unrecorded} management events")
        notes += (
            f" No multi-region trail that is logging records {unrecorded} management "
            f"events. One trail recording them is enough: {_COPY_CHARGE}, and CloudWatch Logs "
            "charges for what a trail sends it."
        )
    one_or_more = "one or more of: " if len(flagged) > 1 and len(gaps) > 1 else ""
    notes += _ownership_note(flagged)
    if any(t.owner and t.logging and t.records != set() for t in flagged):
        notes += (
            " A trail of this account's own would be one more copy of the same events: "
            f"{_COPY_CHARGE}."
        )

    advice = []
    warning = None
    for owner, group in _by_owner(flagged).items():
        controls = [
            label for key, label in _TRAIL_CONTROLS.items() if any(key in t.missing for t in group)
        ]
        record_all = any(_narrowed(t, recorded) for t in group)
        if owner:
            asks = controls + (["recording of all management events"] if record_all else [])
            trails = _join([t.name for t in group])
            advice.append(
                f"Ask account {owner} to turn on {_join(asks)} for organization trail {trails}."
            )
            continue
        if controls:
            trails = _join([t.name for t in group if t.missing])
            advice.append(f"Turn on {_join(controls)} with update-trail for {trails}.")
        if record_all:
            advice.append(
                "Set the management event selector to All on one trail only (put-event-selectors), "
                "since CloudTrail charges for every copy of management events after the first in "
                "each Region."
            )
            warning = _SELECTORS_REPLACED
    return _candidate(
        finding_id=f"sec-cloudtrail-posture-{region}",
        severity_str="medium",
        title=f"{len(flagged)} CloudTrail trail(s) missing recommended controls",
        description=(
            f"{len(flagged)} multi-region trail(s) lack {one_or_more}{_join(gaps)}.{notes}"
        ),
        resource_type="aws:cloudtrail:trail",
        resource_ids=[t.name for t in flagged],
        region=region,
        evidence_query=(
            "cloudtrail.describe_trails + get_trail_status + get_event_selectors filter on "
            "missing controls"
        ),
        evidence_raw=rows,
        rec_summary=" ".join(advice),
        rec_warning=warning,
        tags=["cloudtrail", "compliance", "detection"],
        metadata={"compliance_signal": True},
    )


def _no_record_finding(
    region: str,
    trail_count: int,
    single_region: list[_Trail],
    silent: list[_Trail],
    stopped: list[_Trail],
) -> Finding:
    """No multi-region trail records management events, because there is none or because the ones
    there are (`silent`) record other events only. One finding for both: the account is left with
    the same 90-day Event history, and whoever accepted that for one has accepted it for the other.

    A `stopped` trail that would record them has the not-logging finding beside this one, which asks
    for it to be restarted. The advice here must ask for the same: another way to the same record,
    followed as well, buys every event twice.
    """
    restart = _to_restart([t for t in stopped if not t.owner])
    ask_restart = [] if restart else _to_restart(stopped)
    evidence: dict = {
        "trail_count": trail_count,
        "multi_region_count": trail_count - len(single_region),
    }
    if silent:
        title = "No multi-region CloudTrail trail is recording management events"
        description = (
            f"The event selectors of {len(silent)} multi-region trail(s) leave out management "
            "events, the calls that manage the account, such as creating a user or opening a "
            "security group, and no other multi-region trail is recording them. CloudTrail is the "
            "audit foundation for compliance and incident response; in a region where no trail "
            "records them, those calls are kept only in CloudTrail's 90-day Event history."
        )
        evidence["without_management_events"] = [t.name for t in silent]
        evidence_query = (
            "cloudtrail.describe_trails + get_trail_status + get_event_selectors filter on "
            "management events"
        )
    else:
        title = f"No multi-region CloudTrail trail visible from {region}"
        description = (
            "No multi-region trail returned from describe-trails in this region. CloudTrail is the "
            "audit foundation for compliance and incident response; without a trail, API calls in a "
            "region are kept only in CloudTrail's 90-day Event history."
        )
        evidence_query = "cloudtrail.describe_trails(includeShadowTrails=True)"

    idle = restart or ask_restart
    whole = bool(idle) and _reads_and_writes(idle[0].records or set())
    if idle:
        are = "is" if len(idle) == 1 else "are"
        description += f" {_join([t.name for t in idle])} would record " + (
            f"them but {are} stopped." if whole else f"only some of them and {are} stopped."
        )
    if restart:
        description += (
            f" Restarting {'it' if len(restart) == 1 else 'one of them'}"
            f"{'' if whole else ' and having it record both reads and writes'} is enough, and "
            "recording them on another trail as well would add a second copy: "
            f"{_COPY_CHARGE}."
        )
        if single_region:
            description += (
                f" The account also has {len(single_region)} single-region trail(s) in {region}: "
                f"{_join([t.name for t in single_region])}. Any management events recorded there "
                "would then be recorded twice in that Region."
            )
    elif single_region:
        description += (
            f" The account has {len(single_region)} single-region trail(s) in {region}: "
            f"{_join([t.name for t in single_region])}. Recording management events on one more "
            f"trail would add another copy of those recorded there: {_COPY_CHARGE}. Converting a "
            f"single-region trail to multi-region extends it to every Region and adds no copy in "
            f"{region}."
        )
        description += "".join(
            f" {t.name} lacks only {_join([_TRAIL_CONTROLS[key] for key in t.missing])}."
            for t in single_region
            if t.missing
        )
    elif silent:
        description += f" One trail recording them is enough: {_COPY_CHARGE}."
    else:
        description += (
            " A single-region trail homed in another Region is not listed here. If the account "
            "has one, a new trail would add another copy of what it records: "
            f"{_COPY_CHARGE}. Converting that trail to multi-region would not."
        )
    description += _ownership_note(silent + single_region + ask_restart)

    own_single = [t for t in single_region if not t.owner]
    own_silent = [t for t in silent if not t.owner]
    warning = None
    if restart:
        widen = "" if whole else ", set its management event selector to All (put-event-selectors)"
        advice = (
            f"{_start_logging(restart)}{widen} and confirm that IsLogging reads true afterwards, "
            "rather than recording management events on another trail; CloudTrail charges for "
            "every copy of them after the first in each Region."
        )
        warning = None if whole else _SELECTORS_REPLACED
    elif own_single:
        # Before own_silent, because a management selector on a multi-region trail would record the
        # events of this trail's Region a second time.
        controls = [
            label
            for key, label in _TRAIL_CONTROLS.items()
            if any(key in t.missing for t in own_single)
        ]
        several = len(own_single) > 1
        name = "<trail>" if several else own_single[0].name
        if_lacking = " where that trail lacks them" if several else ""
        turn_on = f"turn on {_join(controls)}{if_lacking}, " if controls else ""
        advice = (
            f"Convert {_one_of(own_single)} to a multi-region trail (update-trail --name {name} "
            f"--is-multi-region-trail) rather than creating a second one, {turn_on}and confirm "
            "that it is logging and records all management events."
        )
    elif own_silent:
        advice = (
            f"Turn on read and write management events for {_one_of(own_silent)} "
            "(put-event-selectors); CloudTrail charges for every copy of management events after "
            "the first in each Region."
        )
        warning = _SELECTORS_REPLACED
    elif silent:
        advice = " ".join(
            f"Ask account {owner} to record read and write management events on organization trail "
            f"{_join([t.name for t in group])}, or create a multi-region trail in this account "
            "that does."
            for owner, group in _by_owner(silent).items()
        )
    elif single_region:
        advice = " ".join(
            f"Ask account {owner} to convert organization trail {_join([t.name for t in group])} "
            "to a multi-region trail."
            for owner, group in _by_owner(single_region).items()
        )
    else:
        advice = (
            "Create a multi-region trail with log file validation, KMS encryption, and CW Logs "
            "integration as the canonical audit source."
        )
    if ask_restart:
        asks = " ".join(
            f"Ask account {owner} to restart logging on organization trail "
            f"{_join([t.name for t in group])}."
            for owner, group in _by_owner(ask_restart).items()
        )
        advice = f"{asks} Only if it stays stopped, {advice[0].lower()}{advice[1:]}"
    return _candidate(
        finding_id=f"sec-cloudtrail-no-multiregion-{region}",
        severity_str="critical",
        title=title,
        description=description,
        resource_type="aws:cloudtrail:trail",
        resource_ids=[t.name for t in silent] or ["(none)"],
        region=region,
        evidence_query=evidence_query,
        evidence_raw=evidence,
        rec_summary=advice,
        rec_warning=warning,
        tags=["cloudtrail", "compliance", "detection"],
        metadata={"compliance_signal": True},
    )


def scan_cloudtrail_posture(region: str, ct, account_id: str) -> list[Finding]:
    # Run once, in us-east-1 only: with includeShadowTrails=True a single region sees ALL trails
    # (incl. multi-region trails homed elsewhere), so running per-region would re-report each trail
    # once per region. Mirrors the account-global / us-east-1-only pattern used for the S3 checks.
    if region != "us-east-1":
        return []
    # A refused read propagates: `run_scan` records the denial and the check reads "not
    # verified" with the action named, and any other failure is a scanner error. Neither is a
    # finding about the customer's account.
    # includeShadowTrails=True so multi-region trails created in another region are visible here.
    trails = ct.describe_trails(includeShadowTrails=True).get("trailList", [])
    multi_region = [t for t in trails if t.get("IsMultiRegionTrail")]
    single_region = [
        _Trail(t.get("Name"), _owned_elsewhere(t, account_id), _missing_controls(t))
        for t in trails
        if not t.get("IsMultiRegionTrail")
    ]
    if not multi_region:
        return [_no_record_finding(region, len(trails), single_region, [], [])]
    trails_read: list[_Trail] = []
    for t in multi_region:
        target = t.get("TrailARN") or t.get("Name")
        # NOT caught here. A ClientError on either read below is left to PROPAGATE out of this
        # function, on purpose: `run_scan` (shared/opsybots_agents/scanning.py) turns an
        # uncaught exception into a named per-check error and degrades the run to partial,
        # which is what tells the customer this trail was not actually checked. Swallowing it
        # and continuing is the exact false all-clear LD9 exists to remove: an unreadable trail
        # would come out indistinguishable from a verified-healthy one, no finding and no error,
        # so a trail that is genuinely stopped or narrowed to WriteOnly reads clean and the run
        # still reports success. A refused read propagates too and `run_scan` records it, so
        # the check reads not verified, and "I could not check" is not the same claim as "this
        # trail is fine"; only propagating says the true thing.
        #
        # This deliberately differs from a per-resource skip such as cost-watchdog's idle-load-
        # balancer check, where staying silent on an unreadable resource is safe because the
        # finding there recommends DELETION and silence only means not recommending one. Here
        # silence means missing a real detection gap, so the safe direction is inverted: unknown
        # must surface as an error, not as clean.
        #
        # Configuration is not delivery. A trail can have all three controls set and be
        # STOPPED, and describe_trails says nothing about it, so this check read a stopped
        # multi-region trail as posture-clean on the fleet's flagship daily security check.
        logging = ct.get_trail_status(Name=target).get("IsLogging", False)
        # ReadWriteType is what decides whether the trail actually covers read AND write
        # management events, which is what the catalog entry for this check claims. Switching
        # a trail to WriteOnly to control cost is a documented pattern, so this is a
        # configuration customers reach deliberately.
        records = _management_read_write_types(ct.get_event_selectors(TrailName=target))
        trails_read.append(
            _Trail(
                t.get("Name"),
                _owned_elsewhere(t, account_id),
                _missing_controls(t),
                logging,
                records,
            )
        )

    # What the account's logging trails record BETWEEN them. A write-only trail beside one that
    # records reads is no gap, and widening it buys a second copy of events already recorded.
    # Security Hub's CloudTrail.1 asks the same: "at least one" multi-Region trail with both. A
    # single-Region trail does not count, since it records reads in its own Region only.
    recorded: set[str] = set().union(*(t.records or () for t in trails_read if t.logging))
    # An organization trail owned elsewhere is judged only when the account has no logging trail
    # of its own to rely on. Beside one, its settings are the owning account's to fix, and that
    # account's own scan reports them; without one, it is this account's only audit record.
    has_own_record = any(t.logging and t.records for t in trails_read if not t.owner)
    judged = [t for t in trails_read if not (t.owner and has_own_record)]

    out: list[Finding] = []
    # A trail with every control set is no audit record while its selectors cover data events
    # only, and nothing said so: it read clean. It is a gap only when no logging trail records any
    # management event. Beside a write-only one the finding below asks for the reads, and a logging
    # trail whose selectors could not be interpreted may be recording them all.
    silent = [t for t in judged if t.records == set()]
    unclear = any(t.logging and t.records is None for t in trails_read)
    stopped = [t for t in judged if not t.logging]
    if silent and not recorded and not unclear:
        out.append(_no_record_finding(region, len(trails), single_region, silent, stopped))
    if stopped:
        out.append(_not_logging_finding(region, stopped, recorded))
    flagged = [t for t in judged if t.missing or _narrowed(t, recorded)]
    if flagged:
        out.append(_posture_finding(region, flagged, recorded))
    return out


def scan_guardduty_enabled(region: str, gd) -> list[Finding]:
    # No handler: a refused ListDetectors is recorded by `run_scan` and any other failure is a
    # scanner error, so neither can read as a finding about the account.
    detector_ids = [
        d
        for page in gd.get_paginator("list_detectors").paginate()
        for d in page.get("DetectorIds", [])
    ]
    if not detector_ids:
        return [
            _candidate(
                finding_id=f"sec-guardduty-not-enabled-{region}",
                severity_str="high",
                title=f"GuardDuty not enabled in {region}",
                description=(
                    "No GuardDuty detector exists in this region. GuardDuty provides AWS-managed threat "
                    "detection (compromised IAM credentials, unusual API calls, EC2 reconnaissance); "
                    "missing in any in-scope region is a detection gap."
                ),
                resource_type="aws:guardduty:detector",
                resource_ids=["(none)"],
                region=region,
                evidence_query="guardduty.list_detectors",
                evidence_raw={"detector_count": 0},
                rec_summary="Enable GuardDuty in this region (create-detector --enable). Cost is usage-based; enabling GuardDuty for the first time also turns on its protection plans except Runtime Monitoring, so review them afterward.",
                tags=["guardduty", "compliance", "detection"],
                metadata={"compliance_signal": True},
            )
        ]
    return []


# The optional GuardDuty detection sources, mapped to human labels. This set exists because #378
# removed the `GuardDuty.*` Security Hub control family from threat-scanner (detector configuration
# is this agent's half of the security-pillar split), and reading the detector directly rather than
# the control means the check still works on an account with GuardDuty but no Security Hub.
#
# FLOW_LOGS, CLOUD_TRAIL and DNS_LOGS are absent because they are GuardDuty's foundational sources:
# they are not independently switchable, so reporting them would be reporting noise.
#
# AI_PROTECTION and AI_ANALYST are absent for a different reason, and it is one with an expiry date:
# no control in the family that was removed covers them, so flagging them would be this agent
# inventing posture policy rather than restoring coverage that was lost. Revisit when AWS ships
# controls for them.
_OPTIONAL_FEATURES: dict[str, str] = {
    "S3_DATA_EVENTS": "S3 data event monitoring",
    "EKS_AUDIT_LOGS": "EKS audit log monitoring",
    "EBS_MALWARE_PROTECTION": "EBS malware protection",
    "RDS_LOGIN_EVENTS": "RDS login event monitoring",
    "LAMBDA_NETWORK_LOGS": "Lambda network activity monitoring",
    "RUNTIME_MONITORING": "Runtime Monitoring",
    # Present here so `_SUPERSEDED_FEATURES` below is the mechanism that excludes it, not an
    # accident of this dict never mentioning it. Its label is never shown: this key is always
    # filtered out before the disabled-status check runs.
    "EKS_RUNTIME_MONITORING": "EKS Runtime Monitoring (superseded by Runtime Monitoring)",
}

# Runtime Monitoring's per-workload agents, readable only from its own AdditionalConfiguration.
# `EKS_ADDON_MANAGEMENT` here is what Security Hub's GuardDuty.7 actually reports.
_RUNTIME_SUBFEATURES: dict[str, str] = {
    "EKS_ADDON_MANAGEMENT": "EKS Runtime Monitoring",
    "ECS_FARGATE_AGENT_MANAGEMENT": "ECS Fargate Runtime Monitoring",
    "EC2_AGENT_MANAGEMENT": "EC2 Runtime Monitoring",
}

# Skipped, and skipping them is load-bearing: AWS replaced the standalone EKS_RUNTIME_MONITORING
# feature with RUNTIME_MONITORING + EKS_ADDON_MANAGEMENT, but still RETURNS the old one, disabled,
# on accounts that have migrated. Reporting it as a gap reports something that is not one. The live
# reference account is in exactly that state, so this is a real false positive rather than a
# theoretical one.
#
# These keys stay listed in `_OPTIONAL_FEATURES` above and are excluded HERE, rather than simply
# being left out of that dict. Leaving them out would suppress them too, but by absence, and an
# absence cannot be tested: the check would pass whether the reasoning survived or not, and the
# next person to notice the missing feature would add it back with no signal that it was a
# decision. Excluding them explicitly means a test can delete this line and watch the false
# positive reappear.
_SUPERSEDED_FEATURES = frozenset({"EKS_RUNTIME_MONITORING"})

# The exclusion above only does anything for keys the loop actually visits, and the loop visits
# `_OPTIONAL_FEATURES`. Drop a superseded key from that dict and this guard goes back to being
# unreachable, which is the state it was written in and shipped in until a mutation check caught
# it. The suppression would still work by absence, so no test would fail and no behaviour would
# change; the next edit is the one that breaks. The coupling is asserted in
# `tests/test_detection.py` rather than here: this module is imported at Lambda cold start, so a
# module-level assert would turn a defect that changes no behaviour into an import-time crash of
# the whole function, in every region, on the fleet's only daily agent.


def _has_manually_managed_eks_agent(gd, detector_id: str) -> bool:
    """True when at least one covered EKS cluster manages its GuardDuty agent itself.

    AWS documents manual agent management as a supported alternative to the add-on, not a
    degraded state, and ListCoverage reports such a cluster with ManagementType MANUAL while
    its runtime events still reach GuardDuty. EKS_ADDON_MANAGEMENT therefore reads DISABLED
    forever on a GitOps-managed account, and reporting that as a gap produced a finding no
    remediation could clear short of switching to AUTO_MANAGED, which the account may have
    deliberately avoided.

    Fails SOFT on a refusal: the read is recorded as refused and the answer is False, which keeps
    the pre-fix behaviour of reporting the gap rather than losing the scanner. Any other failure
    (throttling, a genuine API error) raises, so it surfaces as a scanner error.

    ACCOUNT-WIDE, and that is a deliberate trade worth knowing: one MANUAL cluster suppresses
    the EKS_ADDON_MANAGEMENT gap for the whole detector, so an account with one MANUAL cluster
    and ten AUTO_MANAGED ones that have the add-on off reads clean. The alternative, reporting
    per cluster, is not available: the finding is per detector and per region, and splitting it
    would need a new finding_id and a catalog entry, which is a feature rather than a bug fix.
    The direction is chosen to match the rest of this release: suppressing a real gap on a
    mixed account is a coverage gap, while reporting one no remediation can clear is a finding
    that never closes, and the second is what LD8 exists to remove.
    """
    try:
        for page in gd.get_paginator("list_coverage").paginate(
            DetectorId=detector_id,
            FilterCriteria={
                "FilterCriterion": [
                    {"CriterionKey": "RESOURCE_TYPE", "FilterCondition": {"Equals": ["EKS"]}}
                ]
            },
        ):
            for resource in page.get("Resources", []) or []:
                details = (resource.get("ResourceDetails") or {}).get("EksClusterDetails") or {}
                if details.get("ManagementType") == "MANUAL":
                    return True
    except ClientError as e:
        if skip_if_refused(e, "guardduty:ListCoverage"):
            return False
        raise
    return False


def scan_guardduty_feature_coverage(region: str, gd) -> list[Finding]:
    """Optional GuardDuty detection sources that are switched off on an ENABLED detector."""
    try:
        detector_ids = [
            d
            for page in gd.get_paginator("list_detectors").paginate()
            for d in page.get("DetectorIds", [])
        ]
    except ClientError as e:
        # A refusal is recorded here under this check as well as under `guardduty_enabled`: each
        # check reports what it could not read, and neither can speak for the other.
        if skip_if_refused(e, "guardduty:ListDetectors"):
            return []
        raise
    if not detector_ids:
        # "GuardDuty is off" belongs to scan_guardduty_enabled, and to it alone: a second finding
        # saying every feature is disabled is the double-report the pillar split exists to stop.
        #
        # Deleting this line changes nothing observable, and no test can prove otherwise: with no
        # ids the loop below never runs, `disabled` stays empty, and the function returns [] from
        # the check further down. It is kept as the statement of ownership, and because a future
        # edit that moves work above that check would need it. Do not read the tests around it as
        # a guard on it.
        return []

    disabled: list[str] = []
    for detector_id in detector_ids:
        detector = gd.get_detector(DetectorId=detector_id)
        features = {f.get("Name"): f for f in detector.get("Features", []) or []}
        for name, label in _OPTIONAL_FEATURES.items():
            feature = features.get(name)
            # Two separate skips. Absent means this region does not offer the feature, which is
            # not a gap. Superseded means AWS still reports it but has replaced it, so its status
            # says nothing about coverage (see _SUPERSEDED_FEATURES above).
            if feature is None or name in _SUPERSEDED_FEATURES:
                continue
            if feature.get("Status") != "ENABLED":
                disabled.append(label)
        runtime = features.get("RUNTIME_MONITORING")
        # Only descend when the parent is ON. With it off, the parent IS the gap and is already
        # reported above, so enumerating its per-workload agents would count one gap four times.
        if runtime and runtime.get("Status") == "ENABLED":
            # Resolved at most once per detector, and only on the branch that needs it, so a
            # healthy account pays nothing for this check.
            manual_eks: bool | None = None
            for sub in runtime.get("AdditionalConfiguration", []) or []:
                if sub.get("Status") == "ENABLED":
                    continue
                if sub.get("Name") == "EKS_ADDON_MANAGEMENT":
                    if manual_eks is None:
                        manual_eks = _has_manually_managed_eks_agent(gd, detector_id)
                    if manual_eks:
                        continue
                # A malformed sub-config (no Name) or one AWS has not yet added to the map
                # above must still read as a readable gap rather than crash or show a raw
                # SCREAMING_SNAKE token in customer-facing text. Falling back to `sub.get`
                # `("Name")` itself would append `None` for the missing-Name case, and
                # `sorted(set(disabled))` then raises TypeError comparing NoneType to str.
                disabled.append(
                    _RUNTIME_SUBFEATURES.get(sub.get("Name")) or "an unrecognized sub-feature"
                )

    disabled = sorted(set(disabled))
    if not disabled:
        return []
    return [
        _candidate(
            finding_id=f"sec-guardduty-features-{region}",
            severity_str="medium",
            title=f"{len(disabled)} GuardDuty detection feature(s) disabled in {region}",
            description=(
                f"GuardDuty is enabled in {region} but these optional detection sources are off: "
                f"{', '.join(disabled)}. Each one is a class of activity the detector cannot see."
            ),
            resource_type="aws:guardduty:detector",
            resource_ids=sorted(detector_ids),
            region=region,
            evidence_query="guardduty.list_detectors + get_detector",
            evidence_raw={"disabled": disabled, "detectors": len(detector_ids)},
            rec_summary=(
                "Enable the missing detection sources with update-detector. Cost is usage-based; "
                "review EKS audit logs and Runtime Monitoring first if you run containers."
            ),
            # Deliberately NOT `coverage`: that tag is in SEVERITY_PINNED_TAGS and would stop the
            # review adjusting this for org context, which is the one judgment worth having here.
            tags=["guardduty", "detection", "detection-features"],
            # Deliberately NO compliance_signal. `sec-guardduty-not-enabled` is `high` AND carries
            # it, so under SIGNAL_BUMPS that finding now reaches `critical`. A detector that is on
            # but missing optional sources must stay well under a detector that is off, or this
            # agent recreates the inversion #378 removed from threat-scanner.
        )
    ]


def _vpc_in_use(ec2, vpc_id: str) -> bool:
    """Whether anything has a network interface in this VPC right now: every instance, database,
    load balancer, VPC-attached function and endpoint does. A refused read counts as in use, so
    the finding keeps its full grade when we could not look."""
    try:
        pages = ec2.get_paginator("describe_network_interfaces").paginate(
            Filters=[{"Name": "vpc-id", "Values": [vpc_id]}], PaginationConfig={"MaxItems": 1}
        )
        return any(page.get("NetworkInterfaces") for page in pages)
    except ClientError as e:
        if skip_if_refused(e, "ec2:DescribeNetworkInterfaces"):
            return True
        raise


def scan_vpc_flow_logs_coverage(region: str, ec2) -> list[Finding]:
    vpcs = []
    for page in ec2.get_paginator("describe_vpcs").paginate():
        vpcs.extend(page.get("Vpcs", []))
    if not vpcs:
        return []
    uncovered: list[dict] = []
    for v in vpcs:
        vpc_id = v["VpcId"]
        try:
            logs = [
                lg
                for page in ec2.get_paginator("describe_flow_logs").paginate(
                    Filter=[{"Name": "resource-id", "Values": [vpc_id]}]
                )
                for lg in page.get("FlowLogs", [])
            ]
            active = [lg for lg in logs if lg.get("FlowLogStatus") == "ACTIVE"]
            if not active:
                vpc_name = next(
                    (t.get("Value") for t in v.get("Tags", []) if t.get("Key") == "Name"),
                    None,
                )
                uncovered.append(
                    {
                        "vpc_id": vpc_id,
                        "is_default": v.get("IsDefault", False),
                        "cidr": v.get("CidrBlock"),
                        "name": vpc_name,
                        # Asked of the default VPC alone. AWS made that one; one somebody made is
                        # for something, and a scheduled task or a group scaled to zero leaves no
                        # interface at the moment of a scan.
                        "unused_default": bool(v.get("IsDefault")) and not _vpc_in_use(ec2, vpc_id),
                    }
                )
        except ClientError as e:
            if skip_if_refused(e, "ec2:DescribeFlowLogs"):
                continue
            raise
    if not uncovered:
        return []
    # AWS puts a default VPC in every region of a new account, and most stay empty. It stays a
    # finding, since CIS asks for flow logs in every VPC, but with the ceiling and without the
    # compliance bump. A region has one default VPC at most.
    uncovered.sort(key=lambda u: u["unused_default"])
    total = len(uncovered)
    unused = uncovered[-1]["unused_default"]
    vpcs_text = "1 VPC" if total == 1 else f"{total} VPCs"
    seen = "nothing had a network interface in it when this scan looked"
    if unused and total == 1:
        sev: Severity = "low"
        title = f"The unused default VPC has no active flow logs in {region}"
        usage = f" It is the default VPC that AWS creates in each region, and {seen}."
        when = " before anything runs in it"
        metadata = {"severity_ceiling": "low"}
    else:
        sev = "high"
        title = f"{vpcs_text} without active flow logs in {region}"
        usage = ""
        if unused:
            title += ", one of them the unused default VPC"
            usage = f" One is the default VPC that AWS creates in each region, and {seen}."
        when = ""
        metadata = {"compliance_signal": True}
    return [
        _candidate(
            finding_id=f"sec-vpc-no-flow-logs-{region}",
            severity_str=sev,
            title=title,
            description=(
                f"{vpcs_text} in {region} {'has' if total == 1 else 'have'} no ACTIVE VPC Flow Log."
                f"{usage} Without flow logs, network "
                "telemetry needed for breach investigation, lateral-movement detection, and exfiltration "
                "analysis is unavailable. CIS AWS Foundations Benchmark v3.0 control 3.7 expects VPC "
                "flow logging in every VPC."
            ),
            resource_type="aws:ec2:vpc",
            resource_ids=[u["vpc_id"] for u in uncovered],
            region=region,
            evidence_query=(
                "ec2.describe_vpcs + describe_flow_logs (filter active) + describe_network_interfaces"
            ),
            evidence_raw=uncovered,
            rec_summary=f"Enable flow logs on each uncovered VPC{when} (create-flow-logs --resource-type VPC --resource-ids <vpc-id> --traffic-type ALL --log-destination-type s3 --log-destination arn:aws:s3:::<vpc-logs-bucket>, or deliver to CloudWatch Logs).",
            confidence="high",
            tags=["vpc", "flow-logs", "compliance", "detection"],
            metadata=metadata,
        )
    ]


def scan_config_recorder_status(region: str, cfg) -> list[Finding]:
    try:
        recorders = cfg.describe_configuration_recorders().get("ConfigurationRecorders", [])
    except ClientError as e:
        if skip_if_refused(e, "config:DescribeConfigurationRecorders"):
            return []
        raise
    try:
        statuses = cfg.describe_configuration_recorder_status().get(
            "ConfigurationRecordersStatus", []
        )
    except ClientError as e:
        if skip_if_refused(e, "config:DescribeConfigurationRecorderStatus"):
            return []
        raise
    if not recorders:
        return [
            _candidate(
                finding_id=f"sec-config-not-enabled-{region}",
                severity_str="medium",
                title=f"AWS Config not enabled in {region}",
                description=(
                    "No Config recorder exists in this region. Config provides resource configuration history "
                    "and rule-based compliance evaluation; absence in any in-scope region weakens the audit trail."
                ),
                resource_type="aws:config:recorder",
                resource_ids=["(none)"],
                region=region,
                evidence_query="config.describe_configuration_recorders",
                evidence_raw={"recorder_count": 0},
                rec_summary="Enable Config: put-configuration-recorder --recording-group allSupported=true, put-delivery-channel to the central Config bucket, then start-configuration-recorder (a recorder cannot start without a delivery channel); record global resource types such as IAM in exactly one Region to avoid duplicate configuration items.",
                tags=["config", "compliance"],
                metadata={"compliance_signal": True},
            )
        ]
    issues: list[dict] = []
    for r in recorders:
        name = r.get("name")
        status = next((s for s in statuses if s.get("name") == name), {})
        rg = r.get("recordingGroup", {})
        problems = []
        if not status.get("recording"):
            problems.append("not_recording")
        # Compared without regard to case (#931): the API reference and botocore's model spell
        # the values `Success` and `Pending`, the CLI reference's example shows `SUCCESS`, and a
        # one-case comparison reports every healthy recorder as broken if AWS answers the other.
        # The value is reported as AWS returned it.
        last_status = status.get("lastStatus")
        if last_status is not None and last_status.upper() not in ("SUCCESS", "PENDING"):
            problems.append(f"last_status={last_status}")
        if not rg.get("allSupported"):
            problems.append("not_all_supported")
        if problems:
            issues.append({"name": name, "problems": problems})
    if not issues:
        return []
    sev: Severity = "medium"
    return [
        _candidate(
            finding_id=f"sec-config-recorder-issues-{region}",
            severity_str=sev,
            title=f"AWS Config recorder issues in {region}",
            description=(
                f"Config recorder(s) in {region} have issues: {', '.join(p for i in issues for p in i['problems'])}. "
                "Without `allSupported=true` and active recording, Config rule evaluations and the resource "
                "history dashboard are incomplete."
            ),
            resource_type="aws:config:recorder",
            resource_ids=[i["name"] for i in issues],
            region=region,
            evidence_query="config.describe_configuration_recorders + describe_configuration_recorder_status",
            evidence_raw=issues,
            rec_summary="Update the recorder to record all supported resource types (put-configuration-recorder), with global resource types such as IAM recorded in exactly one Region, and ensure status remains SUCCESS.",
            tags=["config", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


def scan_access_analyzer_enabled(region: str, aa) -> list[Finding]:
    try:
        analyzers = [
            a
            for page in aa.get_paginator("list_analyzers").paginate()
            for a in page.get("analyzers", [])
        ]
    except ClientError as e:
        if skip_if_refused(e, "access-analyzer:ListAnalyzers"):
            return []
        raise
    active = [
        a
        for a in analyzers
        if a.get("status") == "ACTIVE" and a.get("type") in EXTERNAL_ACCESS_ANALYZER_TYPES
    ]
    if active:
        return []
    return [
        _candidate(
            finding_id=f"sec-access-analyzer-not-enabled-{region}",
            severity_str="medium",
            title=f"IAM Access Analyzer not enabled in {region}",
            description=(
                "No active IAM Access Analyzer in this region. Access Analyzer surfaces unintended cross-account "
                "and public-access exposure for S3, IAM, KMS, Lambda, SQS, Secrets Manager, and more; running "
                "it in every in-scope region is the canonical authoritative source for external-access surface."
            ),
            resource_type="aws:access-analyzer:analyzer",
            resource_ids=["(none)"],
            region=region,
            evidence_query="accessanalyzer.list_analyzers",
            evidence_raw={"active_analyzer_count": 0},
            rec_summary="Create an account-scoped external access analyzer in this region (create-analyzer --type ACCOUNT). External access analyzers are free.",
            tags=["access-analyzer", "compliance", "detection"],
        )
    ]


# ============ Tier 3: detection coverage map (us-east-1 only) ============


def scan_detection_coverage_map(
    *,
    cloudtrail_by_region: dict[str, int],
    guardduty_by_region: dict[str, int],
    config_by_region: dict[str, str],
    flow_logs_by_region: dict[str, dict],
    access_analyzer_by_region: dict[str, int],
) -> list[Finding]:
    rows = []
    for r in sorted(
        set(cloudtrail_by_region)
        | set(guardduty_by_region)
        | set(config_by_region)
        | set(flow_logs_by_region)
        | set(access_analyzer_by_region)
    ):
        rows.append(
            {
                "region": r,
                "cloudtrail_trails": cloudtrail_by_region.get(r, 0),
                "guardduty_detectors": guardduty_by_region.get(r, 0),
                "config_recorder_status": config_by_region.get(r, "missing"),
                "flow_logs_coverage": flow_logs_by_region.get(r, {}),
                "access_analyzers_active": access_analyzer_by_region.get(r, 0),
            }
        )
    return [
        _candidate(
            finding_id="sec-detection-coverage-map",
            severity_str="info",
            title=f"Detection coverage map across {len(rows)} region(s)",
            description=(
                "Snapshot of which detection services are enabled in each in-scope region. Each row shows the "
                "count of CloudTrail trails visible from that region, GuardDuty detector presence, Config "
                "recorder status, VPC flow log coverage, and Access Analyzer count. No action; used as input "
                "for the next access review."
            ),
            resource_type="aws:meta:detection-coverage",
            resource_ids=[r["region"] for r in rows],
            region=None,
            evidence_query="cross-region aggregate from per-region scanners",
            evidence_raw=rows,
            rec_summary="No action, informational. Use as the per-quarter detection coverage attestation.",
            confidence="high",
            action_type="informational",
            tags=["info", "detection", "coverage", "inventory"],
        )
    ]
