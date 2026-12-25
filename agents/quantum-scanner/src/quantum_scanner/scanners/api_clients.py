# SPDX-License-Identifier: Apache-2.0
"""CloudTrail sample: which principals still call AWS with a classical key exchange."""

from __future__ import annotations

import json
import time
from collections import defaultdict
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..inventory import InventoryItem
from ..severity import AWS_API_CLASSICAL
from ._common import _candidate

CHECK_AWS_API = "aws_api_client_key_exchange"
CLOUDTRAIL_SAMPLE_CAP = 1000
CLOUDTRAIL_WINDOW_HOURS = 24
CLOUDTRAIL_WINDOWS = 8

_REC = (
    "The SDK's TLS library, not the AWS service, decides the key exchange, so the fix is to run "
    "these workloads on a newer runtime or SDK whose TLS library offers a hybrid post-quantum "
    "key exchange. Check the runtime's release notes, rebuild or redeploy, then watch this "
    "sample for the principal to move to an ML-KEM key exchange."
)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _pause() -> None:
    time.sleep(0.5)  # LookupEvents allows 2 calls a second


def _item(region, rid, surface, setting, value, status, note) -> InventoryItem:
    return InventoryItem(
        check=CHECK_AWS_API,
        surface=surface,
        region=region,
        resource_id=rid,
        setting=setting,
        value=value,
        status=status,
        exposure="internal",
        note=note,
    )


def _sdk_family(agent: str | None) -> str:
    token = (agent or "").split(" ", 1)[0].lstrip("[")
    return token.split("/", 1)[0] or "unknown"


def _dict(value) -> dict:
    return value if isinstance(value, dict) else {}


def _principal(identity: dict) -> str | None:
    kind = identity.get("type")
    if kind == "AWSService" or identity.get("invokedBy"):
        return None
    ctx = _dict(identity.get("sessionContext"))
    if _dict(ctx.get("attributes")).get("sessionCredentialFromConsole") == "true":
        return None
    arn = None
    if kind == "AssumedRole":
        arn = _dict(ctx.get("sessionIssuer")).get("arn")
    elif kind in ("IAMUser", "Root"):
        arn = identity.get("arn")
    return arn if isinstance(arn, str) and arn else None


def _role_name(principal: str) -> str | None:
    """The role's name, path excluded, or None when the principal is not a role."""
    if ":role/" not in principal:
        return None
    return principal.split(":role/", 1)[1].rsplit("/", 1)[-1]


def _account(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[4] if len(parts) > 5 else None


def _is_dashboard_family(principal: str, dashboard_arn: str) -> bool:
    """A role in the dashboard's account named after the dashboard's own role.

    The dashboard stack names its roles `<prefix>-dashboard`, `<prefix>-dashboard-install` and
    `<prefix>-dashboard-assets-read`, and its prefix need not be the agents' prefix, so the
    dashboard role's own name is the stem. Only a role named exactly that, or that name followed
    by "-", matches; `<name>x` and `<name>board` do not.
    """
    stem = _role_name(dashboard_arn)
    name = _role_name(principal)
    if not stem or not stem.endswith("-dashboard") or name is None:
        return False
    if _account(principal) != _account(dashboard_arn):
        return False
    return name == stem or name.startswith(f"{stem}-")


def _is_own(
    principal: str, resource_prefix: str | None, dashboard_principal_arn: str | None = None
) -> bool:
    """A principal this OpsyBots deployment created: a role named `<prefix>-...` by the agents'
    template, the dashboard principal the reader and manager roles trust, or a role of the
    dashboard's own stack. With neither setting, no principal is treated as OpsyBots' own."""
    name = _role_name(principal)
    if resource_prefix and name is not None and name.startswith(f"{resource_prefix}-"):
        return True
    if not dashboard_principal_arn:
        return False
    if principal == dashboard_principal_arn:
        return True
    return _is_dashboard_family(principal, dashboard_principal_arn)


def _hybrid(kex: str) -> bool:
    return "mlkem" in kex.lower()


def _windows(now: datetime) -> list[tuple[datetime, datetime]]:
    step = timedelta(hours=CLOUDTRAIL_WINDOW_HOURS / CLOUDTRAIL_WINDOWS)
    return [(now - step * (i + 1), now - step * i) for i in range(CLOUDTRAIL_WINDOWS)]


def scan_aws_api_client_key_exchange(
    region: str,
    cloudtrail,
    inventory: list[InventoryItem],
    resource_prefix: str | None = None,
    dashboard_principal_arn: str | None = None,
) -> list[Finding]:
    """`resource_prefix` and `dashboard_principal_arn` name this deployment's own principals;
    unset, no principal is treated so."""
    groups: dict[tuple[str, str], dict] = defaultdict(
        lambda: {"kex": set(), "count": 0, "classical_calls": 0, "hybrid_calls": 0}
    )
    read = not_recorded = malformed = 0
    for n, (start, end) in enumerate(_windows(_now())):
        if n:
            _pause()
        try:
            for page in cloudtrail.get_paginator("lookup_events").paginate(
                StartTime=start,
                EndTime=end,
                PaginationConfig={
                    "MaxItems": CLOUDTRAIL_SAMPLE_CAP // CLOUDTRAIL_WINDOWS,
                    "PageSize": 50,
                },
            ):
                for event in page.get("Events", []) or []:
                    read += 1
                    try:
                        detail = json.loads(event["CloudTrailEvent"])
                    except (KeyError, TypeError, ValueError):
                        malformed += 1
                        continue
                    if not isinstance(detail, dict):
                        malformed += 1
                        continue
                    identity = detail.get("userIdentity")
                    tls = detail.get("tlsDetails")  # absent when CloudTrail did not record it
                    if not isinstance(identity, dict) or not isinstance(tls, (dict, type(None))):
                        malformed += 1
                        continue
                    kex = (tls or {}).get("keyExchange")
                    if kex is not None and not isinstance(kex, str):
                        malformed += 1
                        continue
                    principal = _principal(identity)
                    if not principal:
                        continue
                    agent = detail.get("userAgent")
                    g = groups[(principal, _sdk_family(agent if isinstance(agent, str) else None))]
                    g["count"] += 1
                    if kex:
                        g["kex"].add(kex)
                        g["hybrid_calls" if _hybrid(kex) else "classical_calls"] += 1
                    else:
                        not_recorded += 1
        except ClientError as e:
            if skip_if_refused(e, "cloudtrail:LookupEvents"):
                break  # later windows would be refused the same way
            raise

    gap_groups: list[dict] = []
    for (principal, sdk), g in sorted(groups.items()):
        if not g["kex"]:
            continue
        seen = sorted(g["kex"])
        classical = any(not _hybrid(k) for k in seen)
        if classical and _is_own(principal, resource_prefix, dashboard_principal_arn):
            # OpsyBots' own agent and dashboard roles: their TLS library ships in our release, so
            # there is nothing for the customer to change and no finding to raise against it.
            inventory.append(
                _item(
                    region,
                    principal,
                    "aws-api-client",
                    "tlsDetails.keyExchange",
                    ", ".join(seen),
                    "blocked",
                    "OpsyBots' own role; its TLS library is updated by an OpsyBots release.",
                )
            )
            continue
        inventory.append(
            _item(
                region,
                principal,
                "aws-api-client",
                "tlsDetails.keyExchange",
                ", ".join(seen),
                "gap" if classical else "ready",
                f"SDK family {sdk}."
                + (" Calls AWS with a classical key exchange." if classical else ""),
            )
        )
        if classical:
            gap_groups.append(
                {
                    "principal": principal,
                    "sdk": sdk,
                    "key_exchange": seen,
                    "count": g["count"],
                    "classical_calls": g["classical_calls"],
                    "hybrid_calls": g["hybrid_calls"],
                }
            )
    attributed = sum(g["count"] for g in groups.values())
    inventory.append(
        _item(
            region,
            "cloudtrail-sample",
            "cloudtrail",
            "LookupEvents sample",
            f"{read} events read; of {attributed} attributed events, {not_recorded} had no TLS "
            "details" + (f"; {malformed} malformed events skipped" if malformed else ""),
            "inventory",
            "Management events only, so data-plane calls are not covered.",
        )
    )
    if not gap_groups:
        return []
    principals = sorted({g["principal"] for g in gap_groups})
    n = len(principals)
    # A principal that also made hybrid calls, in this SDK family or another, is mixed: something
    # of theirs already negotiates ML-KEM, and another client or runtime still does not.
    mixed = sum(
        1 for p in principals if any(g["hybrid_calls"] for (gp, _), g in groups.items() if gp == p)
    )
    return [
        _candidate(
            finding_id=f"qr-aws-api-classical-{region}",
            severity_str=AWS_API_CLASSICAL.severity(n),
            title=f"{n} principal(s) call AWS with a classical key exchange",
            description=(
                f"{n} IAM principal(s) called AWS without a hybrid post-quantum key exchange, "
                f"so recorded traffic stays exposed to later decryption."
                + (
                    f" {mixed} of them also made calls with a hybrid post-quantum exchange, so "
                    "another client or runtime of theirs is still classical."
                    if mixed
                    else ""
                )
                + f" This comes from a sample of up to {CLOUDTRAIL_SAMPLE_CAP:,} calls over "
                f"{CLOUDTRAIL_WINDOW_HOURS} hours, not from every call."
            ),
            resource_type="aws:iam:principal",
            resource_ids=principals,
            region=region,
            evidence_query="cloudtrail:LookupEvents (tlsDetails.keyExchange)",
            evidence_raw={
                "events_sampled": read,
                "window_hours": CLOUDTRAIL_WINDOW_HOURS,
                "events_attributed": attributed,
                "not_recorded": not_recorded,
                "tls_details": (
                    f"of {attributed} attributed events, {not_recorded} had no TLS details"
                ),
                "malformed_skipped": malformed,
                "groups": gap_groups,
            },
            rec_summary=_REC,
            tags=["post-quantum", "tls", "cloudtrail"],
            metadata=AWS_API_CLASSICAL.with_ceiling({"public": False}),
        )
    ]
