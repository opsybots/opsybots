# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import date, datetime, timezone

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..severity import base_severity
from ._common import _candidate, signals_for


def _ca_expiry_by_identifier(rds) -> dict[str, date]:
    """CAIdentifier -> the CA's OWN ValidTill, from rds.describe_certificates.

    Distinct from CertificateDetails.ValidTill on a DB instance, which botocore documents as
    "The expiration date of the DB instance's server certificate". For a CA that supports
    automatic server-certificate rotation, RDS renews that server certificate under the same CA
    with no customer action, so its date is not a deadline anyone must meet; the CA's own
    expiry is.

    A refused read yields an empty map and is recorded, and because the caller skips any instance
    whose CA expiry is unknown, the scanner then reports NOTHING rather than falling back to
    the server-certificate date. That is deliberate and it is the safe direction here: the
    defect being fixed is false urgency, so guessing from the wrong date is worse than staying
    silent for one run. Any other failure (throttling, an API error) propagates as a scanner
    error.
    """
    out: dict[str, date] = {}
    try:
        for page in rds.get_paginator("describe_certificates").paginate():
            for cert in page.get("Certificates", []) or []:
                identifier = cert.get("CertificateIdentifier")
                valid_till = cert.get("ValidTill")
                if identifier and valid_till:
                    out[identifier] = (
                        valid_till.date() if isinstance(valid_till, datetime) else valid_till
                    )
    except ClientError as e:
        if skip_if_refused(e, "rds:DescribeCertificates"):
            return {}
        raise
    return out


def scan_rds_ca_expiry(
    region: str,
    rds,
    now: date | None = None,
    horizon_days: int = 180,
) -> list[Finding]:
    """RDS instances on a certificate authority that itself expires within the horizon (forced
    move to a new CA)."""
    now = now or datetime.now(timezone.utc).date()

    ca_expiry = _ca_expiry_by_identifier(rds)
    grouped: dict[str, list[tuple[str, int, str]]] = {}
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            details = db.get("CertificateDetails") or {}
            ca_id = details.get("CAIdentifier")
            if not ca_id:
                continue
            # The CA's own expiry is the forced deadline. Without it there is no date anyone
            # must act on, so the instance is not reported at all rather than reported on the
            # server certificate's routine renewal date.
            ca_end = ca_expiry.get(ca_id)
            if ca_end is None:
                continue
            days_until = (ca_end - now).days
            if days_until > horizon_days:
                continue
            grouped.setdefault(ca_id, []).append(
                (db["DBInstanceIdentifier"], days_until, ca_end.isoformat())
            )

    out: list[Finding] = []
    for ca_id, rows in sorted(grouped.items()):
        ids = sorted(r[0] for r in rows)
        soonest = min(r[1] for r in rows)
        # Every row for one CA carries that CA's own expiry, so any row's third element is the
        # same date. Taken from the soonest row for consistency with `soonest` above.
        ca_expiry_iso = min(rows, key=lambda r: r[1])[2]
        out.append(
            _candidate(
                finding_id=f"sun-rds-ca-expiry-{ca_id}-{region}",
                severity_str=base_severity(soonest, True),
                title=(
                    f"{len(ids)} RDS instance(s) on certificate authority {ca_id}, "
                    f"which expires {ca_expiry_iso}, in {region}"
                ),
                description=(
                    f"{len(ids)} RDS instance(s) in {region} use certificate authority {ca_id}, "
                    f"which itself expires {ca_expiry_iso}. Once the CA lapses, RDS cannot "
                    "renew the DB server certificates it issued, and clients that verify the "
                    "server certificate stop being able to connect. This is distinct from the "
                    "routine server-certificate renewal an auto-rotating CA performs on its own, "
                    "which needs no customer action and is not reported here."
                ),
                resource_type="aws:rds:db",
                resource_ids=ids,
                region=region,
                evidence_query=(
                    "rds.describe_certificates ValidTill within horizon, joined to "
                    "describe_db_instances CertificateDetails.CAIdentifier"
                ),
                evidence_raw={
                    "ca_identifier": ca_id,
                    "valid_till": ca_expiry_iso,
                    "instances": ids,
                },
                rec_summary=(
                    f"Before {ca_expiry_iso}, update client trust stores and move these "
                    f"instances off certificate authority {ca_id} to a current RDS CA "
                    "(modify-db-instance --ca-certificate-identifier)."
                ),
                rec_warning=(
                    "Unless the engine version can rotate its certificate without a restart, the "
                    "instance restarts when the certificate changes, which drops its connections."
                ),
                tags=["rds", "certificate", "end-of-support"],
                metadata={
                    **signals_for(ids),
                    "forced": True,
                    "days_until": soonest,
                    "eol_date": ca_expiry_iso,
                },
            )
        )
    return out
