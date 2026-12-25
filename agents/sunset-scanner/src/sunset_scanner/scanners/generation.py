# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from opsybots_agents.schema import Finding

from ..eol_tables import PREV_GEN_EC2_FAMILIES
from ..severity import base_severity
from ._common import EC2_STOP_WARNING, _candidate, signals_for

_SKIP_STATES = {"terminated", "shutting-down"}


def scan_ec2_prev_generation(region: str, ec2, families=None) -> list[Finding]:
    """Running EC2 instances on a previous-generation family (advisory; no forced date)."""
    families = families if families is not None else PREV_GEN_EC2_FAMILIES

    by_family: dict[str, list[str]] = {}
    for page in ec2.get_paginator("describe_instances").paginate():
        for res in page.get("Reservations", []):
            for inst in res.get("Instances", []):
                if inst.get("State", {}).get("Name") in _SKIP_STATES:
                    continue
                itype = inst.get("InstanceType", "")
                fam = itype.split(".")[0]
                if fam in families:
                    by_family.setdefault(fam, []).append(inst["InstanceId"])

    out: list[Finding] = []
    for fam, ids in sorted(by_family.items()):
        out.append(
            _candidate(
                finding_id=f"sun-ec2-prev-gen-{fam}-{region}",
                severity_str=base_severity(None, False),  # advisory, no forced date -> low
                title=f"{len(ids)} EC2 instance(s) on previous-generation {fam} family in {region}",
                description=(
                    f"{len(ids)} running instance(s) in {region} use the previous-generation {fam} family. "
                    "AWS continues to support previous-generation types but recommends "
                    "current-generation types for the best performance; plan a modernization."
                ),
                resource_type="aws:ec2:instance",
                resource_ids=sorted(ids),
                region=region,
                evidence_query="ec2.describe_instances InstanceType family in PREV_GEN_EC2_FAMILIES",
                evidence_raw={"family": fam, "instances": sorted(ids)},
                rec_summary=f"Migrate the {fam} instances to a current-generation family (for example the latest m/c/r/t line).",
                rec_warning=(
                    f"{EC2_STOP_WARNING} An older image may not boot on the new type without "
                    "HVM and the ENA and NVMe drivers, so check it first."
                ),
                tags=["ec2", "generation", "modernization"],
                metadata={
                    **signals_for(ids),
                    "forced": False,
                    "days_until": None,
                    "eol_date": None,
                    "severity_ceiling": "high",  # advisory: no forced date, so not the top urgency band
                },
            )
        )
    return out
