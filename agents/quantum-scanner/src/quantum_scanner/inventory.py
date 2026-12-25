# SPDX-License-Identifier: Apache-2.0
"""The per-region cryptography inventory the agent writes beside its findings.

Findings say what to fix; the inventory says what exists, including the items that are already
ready and the ones nothing can be done about yet. One file per account and region, because each
region is its own run.
"""

from __future__ import annotations

import json
from collections import Counter
from dataclasses import asdict, dataclass
from typing import Literal

from opsybots_agents.schema import CheckResult

from . import AGENT_ID, SCHEMA_VERSION

Status = Literal["ready", "gap", "deadline", "signature", "blocked", "inventory"]
Exposure = Literal["public", "internal", "n/a"]


@dataclass(frozen=True)
class InventoryItem:
    check: str
    surface: str
    region: str
    resource_id: str
    setting: str
    value: str | None
    status: Status
    exposure: Exposure
    note: str
    deadline: str | None = None


def snapshot_key(account_id: str, region: str) -> str:
    return f"_inventory/{AGENT_ID}/account_id={account_id}/region={region}/latest.json"


def to_payload(
    *,
    account_id: str,
    region: str,
    run_id: str,
    generated_at: str,
    items: list[InventoryItem],
    checks: list[CheckResult] | None,
) -> dict:
    """`incomplete_checks` lists every check that errored (refused or crashed), so a reader can
    tell a surface that was not read from one that is not there. An all-pass run writes []."""
    return {
        "schema_version": SCHEMA_VERSION,
        "agent_id": AGENT_ID,
        "account_id": account_id,
        "region": region,
        "run_id": run_id,
        "generated_at": generated_at,
        "counts": dict(Counter(i.status for i in items)),
        "incomplete_checks": [
            {"check": c.name, "kind": c.error_kind} for c in checks or [] if c.status == "error"
        ],
        "items": [asdict(i) for i in items],
    }


def write_inventory(
    *,
    bucket: str,
    account_id: str,
    region: str,
    payload: dict,
    s3,
    kms_key_id: str | None,
) -> str:
    """Write the snapshot and return its key. Encrypted with the findings key when one is given."""
    key = snapshot_key(account_id, region)
    extra: dict = {
        "Bucket": bucket,
        "Key": key,
        "Body": json.dumps(payload, indent=2).encode("utf-8"),
        "ContentType": "application/json",
    }
    if kms_key_id:
        extra["ServerSideEncryption"] = "aws:kms"
        extra["SSEKMSKeyId"] = kms_key_id
    s3.put_object(**extra)
    return key
