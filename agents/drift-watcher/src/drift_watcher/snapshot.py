# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

from botocore.exceptions import ClientError

from . import AGENT_ID, SCHEMA_VERSION

_NOT_FOUND = {"NoSuchKey", "404", "NoSuchBucket"}


@dataclass(frozen=True)
class Snapshot:
    """`own` is the part of `arns` OpsyBots created: once a resource is gone, only the snapshot can
    say. A snapshot an earlier version wrote has none."""

    arns: set[str]
    own: set[str]


def snapshot_key(account_id: str, region: str) -> str:
    return f"_inventory/{AGENT_ID}/account_id={account_id}/region={region}/latest.json"


def read_snapshot(bucket: str, account_id: str, region: str, s3: Any) -> Snapshot | None:
    key = snapshot_key(account_id, region)
    try:
        obj = s3.get_object(Bucket=bucket, Key=key)
    except ClientError as e:
        if e.response.get("Error", {}).get("Code") in _NOT_FOUND:
            return None
        raise
    try:
        payload = json.loads(obj["Body"].read())
    except (json.JSONDecodeError, UnicodeDecodeError) as e:
        # A corrupt snapshot is treated as a read error, NOT a missing baseline: the runner marks
        # the run `partial` and does NOT overwrite the snapshot (so a garbled object never silently
        # resets drift history). An operator sees this message and can delete the key to re-baseline.
        # Near-impossible in practice (atomic PUTs, write_snapshot is the sole writer).
        raise ValueError(f"corrupt drift snapshot at s3://{bucket}/{key}: {e}") from e
    if not isinstance(payload, dict):
        raise ValueError(
            f"corrupt drift snapshot at s3://{bucket}/{key}: expected a JSON object, "
            f"got {type(payload).__name__}"
        )
    return Snapshot(set(payload.get("resource_arns", [])), set(payload.get("opsybots_arns", [])))


def write_snapshot(
    bucket: str,
    account_id: str,
    region: str,
    arns: set[str],
    captured_at: str,
    s3: Any,
    kms_key_id: str | None = None,
    own: set[str] = frozenset(),
) -> str:
    key = snapshot_key(account_id, region)
    body = json.dumps(
        {
            "schema_version": SCHEMA_VERSION,
            "account_id": account_id,
            "region": region,
            "captured_at": captured_at,
            "resource_arns": sorted(arns),
            "opsybots_arns": sorted(own),
        },
        indent=2,
    ).encode("utf-8")
    extra: dict = {"Bucket": bucket, "Key": key, "Body": body, "ContentType": "application/json"}
    if kms_key_id:
        extra["ServerSideEncryption"] = "aws:kms"
        extra["SSEKMSKeyId"] = kms_key_id
    s3.put_object(**extra)
    return f"s3://{bucket}/{key}"
