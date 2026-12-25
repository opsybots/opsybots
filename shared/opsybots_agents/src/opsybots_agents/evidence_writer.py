# SPDX-License-Identifier: Apache-2.0
"""Spillover for findings whose raw evidence won't fit comfortably inline.

Use case: GuardDuty findings, Config compliance dumps, CloudTrail event blobs. Anything that's
big enough to make the run JSON unwieldy (or push past API/UI limits) goes to a side object,
referenced by `evidence.s3_ref`.

Standard layout: same bucket as findings, parallel prefix.
    s3://<bucket>/agent_id=<agent>/year=YYYY/month=MM/day=DD/run_id=<ulid>.json
    s3://<bucket>/agent_id=<agent>/year=YYYY/month=MM/day=DD/run_id=<ulid>/evidence/<finding_id>.json
"""

from __future__ import annotations

import json
from typing import Any

import boto3

DEFAULT_INLINE_THRESHOLD_BYTES = 50 * 1024  # 50 KB


def evidence_s3_key(
    agent_id: str, run_id: str, finding_id: str, year: int, month: int, day: int
) -> str:
    return (
        f"agent_id={agent_id}/"
        f"year={year:04d}/month={month:02d}/day={day:02d}/"
        f"run_id={run_id}/evidence/{finding_id}.json"
    )


def write_evidence(
    bucket: str,
    agent_id: str,
    run_id: str,
    finding_id: str,
    raw: Any,
    when_year: int,
    when_month: int,
    when_day: int,
    kms_key_id: str | None = None,
    s3=None,
) -> str:
    s3 = s3 or boto3.client("s3")
    key = evidence_s3_key(agent_id, run_id, finding_id, when_year, when_month, when_day)
    body = json.dumps(raw, default=str, indent=2).encode("utf-8")
    extra: dict = {
        "Bucket": bucket,
        "Key": key,
        "Body": body,
        "ContentType": "application/json",
    }
    if kms_key_id:
        extra["ServerSideEncryption"] = "aws:kms"
        extra["SSEKMSKeyId"] = kms_key_id
    s3.put_object(**extra)
    return f"s3://{bucket}/{key}"


def estimate_inline_size_bytes(raw: Any) -> int:
    return len(json.dumps(raw, default=str).encode("utf-8"))


def should_spill(raw: Any, threshold_bytes: int = DEFAULT_INLINE_THRESHOLD_BYTES) -> bool:
    if raw is None:
        return False
    return estimate_inline_size_bytes(raw) > threshold_bytes
