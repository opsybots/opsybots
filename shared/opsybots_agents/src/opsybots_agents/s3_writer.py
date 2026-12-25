# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import boto3

from .schema import AgentRun


def s3_key_for(run: AgentRun) -> str:
    d = run.run_started_at
    # account_id sits between agent_id and the date partitions so the layout is
    # multi-account-ready without a later migration. Older runs written before
    # this change live under agent_id=<id>/year=... (no account_id segment);
    # readers must treat the account_id partition as optional.
    return (
        f"agent_id={run.agent_id}/"
        f"account_id={run.scope.aws_account_id}/"
        f"year={d.year:04d}/month={d.month:02d}/day={d.day:02d}/"
        f"run_id={run.run_id}.json"
    )


def write_run(run: AgentRun, bucket: str, kms_key_id: str | None = None, s3=None) -> str:
    s3 = s3 or boto3.client("s3")
    key = s3_key_for(run)
    body = run.model_dump_json(indent=2).encode("utf-8")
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
