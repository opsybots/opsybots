# SPDX-License-Identifier: Apache-2.0
"""Pluggable AWS session construction.

Default behavior is unchanged: with no role, agents use ambient credentials (the
Lambda execution role in prod, your AWS profile locally). Optionally assume a
role first — this is the seam for the future hybrid/hosted model, where one
deployment scans many accounts by assuming a read-only role in each target
account. `external_id` guards against the confused-deputy problem.
"""

from __future__ import annotations

import boto3


def build_session(
    region: str | None = None,
    *,
    assume_role_arn: str | None = None,
    external_id: str | None = None,
    session_name: str = "opsybots-agent",
    sts=None,
) -> boto3.Session:
    """Return a boto3 Session.

    Without ``assume_role_arn``: a session on ambient credentials (today's
    behavior). With it: assume that role via STS and return a session on the
    temporary credentials, used to scan a target account cross-account.
    """
    if not assume_role_arn:
        return boto3.Session(region_name=region)

    sts = sts or boto3.client("sts")
    params: dict = {"RoleArn": assume_role_arn, "RoleSessionName": session_name}
    if external_id:
        params["ExternalId"] = external_id
    creds = sts.assume_role(**params)["Credentials"]
    return boto3.Session(
        aws_access_key_id=creds["AccessKeyId"],
        aws_secret_access_key=creds["SecretAccessKey"],
        aws_session_token=creds["SessionToken"],
        region_name=region,
    )
