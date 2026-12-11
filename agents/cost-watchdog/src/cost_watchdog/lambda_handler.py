# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import logging
import os

import boto3

from opsybots_agents import s3_writer
from opsybots_agents.event_input import clean_environment, clean_region
from opsybots_agents.multiregion import run_multiregion
from opsybots_agents.session import build_session

from . import runner, slack

log = logging.getLogger()
log.setLevel(logging.INFO)


def handler(event, context):
    if _is_kms_deletion_event(event):
        return _handle_kms_alert(event)

    region = clean_region(event.get("region") or os.environ.get("DEFAULT_REGION") or "us-east-1")
    environment = clean_environment(
        event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"
    )
    findings_bucket = os.environ["FINDINGS_BUCKET"]
    findings_kms_key = os.environ.get("FINDINGS_KMS_KEY_ID")
    slack_secret_arn = os.environ.get("SLACK_SECRET_ARN")
    scan_role_arn = os.environ.get("SCAN_ROLE_ARN")
    scan_external_id = os.environ.get("SCAN_EXTERNAL_ID")

    # SCAN_ROLE_ARN unset -> ambient creds (scan this account, today's behavior).
    # Set -> assume that role and scan the target account; account_id is resolved
    # from the assumed session so findings are labeled with the target account.
    session = build_session(region, assume_role_arn=scan_role_arn, external_id=scan_external_id)
    account_id = session.client("sts").get_caller_identity()["Account"]
    log.info("cost-watchdog start account=%s region=%s env=%s", account_id, region, environment)

    run, scanner_results = runner.run_region(
        account_id,
        region,
        environment,
        use_llm=True,
        findings_bucket=findings_bucket,
        session=session,
    )
    log.info(
        "cost-watchdog scanners done findings=%d status=%s headline=%r",
        len(run.findings),
        run.run_status,
        run.summary.headline,
    )

    s3_uri = s3_writer.write_run(run, findings_bucket, kms_key_id=findings_kms_key)
    log.info("findings written to %s", s3_uri)

    if slack_secret_arn:
        try:
            webhook = slack.fetch_webhook_url(slack_secret_arn)
            slack.post_run(run, s3_uri, webhook)
            log.info("slack notification posted")
        except Exception as e:
            log.exception("slack post failed: %s", e)

    return {
        "run_id": run.run_id,
        "status": run.run_status,
        "findings_count": run.summary.findings_count,
        "s3_uri": s3_uri,
        "headline": run.summary.headline,
        "scanner_errors": [{"name": r.name, "error": r.error} for r in scanner_results if r.error],
    }


def _is_kms_deletion_event(event: dict) -> bool:
    if event.get("source") != "aws.kms":
        return False
    detail = event.get("detail") or {}
    return detail.get("eventName") == "ScheduleKeyDeletion"


def _handle_kms_alert(event: dict) -> dict:
    detail = event.get("detail") or {}
    account = event.get("account") or boto3.client("sts").get_caller_identity()["Account"]
    log.warning("kms_alert ScheduleKeyDeletion detail=%s", detail)
    slack_secret_arn = os.environ.get("SLACK_SECRET_ARN")
    if slack_secret_arn:
        try:
            from . import slack

            webhook = slack.fetch_webhook_url(slack_secret_arn)
            slack.post_kms_deletion_alert(detail, account, webhook)
            log.info("kms_alert slack notification posted")
        except Exception as e:
            log.exception("kms_alert slack post failed: %s", e)
    return {"alert": "kms-deletion", "key_id": (detail.get("requestParameters") or {}).get("keyId")}


def handler_multiregion(event, context):
    """Self-deploy entrypoint: fan `handler` across the REGIONS env list."""
    return run_multiregion(handler, event, context)
