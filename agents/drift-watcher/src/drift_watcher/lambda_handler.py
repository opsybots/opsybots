# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import logging
import os

from opsybots_agents import s3_writer
from opsybots_agents.event_input import clean_environment, clean_region
from opsybots_agents.multiregion import run_multiregion
from opsybots_agents.session import build_session
from opsybots_agents.slack import SlackConfig, fetch_webhook_url, post_run

from . import AGENT_ID, runner

log = logging.getLogger()
log.setLevel(logging.INFO)


def _slack_config() -> SlackConfig:
    return SlackConfig(
        agent_id=AGENT_ID,
        header_emoji=":eyes:",
        header_title="Drift Watcher",
        show_dollar_impact=False,
        suppression_config_path="_config/drift-watcher/suppressions.json",
        extra_fields=[
            lambda run: ("Region", run.scope.aws_region),
            lambda run: ("Changes", str(run.summary.findings_count)),
        ],
    )


def handler(event, context):
    region = clean_region(event.get("region") or os.environ.get("DEFAULT_REGION") or "us-east-1")
    environment = clean_environment(
        event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"
    )
    findings_bucket = os.environ["FINDINGS_BUCKET"]
    findings_kms_key = os.environ.get("FINDINGS_KMS_KEY_ID")
    slack_secret_arn = os.environ.get("SLACK_SECRET_ARN")
    scan_role_arn = os.environ.get("SCAN_ROLE_ARN")
    scan_external_id = os.environ.get("SCAN_EXTERNAL_ID")

    session = build_session(region, assume_role_arn=scan_role_arn, external_id=scan_external_id)
    account_id = session.client("sts").get_caller_identity()["Account"]
    log.info("drift-watcher start account=%s region=%s env=%s", account_id, region, environment)

    run, errors = runner.run_region(
        account_id,
        region,
        environment,
        findings_bucket=findings_bucket,
        kms_key_id=findings_kms_key,
        session=session,
    )
    log.info(
        "drift-watcher done status=%s changes=%d headline=%r",
        run.run_status,
        run.summary.findings_count,
        run.summary.headline,
    )

    s3_uri = s3_writer.write_run(run, findings_bucket, kms_key_id=findings_kms_key)
    log.info("findings written to %s", s3_uri)

    if slack_secret_arn:
        try:
            webhook = fetch_webhook_url(slack_secret_arn)
            post_run(run, s3_uri, webhook, _slack_config())
        except Exception as e:
            log.exception("slack post failed: %s", e)

    return {
        "run_id": run.run_id,
        "status": run.run_status,
        "findings_count": run.summary.findings_count,
        "s3_uri": s3_uri,
        "headline": run.summary.headline,
        "errors": errors,
    }


def handler_multiregion(event, context):
    """Self-deploy entrypoint: fan `handler` across the REGIONS env list."""
    return run_multiregion(handler, event, context)
