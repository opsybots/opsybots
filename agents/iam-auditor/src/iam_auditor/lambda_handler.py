# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import logging
import os

from opsybots_agents import s3_writer
from opsybots_agents.event_input import clean_environment
from opsybots_agents.multiregion import run_multiregion
from opsybots_agents.session import build_session
from opsybots_agents.slack import SlackConfig, fetch_webhook_url, post_run

from . import AGENT_ID, runner

log = logging.getLogger()
log.setLevel(logging.INFO)


_SLACK_CONFIG = SlackConfig(
    agent_id=AGENT_ID,
    header_emoji=":closed_lock_with_key:",
    header_title="IAM Auditor",
    show_dollar_impact=False,
    suppression_config_path="_config/iam-auditor/suppressions.json",
    extra_fields=[
        lambda run: ("Findings", str(run.summary.findings_count)),
    ],
)


def handler(event, context):
    environment = clean_environment(
        event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"
    )
    findings_bucket = os.environ["FINDINGS_BUCKET"]
    findings_kms_key = os.environ.get("FINDINGS_KMS_KEY_ID")
    slack_secret_arn = os.environ.get("SLACK_SECRET_ARN")
    scan_role_arn = os.environ.get("SCAN_ROLE_ARN")
    scan_external_id = os.environ.get("SCAN_EXTERNAL_ID")

    # SCAN_ROLE_ARN unset -> ambient creds (today's behavior). Set -> assume that
    # role and audit the target account; account_id is resolved from the assumed
    # session so findings are labeled with the target account.
    session = build_session(
        runner.SCOPE_REGION, assume_role_arn=scan_role_arn, external_id=scan_external_id
    )
    account_id = session.client("sts").get_caller_identity()["Account"]
    log.info("iam-auditor start account=%s env=%s", account_id, environment)

    run, scanner_results = runner.run_account(
        account_id, environment, use_llm=True, findings_bucket=findings_bucket, session=session
    )
    log.info(
        "iam-auditor scanners done findings=%d status=%s headline=%r",
        len(run.findings),
        run.run_status,
        run.summary.headline,
    )

    s3_uri = s3_writer.write_run(run, findings_bucket, kms_key_id=findings_kms_key)
    log.info("findings written to %s", s3_uri)

    if slack_secret_arn:
        try:
            webhook = fetch_webhook_url(slack_secret_arn)
            post_run(run, s3_uri, webhook, _SLACK_CONFIG)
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


def handler_multiregion(event, context):
    """Self-deploy entrypoint. IAM is account-global, so run exactly once."""
    return run_multiregion(handler, event, context, account_global=True)
