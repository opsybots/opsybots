# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import logging
import os

from opsybots_agents import s3_writer
from opsybots_agents.event_input import clean_environment, clean_region
from opsybots_agents.multiregion import run_multiregion
from opsybots_agents.session import build_session

from . import runner

log = logging.getLogger()
log.setLevel(logging.INFO)


def handler(event, context):
    region = clean_region(event.get("region") or os.environ.get("DEFAULT_REGION") or "us-east-1")
    # A `mode` key in the event is IGNORED, deliberately (#359). This agent had two scan tiers and
    # two schedules; it now has one plan. An account whose stack has not been updated yet still has
    # both old rules, so both still fire, and each now runs the full plan. Two identical full runs
    # in a day is harmless and self-corrects on the stack update. Rejecting the key instead would
    # turn that upgrade lag into a hard failure on a security agent.
    environment = clean_environment(
        event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"
    )
    findings_bucket = os.environ["FINDINGS_BUCKET"]
    findings_kms_key = os.environ.get("FINDINGS_KMS_KEY_ID")
    scan_role_arn = os.environ.get("SCAN_ROLE_ARN")
    scan_external_id = os.environ.get("SCAN_EXTERNAL_ID")

    # SCAN_ROLE_ARN unset -> ambient creds (today's behavior). Set -> assume that
    # role and scan the target account; account_id is resolved from the assumed
    # session so findings are labeled with the target account.
    session = build_session(region, assume_role_arn=scan_role_arn, external_id=scan_external_id)
    account_id = session.client("sts").get_caller_identity()["Account"]
    log.info("security-scanner start account=%s region=%s env=%s", account_id, region, environment)

    run, scanner_results = runner.run_region(
        account_id,
        region,
        environment,
        use_llm=True,
        findings_bucket=findings_bucket,
        session=session,
    )
    log.info(
        "security-scanner scanners done findings=%d status=%s headline=%r",
        len(run.findings),
        run.run_status,
        run.summary.headline,
    )

    s3_uri = s3_writer.write_run(run, findings_bucket, kms_key_id=findings_kms_key)
    log.info("findings written to %s", s3_uri)

    return {
        "run_id": run.run_id,
        "status": run.run_status,
        "findings_count": run.summary.findings_count,
        "s3_uri": s3_uri,
        "headline": run.summary.headline,
        "scanner_errors": [{"name": r.name, "error": r.error} for r in scanner_results if r.error],
    }


def handler_multiregion(event, context):
    """Self-deploy entrypoint: fan `handler` across the REGIONS env list."""
    return run_multiregion(handler, event, context)
