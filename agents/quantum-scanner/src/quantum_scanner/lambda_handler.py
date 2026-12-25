# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import logging
import os

import boto3
from opsybots_agents import s3_writer
from opsybots_agents.event_input import clean_environment, clean_region
from opsybots_agents.multiregion import run_multiregion
from opsybots_agents.session import build_session

from . import runner
from .inventory import to_payload, write_inventory

log = logging.getLogger()
log.setLevel(logging.INFO)


def handler(event, context):
    region = clean_region(event.get("region") or os.environ.get("DEFAULT_REGION") or "us-east-1")
    environment = clean_environment(
        event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"
    )
    findings_bucket = os.environ["FINDINGS_BUCKET"]
    findings_kms_key = os.environ.get("FINDINGS_KMS_KEY_ID")
    scan_role_arn = os.environ.get("SCAN_ROLE_ARN")
    scan_external_id = os.environ.get("SCAN_EXTERNAL_ID")

    session = build_session(region, assume_role_arn=scan_role_arn, external_id=scan_external_id)
    account_id = session.client("sts").get_caller_identity()["Account"]
    log.info("quantum-scanner start account=%s region=%s env=%s", account_id, region, environment)

    result = runner.run_region(
        account_id,
        region,
        environment,
        use_llm=True,
        findings_bucket=findings_bucket,
        session=session,
    )
    run = result.run
    log.info(
        "quantum-scanner scanners done findings=%d status=%s headline=%r",
        len(run.findings),
        run.run_status,
        run.summary.headline,
    )

    s3_uri = s3_writer.write_run(run, findings_bucket, kms_key_id=findings_kms_key)
    log.info("findings written to %s", s3_uri)

    inventory_key = None
    if findings_bucket:
        # The Lambda's own credentials, the same ones write_run uses: under SCAN_ROLE_ARN the
        # scan session is a read-only role in the scanned account and cannot write here. An error
        # propagates, so run_multiregion records the region as errored; the run is already written.
        inventory_key = write_inventory(
            bucket=findings_bucket,
            account_id=run.scope.aws_account_id,
            region=region,
            payload=to_payload(
                account_id=run.scope.aws_account_id,
                region=region,
                run_id=run.run_id,
                generated_at=run.run_completed_at.isoformat(),
                items=result.inventory,
                checks=run.checks,
            ),
            s3=boto3.client("s3"),
            kms_key_id=findings_kms_key,
        )
        log.info("inventory written to %s", inventory_key)

    return {
        "run_id": run.run_id,
        "status": run.run_status,
        "findings_count": run.summary.findings_count,
        "s3_uri": s3_uri,
        "inventory_key": inventory_key,
        "headline": run.summary.headline,
        "scanner_errors": [{"name": r.name, "error": r.error} for r in result.results if r.error],
    }


def handler_multiregion(event, context):
    """Self-deploy entrypoint: fan `handler` across the REGIONS env list."""
    return run_multiregion(handler, event, context)
