# SPDX-License-Identifier: BUSL-1.1
"""Cost Watchdog Slack notifications: standard run post (delegated to shared) +
the agent-specific KMS-deletion alert (cost-watchdog owns the EventBridge routing for the
shared findings CMK)."""

from __future__ import annotations

from opsybots_agents.schema import AgentRun
from opsybots_agents.slack import SlackConfig, fetch_webhook_url, post, post_run as _shared_post_run
from opsybots_agents.slack import truncate

from . import AGENT_ID

__all__ = ["fetch_webhook_url", "post_run", "post_kms_deletion_alert"]


def _slack_config() -> SlackConfig:
    return SlackConfig(
        agent_id=AGENT_ID,
        header_emoji=":dollar:",
        header_title="Cost Watchdog",
        show_dollar_impact=True,
        suppression_config_path="_config/cost-watchdog/suppressions.json",
        extra_fields=[
            lambda run: ("Region", run.scope.aws_region),
        ],
    )


def post_run(run: AgentRun, s3_uri: str, webhook_url: str) -> None:
    _shared_post_run(run, s3_uri, webhook_url, _slack_config())


def post_kms_deletion_alert(detail: dict, account: str, webhook_url: str) -> None:
    post(webhook_url, _format_kms_alert(detail, account))


def _format_kms_alert(detail: dict, account: str) -> dict:
    event_name = detail.get("eventName", "unknown")
    user = (
        (detail.get("userIdentity") or {}).get("arn")
        or (detail.get("userIdentity") or {}).get("userName")
        or "unknown"
    )
    src_ip = detail.get("sourceIPAddress", "unknown")
    region = detail.get("awsRegion", "unknown")
    request = detail.get("requestParameters") or {}
    key_id = request.get("keyId") or "unknown"
    pending = request.get("pendingWindowInDays")
    when = detail.get("eventTime", "")
    text = (
        f":rotating_light: *KMS key scheduled for deletion* — the findings CMK\n\n"
        f"*Action:* `{event_name}` on `{key_id}`\n"
        f"*Pending window:* `{pending} day(s)`\n"
        f"*By:* `{user}` from `{src_ip}`\n"
        f"*Region:* `{region}`  ·  *Account:* `{account}`  ·  *At:* `{when}`\n\n"
        ":warning: If this was unintended, run `aws kms cancel-key-deletion --key-id <id>` immediately. "
        "After the window expires, all findings encrypted with this key become unreadable."
    )
    return {
        "text": f"KMS key {key_id} scheduled for deletion in {pending}d",
        "blocks": [
            {
                "type": "header",
                "text": {"type": "plain_text", "text": ":rotating_light: KMS Deletion Scheduled"},
            },
            {"type": "section", "text": {"type": "mrkdwn", "text": text}},
        ],
    }


# `truncate` re-exported for backwards-compat with anything that may have imported it
_ = truncate
