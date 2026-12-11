# SPDX-License-Identifier: BUSL-1.1
"""Commitment Scanner Slack config: dollar-impact ranked run post (delegated to shared)."""

from __future__ import annotations

from opsybots_agents.schema import AgentRun
from opsybots_agents.slack import SlackConfig, fetch_webhook_url, post_run as _shared_post_run

from . import AGENT_ID

__all__ = ["fetch_webhook_url", "post_run"]


def _slack_config() -> SlackConfig:
    return SlackConfig(
        agent_id=AGENT_ID,
        header_emoji=":moneybag:",
        header_title="Commitment Scanner",
        show_dollar_impact=True,
        suppression_config_path="_config/commitment-scanner/suppressions.json",
        extra_fields=[
            lambda run: ("Findings", str(run.summary.findings_count)),
        ],
    )


def post_run(run: AgentRun, s3_uri: str, webhook_url: str) -> None:
    _shared_post_run(run, s3_uri, webhook_url, _slack_config())
