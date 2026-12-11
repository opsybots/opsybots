# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import json
import urllib.request
from dataclasses import dataclass, field
from typing import Callable

import boto3

from .schema import AgentRun, Finding

SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
SEVERITY_EMOJI = {
    "critical": ":red_circle:",
    "high": ":large_orange_circle:",
    "medium": ":large_yellow_circle:",
    "low": ":white_circle:",
    "info": ":information_source:",
}


def fetch_webhook_url(secret_arn: str, secrets=None) -> str:
    secrets = secrets or boto3.client("secretsmanager")
    resp = secrets.get_secret_value(SecretId=secret_arn)
    raw = resp.get("SecretString") or resp["SecretBinary"].decode("utf-8")
    try:
        parsed = json.loads(raw)
        if isinstance(parsed, dict) and "webhook_url" in parsed:
            return parsed["webhook_url"]
    except json.JSONDecodeError:
        pass
    return raw.strip()


def truncate(s: str, n: int = 200) -> str:
    return s if len(s) <= n else s[: n - 3] + "..."


def format_impact(impact: float | None) -> str:
    if impact is None or impact == 0:
        return "context"
    if impact < 0:
        return f"~${-impact:,.2f}/mo waste"
    return f"+${impact:,.2f}/mo cost"


@dataclass
class SlackConfig:
    """Per-agent customization of the standard Slack message."""

    agent_id: str
    header_emoji: str  # e.g. ":dollar:" or ":closed_lock_with_key:"
    header_title: str  # e.g. "Cost Watchdog"
    show_dollar_impact: bool = False
    suppression_config_path: str = ""  # e.g. "_config/cost-watchdog/suppressions.json"
    extra_fields: list[Callable[[AgentRun], tuple[str, str]]] = field(default_factory=list)


def _top_findings_blocks(findings: list[Finding], cfg: SlackConfig, n: int = 5) -> list[dict]:
    if not findings:
        return []
    if cfg.show_dollar_impact:
        ranked = sorted(
            findings,
            key=lambda f: (
                SEVERITY_RANK.get(f.severity, 99),
                -(abs(f.recommendation.estimated_impact_usd_monthly or 0)),
            ),
        )
    else:
        ranked = sorted(findings, key=lambda f: SEVERITY_RANK.get(f.severity, 99))
    top = ranked[:n]
    blocks: list[dict] = [{"type": "divider"}]
    for f in top:
        emoji = SEVERITY_EMOJI[f.severity]
        if cfg.show_dollar_impact:
            impact_text = format_impact(f.recommendation.estimated_impact_usd_monthly)
            heading = f"{emoji} *{f.severity}* · `{impact_text}`"
        else:
            heading = f"{emoji} *{f.severity}*"
        text = f"{heading}\n*{truncate(f.title, 150)}*\n{truncate(f.recommendation.summary, 220)}"
        blocks.append({"type": "section", "text": {"type": "mrkdwn", "text": text}})
    if len(findings) > n:
        blocks.append(
            {
                "type": "context",
                "elements": [
                    {
                        "type": "mrkdwn",
                        "text": f"_+{len(findings) - n} more finding(s) in the run JSON_",
                    }
                ],
            }
        )
    return blocks


def _suppression_line(findings: list[Finding], cfg: SlackConfig) -> str | None:
    notice_id = f"{cfg.agent_id}-suppressions-active"
    notice = next((f for f in findings if f.finding_id == notice_id), None)
    if not notice:
        return None
    raw = (notice.evidence.raw if notice.evidence else None) or {}
    applied = raw.get("applied", []) if isinstance(raw, dict) else []
    expired = raw.get("expired", []) if isinstance(raw, dict) else []
    if not applied and not expired:
        return None
    parts = []
    if applied:
        parts.append(f":mute: {len(applied)} muted")
    if expired:
        parts.append(
            f":hourglass: {len(expired)} expired (still in suppressions.json — please remove)"
        )
    suffix = f"  ·  see `{cfg.suppression_config_path}`" if cfg.suppression_config_path else ""
    return "  ·  ".join(parts) + suffix


def format_run_message(run: AgentRun, s3_uri: str, cfg: SlackConfig) -> dict:
    sc = run.summary.severity_counts
    severity_line = (
        f":red_circle: {sc.critical}  :large_orange_circle: {sc.high}  "
        f":large_yellow_circle: {sc.medium}  :white_circle: {sc.low}  :information_source: {sc.info}"
    )
    fields = [
        {"type": "mrkdwn", "text": f"*Account*\n{run.scope.aws_account_id}"},
        {"type": "mrkdwn", "text": f"*Status*\n{run.run_status}"},
    ]
    for fn in cfg.extra_fields:
        label, value = fn(run)
        fields.append({"type": "mrkdwn", "text": f"*{label}*\n{value}"})
    fields.append({"type": "mrkdwn", "text": f"*Run cost*\n${run.metrics.model_cost_usd:.4f}"})

    blocks: list[dict] = [
        {
            "type": "header",
            "text": {"type": "plain_text", "text": f"{cfg.header_emoji} {cfg.header_title}"},
        },
        {"type": "section", "text": {"type": "mrkdwn", "text": run.summary.headline}},
        {"type": "section", "text": {"type": "mrkdwn", "text": severity_line}},
        {"type": "section", "fields": fields},
    ]
    suppression_line = _suppression_line(run.findings, cfg)
    if suppression_line:
        blocks.append(
            {"type": "context", "elements": [{"type": "mrkdwn", "text": suppression_line}]}
        )
    if run.run_error:
        blocks.append(
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f":warning: {truncate(run.run_error, 1000)}"},
            }
        )
    blocks.extend(_top_findings_blocks(run.findings, cfg))
    blocks.append(
        {
            "type": "context",
            "elements": [{"type": "mrkdwn", "text": f"`{s3_uri}` · run_id `{run.run_id}`"}],
        }
    )
    return {"text": run.summary.headline, "blocks": blocks}


def post(webhook_url: str, payload: dict) -> None:
    req = urllib.request.Request(
        webhook_url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=10) as resp:
        body = resp.read().decode("utf-8")
        if resp.status >= 300 or body != "ok":
            raise RuntimeError(f"Slack webhook returned status={resp.status} body={body!r}")


def post_run(run: AgentRun, s3_uri: str, webhook_url: str, cfg: SlackConfig) -> None:
    post(webhook_url, format_run_message(run, s3_uri, cfg))
