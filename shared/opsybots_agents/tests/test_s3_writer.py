# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

from opsybots_agents.s3_writer import s3_key_for
from opsybots_agents.schema import (
    AgentRun,
    RunMetrics,
    RunSummary,
    Scope,
    SeverityCounts,
)


def _run(**over) -> AgentRun:
    base = dict(
        agent_id="cost-watchdog",
        agent_version="9.9.9",
        run_id="01J9X2K3M4N5P6Q7R8S9T0V1W2",
        run_started_at=datetime(2026, 5, 1, 14, 0, tzinfo=timezone.utc),
        run_completed_at=datetime(2026, 5, 1, 14, 3, tzinfo=timezone.utc),
        run_status="success",
        scope=Scope(aws_account_id="123456789012", aws_region="us-east-1", environment="prod"),
        summary=RunSummary(findings_count=0, severity_counts=SeverityCounts(), headline="none"),
        metrics=RunMetrics(
            tokens_input=0, tokens_output=0, model_cost_usd=0.0, duration_seconds=1.0
        ),
        findings=[],
    )
    base.update(over)
    return AgentRun(**base)


def test_s3_key_includes_account_and_hive_partitions():
    # account_id sits between agent_id and the date partitions (multi-account-ready).
    assert s3_key_for(_run()) == (
        "agent_id=cost-watchdog/account_id=123456789012/"
        "year=2026/month=05/day=01/"
        "run_id=01J9X2K3M4N5P6Q7R8S9T0V1W2.json"
    )


def test_s3_key_zero_pads_month_and_day():
    key = s3_key_for(_run(run_started_at=datetime(2026, 1, 9, 0, 0, tzinfo=timezone.utc)))
    assert "/year=2026/month=01/day=09/" in key
