# SPDX-License-Identifier: BUSL-1.1
from datetime import datetime, timezone

from opsybots_agents.schema import (
    AgentRun,
    RunMetrics,
    RunSummary,
    Scope,
    SeverityCounts,
)

from sunset_scanner import lambda_handler


def _fake_run():
    now = datetime.now(timezone.utc)
    return AgentRun(
        agent_id="sunset-scanner",
        agent_version="0.1.0",
        run_id="01TEST",
        run_started_at=now,
        run_completed_at=now,
        run_status="success",
        scope=Scope(aws_account_id="1", aws_region="us-east-1", environment="prod"),
        summary=RunSummary(
            findings_count=0,
            severity_counts=SeverityCounts(),
            headline="No end-of-support findings in us-east-1",
        ),
        metrics=RunMetrics(
            tokens_input=0, tokens_output=0, model_cost_usd=0.0, duration_seconds=0.1
        ),
        findings=[],
    )


def test_handler_writes_and_returns(monkeypatch):
    monkeypatch.setenv("FINDINGS_BUCKET", "opsybots-agent-findings")
    monkeypatch.delenv("SLACK_SECRET_ARN", raising=False)
    monkeypatch.delenv("SCAN_ROLE_ARN", raising=False)

    class _Sess:
        def client(self, *a, **k):
            class _STS:
                def get_caller_identity(self):
                    return {"Account": "123456789012"}

            return _STS()

    monkeypatch.setattr(lambda_handler, "build_session", lambda *a, **k: _Sess())
    monkeypatch.setattr(lambda_handler.runner, "run_region", lambda *a, **k: (_fake_run(), []))
    monkeypatch.setattr(lambda_handler.s3_writer, "write_run", lambda *a, **k: "s3://b/k.json")

    out = lambda_handler.handler({"region": "us-east-1"}, None)
    assert out["status"] == "success"
    assert out["s3_uri"] == "s3://b/k.json"
    assert out["run_id"] == "01TEST"
