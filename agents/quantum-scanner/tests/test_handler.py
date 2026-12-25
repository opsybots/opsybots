# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timezone

from opsybots_agents.schema import (
    AgentRun,
    CheckResult,
    RunMetrics,
    RunSummary,
    Scope,
    SeverityCounts,
)

from quantum_scanner import lambda_handler
from quantum_scanner.runner import RegionResult


def _fake_run(checks=None):
    now = datetime.now(timezone.utc)
    return AgentRun(
        checks=checks,
        agent_id="quantum-scanner",
        agent_version="0.1.0",
        run_id="01TEST",
        run_started_at=now,
        run_completed_at=now,
        run_status="success",
        scope=Scope(aws_account_id="111122223333", aws_region="us-east-1", environment="prod"),
        summary=RunSummary(
            findings_count=0,
            severity_counts=SeverityCounts(),
            headline="No post-quantum findings in us-east-1",
        ),
        metrics=RunMetrics(
            tokens_input=0, tokens_output=0, model_cost_usd=0.0, duration_seconds=0.1
        ),
        findings=[],
    )


class _Sess:
    def client(self, *a, **k):
        class _STS:
            def get_caller_identity(self):
                return {"Account": "111122223333"}

        return _STS()


def _wire(monkeypatch, order, checks=None):
    monkeypatch.setattr(lambda_handler, "build_session", lambda *a, **k: _Sess())
    monkeypatch.setattr(
        lambda_handler.runner,
        "run_region",
        lambda *a, **k: RegionResult(run=_fake_run(checks), inventory=[], results=[]),
    )

    def write_run(run, bucket, kms_key_id=None):
        order.append(("run", bucket))
        return "s3://b/k.json"

    def write_inventory(**kw):
        order.append(("inventory", kw))
        return "_inventory/quantum-scanner/account_id=111122223333/region=us-east-1/latest.json"

    monkeypatch.setattr(lambda_handler.s3_writer, "write_run", write_run)
    monkeypatch.setattr(lambda_handler, "write_inventory", write_inventory)
    monkeypatch.setattr(lambda_handler.boto3, "client", lambda name, **k: ("client", name))


def test_handler_writes_run_then_inventory(monkeypatch):
    monkeypatch.setenv("FINDINGS_BUCKET", "hub-agent-findings")
    monkeypatch.setenv("FINDINGS_KMS_KEY_ID", "key-1")
    monkeypatch.delenv("SCAN_ROLE_ARN", raising=False)
    order: list = []
    _wire(monkeypatch, order)

    out = lambda_handler.handler({"region": "us-east-1"}, None)

    assert [o[0] for o in order] == ["run", "inventory"]
    kw = order[1][1]
    assert kw["bucket"] == "hub-agent-findings"
    assert kw["account_id"] == "111122223333" and kw["region"] == "us-east-1"
    assert kw["kms_key_id"] == "key-1"
    assert kw["s3"] == ("client", "s3")
    assert kw["payload"]["run_id"] == "01TEST" and kw["payload"]["items"] == []
    assert kw["payload"]["incomplete_checks"] == []
    assert out["status"] == "success" and out["s3_uri"] == "s3://b/k.json"
    assert out["inventory_key"].endswith("region=us-east-1/latest.json")


def test_the_inventory_names_the_run_s_errored_checks(monkeypatch):
    monkeypatch.setenv("FINDINGS_BUCKET", "hub-agent-findings")
    monkeypatch.delenv("SCAN_ROLE_ARN", raising=False)
    order: list = []
    checks = [
        CheckResult(name="vpn_key_exchange", status="pass"),
        CheckResult(name="kms_encryption_keys", status="error", error_kind="AccessDenied"),
    ]
    _wire(monkeypatch, order, checks)

    lambda_handler.handler({"region": "us-east-1"}, None)

    payload = order[1][1]["payload"]
    assert payload["incomplete_checks"] == [
        {"check": "kms_encryption_keys", "kind": "AccessDenied"}
    ]


def test_without_a_bucket_no_inventory_is_written(monkeypatch):
    monkeypatch.setenv("FINDINGS_BUCKET", "")
    monkeypatch.delenv("SCAN_ROLE_ARN", raising=False)
    order: list = []
    _wire(monkeypatch, order)

    out = lambda_handler.handler({"region": "us-east-1"}, None)

    assert [o[0] for o in order] == ["run"]
    assert out["inventory_key"] is None


def test_an_inventory_write_error_propagates_after_the_run_is_written(monkeypatch):
    monkeypatch.setenv("FINDINGS_BUCKET", "hub-agent-findings")
    order: list = []
    _wire(monkeypatch, order)

    def boom(**kw):
        raise RuntimeError("s3 down")

    monkeypatch.setattr(lambda_handler, "write_inventory", boom)

    try:
        lambda_handler.handler({"region": "us-east-1"}, None)
    except RuntimeError as e:
        assert "s3 down" in str(e)
    else:
        raise AssertionError("expected the write error to propagate")
    assert [o[0] for o in order] == ["run"]
