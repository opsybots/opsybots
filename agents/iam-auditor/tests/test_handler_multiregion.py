# SPDX-License-Identifier: Apache-2.0
from iam_auditor import lambda_handler


def test_handler_multiregion_runs_once(monkeypatch):
    monkeypatch.setenv("REGIONS", "us-east-1,us-west-2")
    calls = []
    monkeypatch.setattr(
        lambda_handler,
        "handler",
        lambda event, context: calls.append(event) or {"status": "success"},
    )
    out = lambda_handler.handler_multiregion({"environment": "prod"}, None)
    assert calls == [{"environment": "prod"}]
    assert len(out["runs"]) == 1
    assert out["regions"] == ["global"]
