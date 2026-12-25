# SPDX-License-Identifier: Apache-2.0
from security_scanner import lambda_handler


def test_handler_multiregion_fans_out(monkeypatch):
    monkeypatch.setenv("REGIONS", "us-east-1,us-west-2")
    calls = []
    monkeypatch.setattr(
        lambda_handler,
        "handler",
        lambda event, context: calls.append(event["region"]) or {"status": "success"},
    )
    out = lambda_handler.handler_multiregion({}, None)
    assert calls == ["us-east-1", "us-west-2"]
    assert len(out["runs"]) == 2
