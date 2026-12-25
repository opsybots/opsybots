# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.schema import CheckResult

from quantum_scanner.inventory import InventoryItem, snapshot_key, to_payload, write_inventory
from tests.fakes import FakeClient


def _item(**kw):
    base = dict(
        check="c",
        surface="alb",
        region="us-east-1",
        resource_id="r",
        setting="SslPolicy",
        value="p",
        status="ready",
        exposure="public",
        note="n",
    )
    return InventoryItem(**{**base, **kw})


def test_snapshot_key_is_per_region():
    assert snapshot_key("111122223333", "us-east-1") == (
        "_inventory/quantum-scanner/account_id=111122223333/region=us-east-1/latest.json"
    )


def test_payload_counts_statuses_and_keeps_every_item():
    items = [_item(status="ready"), _item(status="gap"), _item(status="gap")]
    p = to_payload(
        account_id="111122223333",
        region="us-east-1",
        run_id="01J",
        generated_at="2026-12-01T00:00:00Z",
        items=items,
        checks=[],
    )
    assert p["counts"] == {"ready": 1, "gap": 2}
    assert len(p["items"]) == 3 and p["agent_id"] == "quantum-scanner"


def _payload(checks):
    return to_payload(
        account_id="111122223333",
        region="us-east-1",
        run_id="01J",
        generated_at="2026-12-01T00:00:00Z",
        items=[],
        checks=checks,
    )


def test_an_all_pass_run_writes_no_incomplete_checks():
    checks = [CheckResult(name="vpn_key_exchange", status="pass")]
    assert _payload(checks)["incomplete_checks"] == []


def test_errored_checks_are_listed_so_not_read_differs_from_not_there():
    checks = [
        CheckResult(name="vpn_key_exchange", status="pass"),
        CheckResult(name="kms_encryption_keys", status="error", error_kind="AccessDenied"),
        CheckResult(name="elb_listener_key_exchange", status="fail", findings_count=1),
        CheckResult(name="transfer_key_exchange", status="error", error_kind="RuntimeError"),
    ]
    assert _payload(checks)["incomplete_checks"] == [
        {"check": "kms_encryption_keys", "kind": "AccessDenied"},
        {"check": "transfer_key_exchange", "kind": "RuntimeError"},
    ]


def test_write_inventory_encrypts_with_the_findings_key():
    s3 = FakeClient({"put_object": {}})
    key = write_inventory(
        bucket="b",
        account_id="111122223333",
        region="us-east-1",
        payload={"items": []},
        s3=s3,
        kms_key_id="arn:aws:kms:us-east-1:111122223333:key/k",
    )
    ((name, kw),) = s3.calls
    assert name == "put_object"
    assert kw["ServerSideEncryption"] == "aws:kms" and kw["SSEKMSKeyId"].endswith("key/k")
    assert kw["Key"] == key
    assert kw["ContentType"] == "application/json"


def test_write_inventory_without_a_key_does_not_set_encryption():
    s3 = FakeClient({"put_object": {}})
    write_inventory(
        bucket="b", account_id="111122223333", region="r", payload={}, s3=s3, kms_key_id=None
    )
    assert "ServerSideEncryption" not in s3.calls[0][1]
