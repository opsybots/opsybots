# SPDX-License-Identifier: Apache-2.0
import json
import pytest
from botocore.exceptions import ClientError
from drift_watcher.snapshot import snapshot_key, read_snapshot, write_snapshot


def test_snapshot_key():
    assert snapshot_key("123", "us-east-1") == (
        "_inventory/drift-watcher/account_id=123/region=us-east-1/latest.json"
    )


class _FakeS3:
    def __init__(self, store=None, get_error=None):
        self.store = store or {}
        self.get_error = get_error
        self.put_calls = []

    def get_object(self, Bucket, Key):
        if self.get_error:
            raise self.get_error
        if Key not in self.store:
            raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")
        return {"Body": _Body(self.store[Key])}

    def put_object(self, **kwargs):
        self.put_calls.append(kwargs)
        self.store[kwargs["Key"]] = kwargs["Body"]


class _Body:
    def __init__(self, data):
        self._data = data

    def read(self):
        return self._data


def test_read_missing_snapshot_returns_none_baseline():
    assert read_snapshot("b", "123", "us-east-1", _FakeS3()) is None


def test_read_non_notfound_error_raises():
    err = ClientError({"Error": {"Code": "AccessDenied"}}, "GetObject")
    with pytest.raises(ClientError):
        read_snapshot("b", "123", "us-east-1", _FakeS3(get_error=err))


def test_corrupt_snapshot_raises_clear_error():
    # A garbled object is treated as a read error (runner -> partial, snapshot NOT overwritten),
    # never as a missing baseline, so drift history is never silently reset. The message is legible.
    key = snapshot_key("123", "us-east-1")
    s3 = _FakeS3(store={key: b"{not valid json"})
    with pytest.raises(ValueError, match="corrupt drift snapshot"):
        read_snapshot("b", "123", "us-east-1", s3)


def test_non_object_snapshot_payload_raises():
    key = snapshot_key("123", "us-east-1")
    s3 = _FakeS3(store={key: b"[1, 2, 3]"})  # valid JSON, wrong shape
    with pytest.raises(ValueError, match="expected a JSON object"):
        read_snapshot("b", "123", "us-east-1", s3)


def test_write_then_read_roundtrip():
    s3 = _FakeS3()
    write_snapshot("b", "123", "us-east-1", {"arn:a", "arn:b"}, "2026-07-02T00:00:00Z", s3)
    got = read_snapshot("b", "123", "us-east-1", s3)
    assert got.arns == {"arn:a", "arn:b"}
    # stored payload is sorted + enveloped
    key = snapshot_key("123", "us-east-1")
    payload = json.loads(s3.store[key])
    assert payload["resource_arns"] == ["arn:a", "arn:b"]
    assert payload["account_id"] == "123" and payload["region"] == "us-east-1"
