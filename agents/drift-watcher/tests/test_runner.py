# SPDX-License-Identifier: Apache-2.0
from drift_watcher.runner import run_region


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **_):
        return iter(self._pages)


class _FakeTagging:
    def __init__(self, arns):
        self._arns = arns

    def get_paginator(self, name):
        return _FakePaginator(
            [{"ResourceTagMappingList": [{"ResourceARN": a, "Tags": []} for a in self._arns]}]
        )


class _FakeS3:
    def __init__(self, get_error=None):
        self.store = {}
        self.get_error = get_error

    def get_object(self, Bucket, Key):
        from botocore.exceptions import ClientError

        if self.get_error:
            raise self.get_error
        if Key not in self.store:
            raise ClientError({"Error": {"Code": "NoSuchKey"}}, "GetObject")

        class _B:
            def __init__(s, d):
                s._d = d

            def read(s):
                return s._d

        return {"Body": _B(self.store[Key])}

    def put_object(self, **kwargs):
        self.store[kwargs["Key"]] = kwargs["Body"]


def test_baseline_then_diff():
    s3 = _FakeS3()
    # first run: baseline, no add/remove findings
    run1, errs1 = run_region(
        "123",
        "us-east-1",
        findings_bucket="b",
        tagging=_FakeTagging(["arn:aws:rds:us-east-1:1:db:d1"]),
        s3=s3,
    )
    assert run1.run_status == "success" and errs1 == []
    ids1 = [f.finding_id for f in run1.findings]
    assert ids1 == ["drift-baseline-us-east-1"]
    # second run: d1 gone, d2 appeared
    run2, _ = run_region(
        "123",
        "us-east-1",
        findings_bucket="b",
        tagging=_FakeTagging(["arn:aws:rds:us-east-1:1:db:d2"]),
        s3=s3,
    )
    ids2 = {f.finding_id for f in run2.findings}
    assert "drift-added-rds-db-us-east-1" in ids2
    assert "drift-removed-us-east-1" in ids2


def test_enumeration_error_is_partial_and_preserves_snapshot():
    s3 = _FakeS3()
    # seed a baseline
    run_region(
        "123",
        "us-east-1",
        findings_bucket="b",
        tagging=_FakeTagging(["arn:aws:rds:us-east-1:1:db:d1"]),
        s3=s3,
    )
    before = dict(s3.store)

    class _BoomTagging:
        def get_paginator(self, name):
            from botocore.exceptions import ClientError

            raise ClientError({"Error": {"Code": "AccessDenied"}}, "GetResources")

    run, errs = run_region("123", "us-east-1", findings_bucket="b", tagging=_BoomTagging(), s3=s3)
    assert run.run_status == "partial" and errs
    assert s3.store == before  # snapshot NOT overwritten


def test_read_snapshot_error_is_partial_and_preserves_snapshot():
    from botocore.exceptions import ClientError

    s3 = _FakeS3()
    # seed a baseline
    run_region(
        "123",
        "us-east-1",
        findings_bucket="b",
        tagging=_FakeTagging(["arn:aws:rds:us-east-1:1:db:d1"]),
        s3=s3,
    )
    before = dict(s3.store)

    # get_object still finds the key, but raises a non-not-found error -> read_snapshot re-raises.
    # put_object stays functional (unused here, since the run bails out before writing).
    s3.get_error = ClientError({"Error": {"Code": "AccessDenied"}}, "GetObject")

    # a different resource set than the baseline, to prove even a successful enumeration
    # doesn't save a read-error run from being partial / not overwriting the snapshot.
    run, errs = run_region(
        "123",
        "us-east-1",
        findings_bucket="b",
        tagging=_FakeTagging(["arn:aws:rds:us-east-1:1:db:d2"]),
        s3=s3,
    )
    assert run.run_status == "partial"
    assert any(e["stage"] == "read_snapshot" for e in errs)
    assert s3.store == before  # snapshot NOT overwritten
    assert "incomplete" in run.summary.headline


def test_drift_watcher_declares_an_empty_check_list():
    """[] means 'ran, has no plan'. None would mean 'predates the feature', which for a current
    run is simply false."""
    s3 = _FakeS3()
    run, _ = run_region(
        "000000000000", "us-east-1", findings_bucket="b", tagging=_FakeTagging([]), s3=s3
    )
    assert run.checks == []
    assert run.checks is not None


def test_handlers_import():
    from drift_watcher import lambda_handler, suppress

    assert callable(lambda_handler.handler)
    assert callable(lambda_handler.handler_multiregion)
    assert callable(suppress.main)
