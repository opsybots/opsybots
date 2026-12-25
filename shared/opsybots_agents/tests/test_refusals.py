# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from opsybots_agents.refusals import (
    NoScanRunning,
    capture_refusals,
    is_access_denied,
    record_refusal,
    refused_action,
    skip_if_refused,
)


def _err(code: str, msg: str = "m", op: str = "Op") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": msg}}, op)


def test_record_outside_a_scan_raises():
    with pytest.raises(NoScanRunning):
        record_refusal("s3:GetBucketVersioning")


def test_records_accumulate_per_action():
    with capture_refusals() as rec:
        record_refusal("s3:GetBucketVersioning")
        record_refusal("s3:GetBucketVersioning", 2)
        record_refusal("kms:GetKeyRotationStatus")
    assert rec == {"s3:GetBucketVersioning": 3, "kms:GetKeyRotationStatus": 1}


def test_a_count_below_one_is_refused():
    with capture_refusals() as rec:
        for bad in (0, -1):
            with pytest.raises(ValueError):
                record_refusal("s3:GetBucketVersioning", bad)
            with pytest.raises(ValueError):
                skip_if_refused(_err("AccessDenied"), "s3:GetBucketVersioning", bad)
    assert rec == {}


def test_consecutive_captures_are_isolated():
    with capture_refusals() as first:
        record_refusal("a:B")
    with capture_refusals() as second:
        pass
    assert first == {"a:B": 1} and second == {}


def test_capture_closes_even_when_the_body_raises():
    with pytest.raises(ValueError):
        with capture_refusals():
            raise ValueError("x")
    with pytest.raises(NoScanRunning):
        record_refusal("a:B")


def test_nested_capture_is_refused():
    with capture_refusals():
        with pytest.raises(RuntimeError):
            with capture_refusals():
                pass


def test_skip_if_refused_records_only_a_denial():
    with capture_refusals() as rec:
        assert skip_if_refused(_err("AccessDenied"), "s3:GetBucketVersioning") is True
        assert skip_if_refused(_err("ThrottlingException"), "s3:GetBucketVersioning") is False
    assert rec == {"s3:GetBucketVersioning": 1}


@pytest.mark.parametrize("code", ["AccessDenied", "AccessDeniedException", "UnauthorizedOperation"])
def test_is_access_denied_codes(code):
    assert is_access_denied(_err(code))


def test_is_access_denied_rejects_other_codes():
    assert not is_access_denied(_err("ThrottlingException"))


def test_refused_action_reads_only_the_action_token():
    msg = (
        "User: arn:aws:sts::123456789012:assumed-role/x/y is not authorized to perform: "
        "s3:ListAllMyBuckets on resource: arn:aws:s3:::* with an explicit deny in a service "
        "control policy"
    )
    assert refused_action(_err("AccessDenied", msg, "ListBuckets")) == "s3:ListAllMyBuckets"


def test_refused_action_falls_back_to_the_operation_name():
    assert refused_action(_err("AccessDenied", "Access Denied", "ListBuckets")) == "ListBuckets"


def test_refused_action_never_returns_a_message_fragment():
    msg = "is not authorized to perform: arn:aws:iam::123456789012:role/x"
    assert refused_action(_err("AccessDenied", msg, "GetRole")) == "GetRole"
