# SPDX-License-Identifier: Apache-2.0
from drift_watcher.inventory import (
    service_of,
    resource_type_of,
    name_of,
    is_denied,
    enumerate_resources,
)


def test_arn_parsing():
    assert service_of("arn:aws:rds:us-east-1:1:db:prod-db-2") == "rds"
    assert resource_type_of("arn:aws:rds:us-east-1:1:db:prod-db-2") == "rds:db"
    assert resource_type_of("arn:aws:ec2:us-east-1:1:instance/i-abc") == "ec2:instance"
    assert resource_type_of("arn:aws:s3:::my-bucket") == "s3"
    assert resource_type_of("arn:aws:iam::1:role/MyRole") == "iam:role"
    assert name_of("arn:aws:rds:us-east-1:1:db:prod-db-2") == "prod-db-2"
    assert name_of("arn:aws:ec2:us-east-1:1:instance/i-abc") == "i-abc"


def test_resource_type_of_degrades_on_malformed_arns():
    # tag:GetResources returns well-formed ARNs, but be defensive: short/odd ARNs must
    # degrade to a service (or empty) string, never raise, so a single weird ARN can't
    # crash a whole run's grouping.
    assert resource_type_of("") == ""
    assert resource_type_of("not-an-arn") == ""
    assert resource_type_of("arn:aws") == ""  # too few fields
    assert resource_type_of("arn:aws:") == ""  # empty service field
    assert resource_type_of("arn:aws:s3") == "s3"  # service, no resource part
    assert resource_type_of("arn:aws:ec2:us-east-1:1:") == "ec2"  # empty remainder
    assert resource_type_of("arn:aws:ec2:us-east-1:1") == "ec2"  # no remainder field
    # Whatever the shape, it always returns a str and never raises.
    for odd in ["", ":", "arn", "arn::::", "a:b:c:d:e:f:g", "arn:aws:sqs:::"]:
        assert isinstance(resource_type_of(odd), str)


def test_is_denied_autoscaling_tag_and_deny_types():
    assert (
        is_denied(
            "arn:aws:ec2:us-east-1:1:instance/i-1",
            [{"Key": "aws:autoscaling:groupName", "Value": "asg-1"}],
        )
        is True
    )
    assert (
        is_denied("arn:aws:ec2:us-east-1:1:instance/i-2", [{"Key": "Name", "Value": "web"}])
        is False
    )
    assert (
        is_denied("arn:aws:ec2:us-east-1:1:spot-instances-request/sir-1", []) is True
    )  # DENY_TYPES member


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **_):
        return iter(self._pages)


class _FakeTagging:
    def __init__(self, mappings):
        self._mappings = mappings

    def get_paginator(self, name):
        assert name == "get_resources"
        return _FakePaginator([{"ResourceTagMappingList": self._mappings}])


def test_enumerate_filters_denylist_and_global_outside_us_east_1():
    mappings = [
        {"ResourceARN": "arn:aws:rds:us-west-2:1:db:d1", "Tags": []},
        {
            "ResourceARN": "arn:aws:ec2:us-west-2:1:instance/i-asg",
            "Tags": [{"Key": "aws:autoscaling:groupName", "Value": "g"}],
        },  # denied
        {"ResourceARN": "arn:aws:iam::1:role/R", "Tags": []},  # global, dropped outside us-east-1
    ]
    got = enumerate_resources("us-west-2", _FakeTagging(mappings))
    assert set(got) == {"arn:aws:rds:us-west-2:1:db:d1"}


def test_enumerate_keeps_global_in_us_east_1():
    mappings = [
        {"ResourceARN": "arn:aws:iam::1:role/R", "Tags": []},
        {"ResourceARN": "arn:aws:s3:::b", "Tags": []},
    ]
    got = enumerate_resources("us-east-1", _FakeTagging(mappings))
    assert set(got) == {"arn:aws:iam::1:role/R", "arn:aws:s3:::b"}
