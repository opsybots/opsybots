# SPDX-License-Identifier: Apache-2.0
import boto3

from opsybots_agents.session import build_session


def test_ambient_session_has_no_assume_call():
    # No role -> plain ambient session (today's behavior), no STS interaction.
    s = build_session("us-east-1")
    assert isinstance(s, boto3.Session)
    assert s.region_name == "us-east-1"


class _FakeSTS:
    def __init__(self):
        self.calls: list[dict] = []

    def assume_role(self, **kwargs):
        self.calls.append(kwargs)
        return {
            "Credentials": {
                "AccessKeyId": "AKIAFAKE",
                "SecretAccessKey": "fake-secret",
                "SessionToken": "fake-token",
            }
        }


def test_assume_role_passes_external_id_and_uses_temp_credentials():
    fake = _FakeSTS()
    s = build_session(
        "us-west-2",
        assume_role_arn="arn:aws:iam::222233334444:role/scan",
        external_id="tenant-xyz",
        sts=fake,
    )
    assert s.region_name == "us-west-2"
    assert fake.calls == [
        {
            "RoleArn": "arn:aws:iam::222233334444:role/scan",
            "RoleSessionName": "opsybots-agent",
            "ExternalId": "tenant-xyz",
        }
    ]
    creds = s.get_credentials()
    assert creds.access_key == "AKIAFAKE"
    assert creds.token == "fake-token"


def test_assume_role_without_external_id_omits_it():
    fake = _FakeSTS()
    build_session("us-east-1", assume_role_arn="arn:aws:iam::1:role/r", sts=fake)
    assert "ExternalId" not in fake.calls[0]
