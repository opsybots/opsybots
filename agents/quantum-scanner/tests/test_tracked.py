# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.scanners.tracked import (
    scan_cloudfront_key_exchange,
    scan_iot_domain_key_exchange,
    scan_signing_profiles,
)
from tests.fakes import FakeClient, access_denied

DIST = "arn:aws:cloudfront::111122223333:distribution/E1"


def _dist(origins):
    return {
        "Id": "E1",
        "ARN": DIST,
        "DomainName": "d.cloudfront.net",
        "Origins": {"Quantity": len(origins), "Items": origins},
    }


def _cf(dists):
    return FakeClient({"list_distributions": [{"DistributionList": {"Items": dists}}]})


def test_cloudfront_distribution_is_ready_and_custom_origin_is_blocked():
    inv = []
    cf = _cf(
        [
            _dist(
                [
                    {"Id": "s3", "DomainName": "b.s3.amazonaws.com", "S3OriginConfig": {}},
                    {"Id": "web", "DomainName": "o.example.com", "CustomOriginConfig": {}},
                ]
            )
        ]
    )
    assert scan_cloudfront_key_exchange(cf, inv) == []
    assert [(i.surface, i.status, i.region) for i in inv] == [
        ("cloudfront-distribution", "ready", "global"),
        ("cloudfront-origin", "blocked", "global"),
    ]
    assert inv[0].resource_id == DIST
    assert inv[1].resource_id == f"{DIST}#origin/web"
    assert "viewer connections" in inv[0].note
    assert "CloudFront to origin is classical" in inv[1].note


def test_cloudfront_empty_page_without_items():
    cf = FakeClient({"list_distributions": [{"DistributionList": {}}]})
    assert scan_cloudfront_key_exchange(cf, []) == []


def test_signer_profile_is_blocked():
    inv = []
    signer = FakeClient(
        {
            "list_signing_profiles": [
                {
                    "profiles": [
                        {
                            "profileName": "p",
                            "arn": "arn:signer:p",
                            "platformId": "AWSLambda-SHA384-ECDSA",
                        }
                    ]
                }
            ]
        }
    )
    assert scan_signing_profiles("us-east-1", signer, inv) == []
    assert [(i.surface, i.status, i.setting, i.value) for i in inv] == [
        ("signer-profile", "blocked", "platformId", "AWSLambda-SHA384-ECDSA")
    ]
    assert "AWS Signer offers ECDSA only" in inv[0].note


def test_iot_domain_configuration_is_blocked():
    inv = []
    iot = FakeClient(
        {
            "list_domain_configurations": [
                {"domainConfigurations": [{"domainConfigurationArn": "arn:iot:d"}]}
            ]
        }
    )
    assert scan_iot_domain_key_exchange("us-east-1", iot, inv) == []
    assert [(i.surface, i.status) for i in inv] == [("iot-domain-configuration", "blocked")]
    assert "no post-quantum policy" in inv[0].note


@pytest.mark.parametrize(
    "call,name,action",
    [
        (
            lambda c: scan_cloudfront_key_exchange(c, []),
            "list_distributions",
            "cloudfront:ListDistributions",
        ),
        (
            lambda c: scan_signing_profiles("us-east-1", c, []),
            "list_signing_profiles",
            "signer:ListSigningProfiles",
        ),
        (
            lambda c: scan_iot_domain_key_exchange("us-east-1", c, []),
            "list_domain_configurations",
            "iot:ListDomainConfigurations",
        ),
    ],
)
def test_refusals_are_recorded_and_other_errors_propagate(call, name, action):
    with capture_refusals() as rec:
        assert call(FakeClient({name: access_denied("X")})) == []
    assert rec == {action: 1}
    err = ClientError({"Error": {"Code": "Throttling", "Message": "x"}}, "X")
    with pytest.raises(ClientError):
        call(FakeClient({name: err}))
