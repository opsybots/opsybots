# SPDX-License-Identifier: Apache-2.0
import pytest
from opsybots_agents.refusals import capture_refusals

from quantum_scanner.scanners.kms import scan_kms_encryption_keys, scan_kms_signing_keys
from tests.fakes import FakeClient, access_denied

ARN = "arn:aws:kms:us-east-1:111122223333:key/"


def _key(spec, usage, state="Enabled", manager="CUSTOMER", kid="k1"):
    return {
        "KeyId": kid,
        "Arn": ARN + kid,
        "KeySpec": spec,
        "KeyUsage": usage,
        "KeyState": state,
        "KeyManager": manager,
        "Enabled": state == "Enabled",
    }


def _kms(keys):
    return FakeClient(
        {
            "list_keys": [{"Keys": [{"KeyId": k["KeyId"]} for k in keys]}],
            "describe_key": lambda KeyId: {
                "KeyMetadata": next(k for k in keys if k["KeyId"] == KeyId)
            },
        }
    )


@pytest.mark.parametrize("spec", ["RSA_2048", "ECC_NIST_P256", "ECC_SECG_P256K1", "SM2"])
@pytest.mark.parametrize("usage", ["ENCRYPT_DECRYPT", "KEY_AGREEMENT"])
def test_enabled_classical_encryption_key_is_a_gap(spec, usage):
    inv = []
    out = scan_kms_encryption_keys("us-east-1", _kms([_key(spec, usage)]), inv)
    assert [f.finding_id for f in out] == ["qr-kms-classical-encryption-us-east-1"]
    assert out[0].severity == "high"
    assert out[0].resource.type == "aws:kms:key"
    assert out[0].title.startswith("1 ")
    assert [i.status for i in inv] == ["gap"]


def test_classical_signing_key_is_a_signature_finding():
    inv = []
    out = scan_kms_signing_keys("us-east-1", _kms([_key("RSA_2048", "SIGN_VERIFY")]), inv)
    assert [f.finding_id for f in out] == ["qr-kms-classical-signing-us-east-1"]
    assert out[0].severity == "low"
    assert [i.status for i in inv] == ["signature"]


@pytest.mark.parametrize("spec", ["ML_DSA_65", "ML_KEM_768"])
def test_ml_keys_are_ready(spec):
    usage = "SIGN_VERIFY" if spec.startswith("ML_DSA") else "KEY_ENCAPSULATION"
    inv = []
    kms = _kms([_key(spec, usage)])
    assert scan_kms_encryption_keys("us-east-1", kms, inv) == []
    assert scan_kms_signing_keys("us-east-1", kms, inv) == []
    assert [i.status for i in inv] == ["ready"]


@pytest.mark.parametrize(
    "key",
    [
        _key("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"),
        _key("HMAC_256", "GENERATE_VERIFY_MAC"),
        _key("RSA_2048", "ENCRYPT_DECRYPT", state="Disabled"),
        _key("RSA_2048", "SIGN_VERIFY", state="PendingDeletion"),
    ],
)
def test_symmetric_hmac_and_not_enabled_are_inventory(key):
    inv = []
    kms = _kms([key])
    assert scan_kms_encryption_keys("us-east-1", kms, inv) == []
    assert scan_kms_signing_keys("us-east-1", kms, []) == []
    assert [i.status for i in inv] == ["inventory"]


@pytest.mark.parametrize(
    "key,note",
    [
        (_key("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), "Symmetric key."),
        (_key("HMAC_256", "GENERATE_VERIFY_MAC"), "HMAC key."),
        (_key("RSA_2048", "ENCRYPT_DECRYPT", state="Disabled"), "Not enabled."),
        (_key("FUTURE_KEM_1", "ENCRYPT_DECRYPT"), "Key spec not classified."),
    ],
)
def test_encryption_inventory_note_names_what_the_key_is(key, note):
    inv = []
    scan_kms_encryption_keys("us-east-1", _kms([key]), inv)
    assert [(i.status, i.note) for i in inv] == [("inventory", note)]


def test_enabled_signing_key_with_an_unknown_spec_is_inventory_not_silence():
    inv = []
    kms = _kms([_key("FUTURE_DSA_1", "SIGN_VERIFY")])
    assert scan_kms_signing_keys("us-east-1", kms, inv) == []
    assert [(i.check, i.status, i.value, i.note) for i in inv] == [
        ("kms_signing_keys", "inventory", "FUTURE_DSA_1", "Key spec not classified.")
    ]


def test_aws_managed_keys_are_skipped():
    inv = []
    assert (
        scan_kms_encryption_keys(
            "us-east-1", _kms([_key("RSA_2048", "ENCRYPT_DECRYPT", manager="AWS")]), inv
        )
        == []
    )
    assert inv == []


def test_each_kms_check_records_only_its_own_keys():
    kms = _kms(
        [
            _key("RSA_2048", "ENCRYPT_DECRYPT", kid="a"),
            _key("ECC_NIST_P256", "SIGN_VERIFY", kid="b"),
        ]
    )
    a, b = [], []
    scan_kms_encryption_keys("us-east-1", kms, a)
    scan_kms_signing_keys("us-east-1", kms, b)
    assert [i.status for i in a] == ["gap"] and [i.status for i in b] == ["signature"]


def test_count_is_in_the_title():
    keys = [_key("RSA_2048", "ENCRYPT_DECRYPT", kid=f"k{i}") for i in range(3)]
    (f,) = scan_kms_encryption_keys("us-east-1", _kms(keys), [])
    assert f.title.startswith("3 ")


def test_refused_list_keys_is_recorded():
    kms = FakeClient({"list_keys": access_denied("ListKeys")})
    with capture_refusals() as rec:
        assert scan_kms_encryption_keys("us-east-1", kms, []) == []
    assert rec == {"kms:ListKeys": 1}


def test_refused_describe_key_skips_only_that_key():
    keys = [
        _key("RSA_2048", "ENCRYPT_DECRYPT", kid="a"),
        _key("RSA_2048", "ENCRYPT_DECRYPT", kid="b"),
    ]

    def describe(KeyId):
        if KeyId == "a":
            return access_denied("DescribeKey")
        return {"KeyMetadata": keys[1]}

    kms = FakeClient(
        {"list_keys": [{"Keys": [{"KeyId": "a"}, {"KeyId": "b"}]}], "describe_key": describe}
    )
    with capture_refusals() as rec:
        (f,) = scan_kms_encryption_keys("us-east-1", kms, [])
    assert f.resource.ids == [ARN + "b"]
    assert rec == {"kms:DescribeKey": 1}
