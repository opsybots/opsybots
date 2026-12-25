# SPDX-License-Identifier: Apache-2.0
"""The agents template's code signing (customer-edition install package spec 4.5, 4.12): every function
runs only code a trusted signing profile signed, and nothing is inline."""

import json
import re
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

TEMPLATE_PATH = "cloudformation/opsybots-onboarding.yaml"
TEMPLATE = load_cfn((REPO / TEMPLATE_PATH).read_text())
RESOURCES = TEMPLATE["Resources"]
FUNCTIONS = {k: v for k, v in RESOURCES.items() if v["Type"] == "AWS::Lambda::Function"}
PATTERN = TEMPLATE["Parameters"]["AdditionalSigningProfileArns"]["AllowedPattern"]
ARN = "arn:aws:signer:eu-west-1:111122223333:/signing-profiles/acme_signing/AbCdEf1234"


def test_the_template_is_listed_for_rendering():
    assert TEMPLATE_PATH in json.loads((REPO / "agents.manifest.json").read_text())["signedTemplates"]


def test_every_function_carries_the_code_signing_config_and_no_inline_code():
    assert len(FUNCTIONS) == 12
    for name, fn in FUNCTIONS.items():
        props = fn["Properties"]
        assert props["CodeSigningConfigArn"] == {"Fn::GetAtt": "CodeSigningConfig.CodeSigningConfigArn"}, name
        assert "ZipFile" not in props["Code"], name
        assert set(props["Code"]) == {"S3Bucket", "S3Key"}, name


def test_the_config_enforces_and_trusts_the_rendered_profile_first():
    csc = RESOURCES["CodeSigningConfig"]
    assert csc["Type"] == "AWS::Lambda::CodeSigningConfig"
    props = csc["Properties"]
    assert props["CodeSigningPolicies"] == {"UntrustedArtifactOnDeployment": "Enforce"}
    cond, with_extra, without = props["AllowedPublishers"]["SigningProfileVersionArns"]["Fn::If"]
    mapping = {"Fn::FindInMap": ["RegionToSigningProfile", {"Ref": "AWS::Region"}, "ProfileVersionArn"]}
    assert cond == "HasAdditionalSigningProfiles"
    assert without == [mapping]
    sep, joined = with_extra["Fn::Split"]
    assert sep == "," and joined == {"Fn::Join": [",", [mapping, {"Ref": "AdditionalSigningProfileArns"}]]}


@pytest.mark.parametrize("name,dir_", [("EmptyBucketFunction", "empty-bucket"), ("FirstRunKickoffFunction", "first-run")])
def test_the_two_former_inline_functions_load_their_signed_zips(name, dir_):
    props = FUNCTIONS[name]["Properties"]
    assert props["Handler"] == "index.handler" and props["Runtime"] == "python3.12"
    assert props["Code"]["S3Key"] == {"Fn::Sub": f"functions/${{ArtifactVersion}}/{dir_}.zip"}
    assert (REPO / "cloudformation" / "functions" / dir_ / "index.py").is_file()


@pytest.mark.parametrize("value", ["", ARN, f"{ARN},{ARN.replace('eu-west-1', 'us-east-1')}", ",".join([ARN] * 19)])
def test_the_parameter_accepts_empty_and_up_to_nineteen_version_arns(value):
    assert re.fullmatch(PATTERN, value)


@pytest.mark.parametrize("value", [
    "arn:aws:signer:eu-west-1:111122223333:/signing-profiles/acme_signing",  # a profile, not a version
    f"{ARN},",  # a trailing comma
    f"{ARN}, {ARN}",  # a space
    ",".join([ARN] * 20),  # one over the config's 20 with the template's own entry
    "arn:aws:iam::111122223333:role/x",
])
def test_the_parameter_refuses_anything_else(value):
    assert not re.fullmatch(PATTERN, value)


def test_the_parameter_never_names_the_literal_signer_prefix():
    # publish's render and check-agents Check 15g refuse a literal arn:aws:signer: outside the mapping.
    assert "arn:aws:signer:" not in PATTERN
    assert "arn:aws:signer:" not in TEMPLATE["Parameters"]["AdditionalSigningProfileArns"]["Description"]
