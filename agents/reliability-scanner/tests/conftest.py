# SPDX-License-Identifier: Apache-2.0
import os

import pytest


@pytest.fixture(autouse=True)
def _inference_env(monkeypatch):
    # The golden set (OPSYBOTS_GOLDEN=1) is an opt-in run against real Bedrock whose entire
    # purpose is comparing the tier and region an operator chooses, so it must see the real
    # environment. Without this escape hatch the delenv below silently swallowed
    # `MODEL_TIER=economy make golden`, which then measured the BALANCED tier and would have
    # reported a false pass on the gate that decides whether the economy tier ships at all.
    if os.environ.get("OPSYBOTS_GOLDEN") == "1":
        return
    # Otherwise pinned, NOT `os.environ.get("AWS_REGION", ...)`. Honouring the developer's ambient
    # region defeats the fixture: test_inference_wiring.py asserts the `eu.` profile, so an
    # exported AWS_REGION=us-east-1 failed the suite and AWS_REGION=ap-south-1 raised
    # UnsupportedRegionError.
    monkeypatch.setenv("AWS_REGION", "eu-west-1")
    monkeypatch.delenv("MODEL_TIER", raising=False)
