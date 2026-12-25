# SPDX-License-Identifier: Apache-2.0
"""Tests for the invocation-payload validation shared by every agent handler (#464)."""

from __future__ import annotations

import logging

import pytest

from opsybots_agents.event_input import clean_environment, clean_region

# A CRLF payload is the whole point of #464: unvalidated, it forges a second log record in
# the customer's own log group, which a SIEM forwarding those logs would ingest as real.
CRLF_INJECTION = "us-east-1\r\n2026-09-01 ERROR forged-record account=000000000000"


class TestCleanRegion:
    def test_returns_a_valid_region_unchanged(self):
        assert clean_region("us-east-1") == "us-east-1"

    def test_accepts_multi_part_regions(self):
        # us-gov-west-1 and ap-southeast-4 have to survive, or the fix breaks real deployments.
        assert clean_region("us-gov-west-1") == "us-gov-west-1"
        assert clean_region("ap-southeast-4") == "ap-southeast-4"
        assert clean_region("il-central-1") == "il-central-1"

    def test_rejects_a_crlf_injection_payload(self):
        with pytest.raises(ValueError):
            clean_region(CRLF_INJECTION)

    @pytest.mark.parametrize(
        "bad",
        ["", "not-a-region", "us-east", "US-EAST-1", "us-east-1 ", "../../etc/passwd", None, 1],
    )
    def test_rejects_malformed_values(self, bad):
        with pytest.raises(ValueError):
            clean_region(bad)

    def test_error_message_does_not_echo_the_rejected_value(self):
        # Echoing it would re-open the same hole through the runtime's error output, which
        # CloudWatch records just as faithfully as a log call.
        with pytest.raises(ValueError) as exc:
            clean_region(CRLF_INJECTION)
        assert "forged-record" not in str(exc.value)
        assert "\n" not in str(exc.value)


class TestCleanEnvironment:
    def test_returns_a_valid_environment_unchanged(self):
        assert clean_environment("prod") == "prod"

    def test_accepts_the_punctuation_a_real_deployment_might_use(self):
        # Rejecting these would turn a cosmetic config oddity into a hard failure.
        assert clean_environment("prod-eu") == "prod-eu"
        assert clean_environment("staging_2") == "staging_2"
        assert clean_environment("prod.us") == "prod.us"

    def test_falls_back_to_the_default_on_a_crlf_payload(self):
        assert clean_environment("prod\r\nERROR forged") == "prod"

    def test_falls_back_without_mangling_into_a_frankenstein_value(self):
        # Stripping bad characters would yield "prodERRORforged", which is neither the
        # caller's value nor a truthful label. Falling back is the honest answer.
        assert clean_environment("prod\r\nERROR forged") == "prod"

    def test_honours_an_explicit_default(self):
        assert clean_environment("bad value", default="staging") == "staging"

    @pytest.mark.parametrize("bad", ["", " ", "-leading", None, 1, "x" * 65])
    def test_falls_back_on_malformed_values(self, bad):
        assert clean_environment(bad) == "prod"

    def test_does_not_leak_the_rejected_value_into_the_log(self, caplog):
        # The fallback warning is itself a logging call reached with attacker input in hand.
        with caplog.at_level(logging.WARNING):
            clean_environment("prod\r\nERROR forged-record")
        assert "forged-record" not in caplog.text
        assert caplog.text.count("\n") <= 1
