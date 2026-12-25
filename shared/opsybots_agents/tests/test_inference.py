# SPDX-License-Identifier: Apache-2.0
import pytest

from opsybots_agents import inference


def test_eu_region_gets_an_eu_profile():
    cfg = inference.resolve({"AWS_REGION": "eu-west-1"})
    assert cfg.tier == "balanced"
    assert cfg.geo == "eu"
    assert cfg.model_id == "eu.anthropic.claude-sonnet-4-6"
    assert cfg.region == "eu-west-1"


def test_each_geo_composes_its_own_profile_id():
    cases = {
        "us-east-1": "us.anthropic.claude-sonnet-4-6",
        "eu-central-1": "eu.anthropic.claude-sonnet-4-6",
        "ap-southeast-2": "au.anthropic.claude-sonnet-4-6",
        "ap-northeast-1": "jp.anthropic.claude-sonnet-4-6",
    }
    for region, expected in cases.items():
        assert inference.resolve({"AWS_REGION": region}).model_id == expected


def test_global_profile_is_never_produced():
    """global. routes worldwide and would break the residency claim the product makes."""
    for region in inference.REGION_TO_GEO:
        for tier in ("balanced", "economy"):
            cfg = inference.resolve({"AWS_REGION": region, "MODEL_TIER": tier})
            assert not cfg.model_id.startswith("global.")
            assert cfg.model_id.startswith(("us.", "eu.", "au.", "jp."))


def test_canada_is_refused_rather_than_routed_to_the_us():
    """ca-central-1's only geo profile is us., which leaves the country. Fail loudly."""
    with pytest.raises(inference.UnsupportedRegionError):
        inference.resolve({"AWS_REGION": "ca-central-1"})


def test_an_unlisted_region_raises_and_never_falls_back_to_global():
    with pytest.raises(inference.UnsupportedRegionError):
        inference.resolve({"AWS_REGION": "sa-east-1"})


def test_economy_tier_selects_haiku_with_the_same_geo():
    cfg = inference.resolve({"AWS_REGION": "eu-west-1", "MODEL_TIER": "economy"})
    assert cfg.model_id == "eu.anthropic.claude-haiku-4-5-20251001-v1:0"


def test_tier_is_case_and_whitespace_insensitive():
    cfg = inference.resolve({"AWS_REGION": "us-east-1", "MODEL_TIER": "  ECONOMY "})
    assert cfg.tier == "economy"


def test_unknown_tier_raises_rather_than_falling_back():
    with pytest.raises(inference.UnknownTierError):
        inference.resolve({"AWS_REGION": "us-east-1", "MODEL_TIER": "cheapest"})


def test_missing_region_raises():
    with pytest.raises(ValueError):
        inference.resolve({})


def test_cost_matches_the_tier_that_actually_ran():
    balanced = inference.resolve({"AWS_REGION": "us-east-1"})
    economy = inference.resolve({"AWS_REGION": "us-east-1", "MODEL_TIER": "economy"})
    assert inference.cost_usd(balanced, 1_000_000, 1_000_000) == pytest.approx(18.0)
    assert inference.cost_usd(economy, 1_000_000, 1_000_000) == pytest.approx(6.0)
    assert inference.cost_usd(balanced, 0, 0) == 0.0


def test_every_geo_has_destinations_and_every_region_maps_to_a_known_geo():
    for region, geo in inference.REGION_TO_GEO.items():
        assert geo in inference.GEO_DESTINATIONS, f"{region} maps to unknown geo {geo}"
    for geo, dests in inference.GEO_DESTINATIONS.items():
        assert dests, f"{geo} has no destination regions"


def test_env_region_names_where_inference_runs_without_raising():
    # The one caller that needs this most is the handler for what resolve() just raised, so it
    # must answer for a region resolve() refuses rather than raising a second time.
    assert inference.env_region({"AWS_REGION": "eu-west-1"}) == "eu-west-1"
    assert inference.env_region({"AWS_DEFAULT_REGION": "ap-northeast-1"}) == "ap-northeast-1"
    assert inference.env_region({"AWS_REGION": "ca-central-1"}) == "ca-central-1"


def test_env_region_falls_back_to_a_phrase_rather_than_a_wrong_region():
    # Naming the wrong Region sends a customer to check the verification gate, or an SCP's Region
    # list, somewhere Bedrock was never called. Saying nothing specific is better.
    assert inference.env_region({}) == "this agent's Region"
