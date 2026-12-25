# SPDX-License-Identifier: Apache-2.0
"""Where inference runs, on what model, and what that costs.

Single source of truth for the fleet. Before this module each agent carried its own copy of the
model id, the Bedrock region and the per-token prices, so a model change was an 18-file edit and
a tier change silently corrupted every cost figure the dashboard showed.

GEOGRAPHIC PROFILES, never global. In-region invocation is not an option: on bedrock-runtime,
claude-sonnet-4-6 supports it in eu-west-2 alone and claude-haiku-4-5 in no region at all
(verified against the AWS model cards, 2026-08-30). A geo profile keeps a request inside one
geography: `eu.` stays in the EU, `au.` in Australia, `jp.` in Japan. `global.` is deliberately
never produced, because it routes worldwide and would break the residency claim.

ca-central-1 is deliberately absent from REGION_TO_GEO. Its only geo profile is `us.`, which
routes to the United States, so a Canadian install must fail loudly here rather than quietly
break the promise the product makes about where its data goes.
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

BALANCED = "balanced"
ECONOMY = "economy"
DEFAULT_TIER = BALANCED


class UnknownTierError(ValueError):
    """MODEL_TIER named a tier that does not exist.

    Raised rather than defaulted: falling back would run and bill a customer for a model they
    did not choose. The caller sits inside the runner's LLM try/except, so this surfaces as a
    recorded fallback on the run, never as a crashed run.
    """


class UnsupportedRegionError(ValueError):
    """No honest geo profile exists for this region.

    Never soften this into a `global.` fallback. Routing worldwide by default is precisely the
    failure this module exists to prevent.
    """


@dataclass(frozen=True)
class InferenceConfig:
    tier: str
    geo: str
    model_id: str
    region: str
    input_price_per_mtok: float
    output_price_per_mtok: float


# Bedrock on-demand pricing, USD per 1M tokens.
# Source: AWS Bedrock pricing page, us-east-1 on-demand. Captured 2026-08-30.
# Re-verify both numbers when adding a tier; a stale price here is invisible in testing and
# shows up only as a wrong dollar figure in front of a customer.
# ECONOMY IS NOT OFFERED. Measured against the golden set on 2026-08-30, 47 cases at 3 runs per
# tier in one region: balanced held 47/47 in band with zero instability; economy held 46/47 with
# two unstable cases, and graded `sun-rds-pending-db-upgrade` as critical against an intended
# band of low..medium while its own narrative called the change "not urgent". Severity assignment
# is the product, so the tier is not exposed: there is no CloudFormation Parameter for it and the
# Terraform variable validates to "balanced" alone.
#
# It stays in this table on purpose. `MODEL_TIER=economy make golden` is how a FUTURE cheap model
# gets evaluated, and deleting the entry would delete the way to run that experiment. The IAM
# grants still name both models, so switching the fleet between them needs no stack change. It
# does need one thing per account: the first Haiku call completes that model's AWS Marketplace
# subscription, which needs aws-marketplace permissions no agent role holds, so an administrator
# has to send it one prompt first, as with Sonnet (DEPLOY.md, Prerequisites).
# The Haiku price below is UNVERIFIED and does not matter while the tier is unoffered; verify it
# before ever changing that.
_TIERS: dict[str, tuple[str, float, float]] = {
    BALANCED: ("anthropic.claude-sonnet-4-6", 3.0, 15.0),
    ECONOMY: ("anthropic.claude-haiku-4-5-20251001-v1:0", 1.0, 5.0),
}

# Source region -> geography. From the AWS model cards' geo inference tables.
# ca-central-1 and ca-west-1 are INTENTIONALLY OMITTED: their geo is `us`, which routes out of
# Canada. Adding them would ship a region whose residency claim is false.
REGION_TO_GEO: dict[str, str] = {
    "us-east-1": "us",
    "us-east-2": "us",
    "us-west-1": "us",
    "us-west-2": "us",
    "eu-west-1": "eu",
    "eu-west-2": "eu",
    "eu-west-3": "eu",
    "eu-central-1": "eu",
    "eu-central-2": "eu",
    "eu-north-1": "eu",
    "eu-south-1": "eu",
    "eu-south-2": "eu",
    "ap-southeast-2": "au",
    "ap-southeast-4": "au",
    "ap-southeast-6": "au",
    "ap-northeast-1": "jp",
    "ap-northeast-3": "jp",
}

# Where a geo profile may actually route. Drives the IAM foundation-model grants, so this is the
# documented blast radius of a request, not a convenience list.
GEO_DESTINATIONS: dict[str, tuple[str, ...]] = {
    "us": ("us-east-1", "us-east-2", "us-west-2"),
    "eu": ("eu-central-1", "eu-north-1", "eu-south-1", "eu-south-2", "eu-west-1", "eu-west-3"),
    "au": ("ap-southeast-2", "ap-southeast-4"),
    "jp": ("ap-northeast-1", "ap-northeast-3"),
}


def resolve(env: Mapping[str, str] | None = None) -> InferenceConfig:
    e = os.environ if env is None else env
    tier = (e.get("MODEL_TIER") or DEFAULT_TIER).strip().lower()
    if tier not in _TIERS:
        raise UnknownTierError(
            f"MODEL_TIER={tier!r} is not a known tier; expected one of {sorted(_TIERS)}"
        )
    region = e.get("AWS_REGION") or e.get("AWS_DEFAULT_REGION")
    if not region:
        raise ValueError(
            "AWS_REGION is unset; inference has no region to run in. "
            "Lambda sets it automatically; for a local run, export AWS_REGION=<region>."
        )
    geo = REGION_TO_GEO.get(region)
    if geo is None:
        raise UnsupportedRegionError(
            f"{region} has no geo profile whose boundary this product is willing to claim "
            f"(supported: {sorted(REGION_TO_GEO)})"
        )
    base_model_id, price_in, price_out = _TIERS[tier]
    return InferenceConfig(
        tier=tier,
        geo=geo,
        model_id=f"{geo}.{base_model_id}",
        region=region,
        input_price_per_mtok=price_in,
        output_price_per_mtok=price_out,
    )


def env_region(env: Mapping[str, str] | None = None) -> str:
    """Where inference runs, read straight from the environment and NEVER raising.

    `resolve()` is the real answer, but it raises, and the caller that needs this most is the
    handler for what `resolve()` just raised. It also answers for a region `resolve()` refuses
    (ca-central-1), because the customer still deserves to be told where the call was attempted.

    This exists because the Region an access-denied error names has to be the one Bedrock was
    called from. AWS's account-verification gate clears per Region, and the inference Region
    decides which geography's destination Regions an SCP or IAM policy has to allow, so an error
    that names a scan region sends the customer to check the wrong place. A scan region is
    frequently not the inference region: a multi-region agent scans several, and the
    account-global agents scan `us-east-1` wherever they are deployed. (Model access itself is no
    longer per Region: since October 2025 Bedrock enables serverless models by default, and
    Anthropic's use-case form is once per account.)
    """
    e = os.environ if env is None else env
    return e.get("AWS_REGION") or e.get("AWS_DEFAULT_REGION") or "this agent's Region"


def cost_usd(cfg: InferenceConfig, input_tokens: int, output_tokens: int) -> float:
    return (
        input_tokens / 1_000_000 * cfg.input_price_per_mtok
        + output_tokens / 1_000_000 * cfg.output_price_per_mtok
    )
