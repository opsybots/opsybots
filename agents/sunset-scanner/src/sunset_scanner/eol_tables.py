# SPDX-License-Identifier: Apache-2.0
"""Curated end-of-life / deprecation tables for the checks where AWS ships no per-resource
currency API. Refreshed on the agent release cadence. Every table carries a # Source: comment;
dates are verified against the cited AWS page at build time (the integrity test asserts shape,
not specific dates)."""

from __future__ import annotations

from datetime import date, datetime, timezone

# Source: https://docs.aws.amazon.com/lambda/latest/dg/lambda-runtimes.html
# Key = runtime identifier -> the date AWS deprecates it. At that date AWS stops patching the
# runtime and the Lambda CONSOLE stops creating or updating functions on it; blocking API
# creates and then API updates are LATER phases on dates AWS publishes per runtime. The old
# comment here said "Phase 1: blocks code updates", which is the later phase, not this date.
# Verified 2026-09-11.
LAMBDA_RUNTIME_DEPRECATION: dict[str, date] = {
    "python2.7": date(2021, 7, 15),
    "python3.6": date(2022, 7, 18),
    "python3.7": date(2023, 12, 4),
    "python3.8": date(2024, 10, 14),
    "python3.9": date(2025, 12, 15),
    "python3.10": date(2026, 10, 31),
    "nodejs10.x": date(2021, 7, 30),
    "nodejs12.x": date(2023, 3, 31),
    "nodejs14.x": date(2023, 12, 4),
    "nodejs16.x": date(2024, 6, 12),
    "nodejs18.x": date(2025, 9, 1),
    "nodejs20.x": date(2026, 4, 30),
    "ruby2.5": date(2021, 7, 30),
    "ruby2.7": date(2023, 12, 7),
    "ruby3.2": date(2026, 3, 31),
    "java8": date(2024, 1, 8),
    "go1.x": date(2024, 1, 8),
    "dotnetcore2.1": date(2022, 1, 5),
    "dotnetcore3.1": date(2023, 4, 3),
    "dotnet6": date(2024, 12, 20),
    "dotnet8": date(2026, 11, 10),
    "provided": date(2024, 1, 8),
    "provided.al2": date(2026, 7, 31),
}

# Source: https://docs.aws.amazon.com/eks/latest/userguide/kubernetes-versions.html
# Verified 2026-09-11.
#
# Key = Kubernetes minor version -> end of EKS STANDARD support. These used to hold the
# end-of-EXTENDED-support dates under this standard-support name, so every finding printed a
# date a year later than the truth and clusters already paying extended-support charges looked
# fine. AWS's own FAQ worked example: standard support for 1.23 ended 2023-10-11 and extended
# support then ran to 2024-10-11, which is what this table used to hold for 1.23.
#
# A minor version gets 14 months of standard support from release, then 12 months of extended
# support, so EKS_EXTENDED_SUPPORT_END below is exactly twelve months later per version. The
# two are kept as separate tables rather than derived, because AWS publishes both columns and
# a derived date would silently drift if AWS ever changes the offset.
EKS_STANDARD_SUPPORT_END: dict[str, date] = {
    "1.23": date(2023, 10, 11),
    "1.24": date(2024, 1, 31),
    "1.25": date(2024, 5, 1),
    "1.26": date(2024, 6, 11),
    "1.27": date(2024, 7, 24),
    "1.28": date(2024, 11, 26),
    "1.29": date(2025, 3, 23),
    "1.30": date(2025, 7, 23),
    "1.31": date(2025, 11, 26),
    "1.32": date(2026, 3, 23),
    "1.33": date(2026, 7, 29),
    "1.34": date(2026, 12, 2),
    "1.35": date(2027, 3, 27),
    "1.36": date(2027, 8, 2),
}

# Source: the same page and the same release calendar. Verified 2026-09-11.
# Key = Kubernetes minor version -> end of EKS EXTENDED support, which is the date EKS
# actually upgrades the cluster. This is what the urgency band is graded on once standard
# support has passed: the end of STANDARD support is a billing change, not an action AWS takes
# to the cluster, so grading it as forced read critical a year before anything happened.
EKS_EXTENDED_SUPPORT_END: dict[str, date] = {
    "1.23": date(2024, 10, 11),
    "1.24": date(2025, 1, 31),
    "1.25": date(2025, 5, 1),
    "1.26": date(2025, 6, 11),
    "1.27": date(2025, 7, 24),
    "1.28": date(2025, 11, 26),
    "1.29": date(2026, 3, 23),
    "1.30": date(2026, 7, 23),
    "1.31": date(2026, 11, 26),
    "1.32": date(2027, 3, 23),
    "1.33": date(2027, 7, 29),
    "1.34": date(2027, 12, 2),
    "1.35": date(2028, 3, 27),
    "1.36": date(2028, 8, 2),
}

# Source: https://docs.aws.amazon.com/msk/latest/developerguide/supported-kafka-versions.html
# Key = Apache Kafka version -> the date Amazon MSK ends support for it.
# Verified 2026-09-11.
#
# NOT listed: the tiered-storage version. AWS's own page spells it `2.8.2-tiered` in the table
# and `2.8.2.tiered` in the section heading above it, and nothing settles which string
# CurrentBrokerSoftwareInfo.KafkaVersion actually returns. A wrong key here is silently inert,
# so it is deferred until a live cluster or AWS Support settles the spelling.
#
# 1.1.1 and 2.1.0 keep their existing 2024-06-05 date: only the four entries below were
# re-verified against AWS's page in this pass, and the other two were not.
MSK_VERSION_EOL: dict[str, date] = {
    "1.1.1": date(2024, 6, 5),
    "2.1.0": date(2024, 6, 5),
    "2.2.1": date(2024, 6, 8),
    "2.3.1": date(2024, 6, 8),
    "2.4.1": date(2024, 6, 8),
    "2.4.1.1": date(2024, 6, 8),
    "2.5.1": date(2024, 6, 8),
    "2.6.0": date(2024, 9, 11),
    "2.6.1": date(2024, 9, 11),
    "2.6.2": date(2024, 9, 11),
    "2.6.3": date(2024, 9, 11),
    "2.7.0": date(2024, 9, 11),
    "2.7.1": date(2024, 9, 11),
    "2.7.2": date(2024, 9, 11),
    "2.8.0": date(2024, 9, 11),
    "2.8.1": date(2024, 9, 11),
    "3.1.1": date(2024, 9, 11),
    "3.2.0": date(2024, 9, 11),
    "3.3.1": date(2024, 9, 11),
    "3.3.2": date(2024, 9, 11),
    "3.4.0": date(2025, 8, 4),
    "3.5.1": date(2025, 10, 23),
    "3.6.0": date(2026, 6, 1),
    "3.7.x": date(2026, 9, 1),
}

# Source: https://docs.aws.amazon.com/ec2/latest/instancetypes/pg.html (previous generation)
# cross-checked against https://docs.aws.amazon.com/ec2/latest/instancetypes/so.html
# (storage-optimized, current generation). Advisory; no forced date. Verified 2026-09-11.
#
# `d2` was here and is NOT previous generation: AWS lists it as current on the
# storage-optimized page, so the check recommended modernizing off a current family.
#
# cc2, cr1, hi1, hs1 and g2 appear on neither current AWS page: they are long-retired families
# with no launchable instance type, so they are harmless to keep and are left in place.
PREV_GEN_EC2_FAMILIES: frozenset[str] = frozenset(
    {
        "t1",
        "m1",
        "m2",
        "m3",
        "m4",
        "c1",
        "c3",
        "c4",
        "a1",
        "r3",
        "r4",
        "g3",
        "i2",
        "p3",
        "p3dn",
        "cc2",
        "cr1",
        "hi1",
        "hs1",
        "g2",
    }
)

# Source: https://docs.aws.amazon.com/opensearch-service/latest/developerguide/what-is.html
# ("Standard and extended support" tables). Verified 2026-09-11.
#
# Key = major.minor -> end of STANDARD support. Only the versions AWS publishes a date for are
# listed; anything older falls through to OPENSEARCH_EOL_FLOOR_VERSION below.
ELASTICSEARCH_STANDARD_SUPPORT_END: dict[str, date] = {
    "6.8": date(2027, 11, 7),
    "7.9": date(2027, 11, 7),
    "7.10": date(2027, 11, 7),
}

OPENSEARCH_STANDARD_SUPPORT_END: dict[str, date] = {
    "2.3": date(2025, 11, 7),
    "2.4": date(2025, 11, 7),
    "2.5": date(2025, 11, 7),
    "2.6": date(2025, 11, 7),
    "2.7": date(2025, 11, 7),
    "2.8": date(2025, 11, 7),
    "2.9": date(2025, 11, 7),
}

# Below this, every OpenSearch version is past end of standard support. Kept ALONGSIDE the
# per-version table rather than replaced by it: AWS publishes dates for the versions still in
# or near support, and everything older is uniformly past it.
OPENSEARCH_EOL_FLOOR_VERSION: tuple[int, int] = (1, 3)


def _major_minor(raw: str) -> str | None:
    parts = raw.split(".")
    if len(parts) < 2:
        return None
    try:
        return f"{int(parts[0])}.{int(parts[1])}"
    except ValueError:
        return None


def opensearch_support_end(engine_version: str) -> date | None:
    """End of standard support for a domain's EngineVersion, or None when AWS publishes none."""
    if engine_version.startswith("Elasticsearch_"):
        mm = _major_minor(engine_version.split("_", 1)[1])
        return ELASTICSEARCH_STANDARD_SUPPORT_END.get(mm) if mm else None
    if engine_version.startswith("OpenSearch_"):
        mm = _major_minor(engine_version.split("_", 1)[1])
        return OPENSEARCH_STANDARD_SUPPORT_END.get(mm) if mm else None
    return None


def opensearch_status(engine_version: str, now: date | None = None) -> tuple[bool, str] | None:
    """Classify an OpenSearch Service domain EngineVersion.

    Returns (is_eol, note) if the domain is past end of standard support, else None.
    EngineVersion looks like 'OpenSearch_2.11' or 'Elasticsearch_7.10'.

    This used to flag EVERY Elasticsearch_* domain unconditionally and treat every OpenSearch
    version at or above a (1, 3) floor as current. Both directions were wrong: AWS gives
    Elasticsearch 6.8, 7.9 and 7.10 standard support until 2027-11-07, so those were false
    positives, and OpenSearch 2.3 through 2.9 have been past standard support since 2025-11-07
    and produced nothing at all.
    """
    now = now or datetime.now(timezone.utc).date()
    if engine_version.startswith("Elasticsearch_"):
        end = opensearch_support_end(engine_version)
        if end is None:
            # Every Elasticsearch version AWS still supports carries a published date above;
            # anything else is a legacy version already past end of standard support.
            return (
                True,
                "legacy Elasticsearch engine past end of standard support, so OpenSearch "
                "Service bills Extended Support for the domain until it is upgraded",
            )
        if end <= now:
            return (
                True,
                f"Elasticsearch {engine_version.split('_', 1)[1]} passed end of standard "
                f"support on {end.isoformat()}, so OpenSearch Service bills Extended Support "
                "for the domain until it is upgraded",
            )
        return None
    if engine_version.startswith("OpenSearch_"):
        raw = engine_version.split("_", 1)[1]
        parts = raw.split(".")
        try:
            major, minor = int(parts[0]), int(parts[1])
        except (ValueError, IndexError):
            return None
        if (major, minor) < OPENSEARCH_EOL_FLOOR_VERSION:
            return (
                True,
                f"OpenSearch {raw} is past end of standard support, so OpenSearch Service "
                "bills Extended Support for the domain",
            )
        end = opensearch_support_end(engine_version)
        if end is not None and end <= now:
            return (
                True,
                f"OpenSearch {raw} passed end of standard support on {end.isoformat()}, so "
                "OpenSearch Service bills Extended Support for the domain",
            )
    return None


# Source: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/extended-support-versions.html
# Verified 2026-09-11. Redis OSS 4 and 5 left standard support on 2026-01-31 and have been
# billed Extended Support since 2026-02-01. Extended Support exists precisely so those versions
# keep receiving patches, so they plausibly remain in the offered set and the offered-set
# comparison missed them entirely.
ELASTICACHE_STANDARD_SUPPORT_END: dict[tuple[str, tuple[int, int]], date] = {
    ("redis", (4, 0)): date(2026, 1, 31),
    ("redis", (5, 0)): date(2026, 1, 31),
}

# From Redis OSS 6.0 and Valkey 7.2 ElastiCache offers a SINGLE version per minor release
# rather than multiple patch versions, so a running cluster's patch-suffixed EngineVersion
# never appears verbatim in the offered set.
# Source: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/VersionManagement-upgrade-considerations.html
# Verified 2026-09-11.
ELASTICACHE_SINGLE_VERSION_FLOOR: dict[str, tuple[int, int]] = {
    "redis": (6, 0),
    "valkey": (7, 2),
}
