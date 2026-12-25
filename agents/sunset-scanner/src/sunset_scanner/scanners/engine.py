# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

from datetime import date, datetime, timezone

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding

from ..eol_tables import (
    EKS_EXTENDED_SUPPORT_END,
    EKS_STANDARD_SUPPORT_END,
    ELASTICACHE_SINGLE_VERSION_FLOOR,
    ELASTICACHE_STANDARD_SUPPORT_END,
    MSK_VERSION_EOL,
    opensearch_status,
    opensearch_support_end,
)
from ..severity import base_severity
from ._common import _candidate, signals_for


def scan_rds_engine_eol(region: str, rds) -> list[Finding]:
    """RDS instances / Aurora clusters on an engine version RDS reports as deprecated (live Status)."""
    stores: list[tuple[str, str, str]] = []  # (id, engine, version)
    for page in rds.get_paginator("describe_db_instances").paginate():
        for db in page.get("DBInstances", []):
            if str(db.get("Engine", "")).startswith("aurora"):
                continue  # Aurora version lives on the cluster
            stores.append((db["DBInstanceIdentifier"], db["Engine"], db.get("EngineVersion", "")))
    for page in rds.get_paginator("describe_db_clusters").paginate():
        for cl in page.get("DBClusters", []):
            stores.append((cl["DBClusterIdentifier"], cl["Engine"], cl.get("EngineVersion", "")))

    # group deprecated stores by (engine, version)
    grouped: dict[tuple[str, str], list[str]] = {}
    for ident, engine, version in stores:
        if not version:
            continue
        try:
            versions = [
                v
                for page in rds.get_paginator("describe_db_engine_versions").paginate(
                    Engine=engine, EngineVersion=version
                )
                for v in page.get("DBEngineVersions", [])
            ]
        except ClientError as e:
            if skip_if_refused(e, "rds:DescribeDBEngineVersions"):
                continue
            raise
        if any(v.get("Status") == "deprecated" for v in versions):
            grouped.setdefault((engine, version), []).append(ident)

    out: list[Finding] = []
    for (engine, version), ids in sorted(grouped.items()):
        out.append(
            _candidate(
                finding_id=f"sun-rds-engine-eol-{engine}-{version}-{region}".replace(" ", "_"),
                severity_str=base_severity(0, True),  # deprecated now, forced upgrade
                title=f"{len(ids)} RDS store(s) on deprecated {engine} {version} in {region}",
                description=(
                    f"{len(ids)} RDS instance(s)/cluster(s) in {region} run {engine} {version}, which RDS "
                    "reports as deprecated. Once AWS's deprecation notice period ends, RDS schedules "
                    "any store still on a deprecated version for an automatic upgrade in its "
                    "maintenance window."
                ),
                resource_type="aws:rds:db",
                resource_ids=sorted(ids),
                region=region,
                evidence_query="rds.describe_db_engine_versions Status==deprecated",
                evidence_raw={"engine": engine, "version": version, "resources": sorted(ids)},
                rec_summary=f"Plan an upgrade off {engine} {version} to a supported version before AWS forces it.",
                rec_warning=(
                    "Upgrading in place takes the database offline and cannot be undone, so take a "
                    "snapshot and test the new version on a restored copy first."
                ),
                tags=["rds", "engine", "end-of-support"],
                metadata={**signals_for(ids), "forced": True, "days_until": 0, "eol_date": None},
            )
        )
    return out


def _version_tuple(version: str) -> tuple[int, int] | None:
    parts = version.split(".")
    try:
        return int(parts[0]), int(parts[1])
    except (ValueError, IndexError):
        return None


def _elasticache_is_offered(engine: str, version: str, offered: set[tuple[str, str]]) -> bool:
    """Whether AWS still offers this running (engine, version).

    Exact match first, which is the right comparison for Memcached and for Redis OSS below
    6.0. At or above the single-version floor AWS offers one version per MINOR release, so the
    running cluster's patch-suffixed string never matches verbatim and tuple equality read a
    fully current cluster as end-of-support: customers who did exactly what this check
    recommends were the ones penalised.
    """
    if (engine, version) in offered:
        return True
    floor = ELASTICACHE_SINGLE_VERSION_FLOOR.get(engine)
    running = _version_tuple(version)
    if floor is None or running is None or running < floor:
        return False
    # UNVERIFIED, and deliberately so: the literal EngineVersion string a running 6.0+ or 7.2+
    # cluster reports could not be sourced from documentation, only the single-version-per-minor
    # policy that makes the mismatch happen. The major.minor comparison is correct under either
    # spelling, but confirm the real string against a live cluster before trusting the shape of
    # a future fix here. See triage-sunset-scanner.md, L1.
    return any(
        offered_engine == engine and _version_tuple(offered_version) == running
        for offered_engine, offered_version in offered
    )


def scan_elasticache_engine_eol(region: str, elasticache) -> list[Finding]:
    """ElastiCache nodes on an engine version AWS no longer offers (live describe_cache_engine_versions)."""
    offered: set[tuple[str, str]] = set()
    for page in elasticache.get_paginator("describe_cache_engine_versions").paginate():
        for v in page.get("CacheEngineVersions", []):
            offered.add((v.get("Engine", ""), v.get("EngineVersion", "")))

    running: list[tuple[str, str, str]] = []  # (id, engine, version)
    for page in elasticache.get_paginator("describe_cache_clusters").paginate():
        for c in page.get("CacheClusters", []):
            running.append((c["CacheClusterId"], c.get("Engine", ""), c.get("EngineVersion", "")))
    for page in elasticache.get_paginator("describe_replication_groups").paginate():
        for g in page.get("ReplicationGroups", []):
            running.append(
                (g["ReplicationGroupId"], g.get("Engine") or "redis", g.get("EngineVersion", ""))
            )

    grouped: dict[tuple[str, str], list[str]] = {}
    now = datetime.now(timezone.utc).date()
    for ident, engine, version in running:
        if not engine or not version:
            continue
        running_mm = _version_tuple(version)
        extended_end = (
            ELASTICACHE_STANDARD_SUPPORT_END.get((engine, running_mm)) if running_mm else None
        )
        # A version in paid Extended Support keeps receiving patches, so it plausibly stays in
        # the offered set and the offered-set comparison alone never reports it.
        past_standard_support = extended_end is not None and extended_end <= now
        if past_standard_support or not _elasticache_is_offered(engine, version, offered):
            grouped.setdefault((engine, version), []).append(ident)

    out: list[Finding] = []
    for (engine, version), ids in sorted(grouped.items()):
        # Recomputed rather than carried from the collection loop: for a fixed (engine, version)
        # this is the same value for every row in the group, since it depends only on the pair.
        group_mm = _version_tuple(version)
        support_end = ELASTICACHE_STANDARD_SUPPORT_END.get((engine, group_mm)) if group_mm else None
        past_standard_support = support_end is not None and support_end <= now
        if past_standard_support:
            # Caught via the date table. AWS DOES still offer this version, which is precisely
            # why the offered-set check alone missed it (#L1's own evidence): it has simply
            # passed end of standard support and is billed Extended Support until upgraded.
            # Saying AWS "no longer offers" it here would be backwards.
            description = (
                f"{len(ids)} ElastiCache resource(s) in {region} run {engine} {version}, which "
                f"passed end of standard support on {support_end.isoformat()} and is billed "
                "Extended Support until it is upgraded. Newer engines carry security fixes."
            )
        else:
            # Caught via absence from the offered set: AWS genuinely no longer offers this
            # version for new clusters, which is the case this wording describes correctly.
            description = (
                f"{len(ids)} ElastiCache resource(s) in {region} run {engine} {version}, which AWS no "
                "longer offers for new clusters (past end-of-support). Newer engines carry security fixes."
            )
        out.append(
            _candidate(
                finding_id=f"sun-elasticache-engine-eol-{engine}-{version}-{region}",
                severity_str=base_severity(0, False),  # EOL now, upgrade advisory (not a hard date)
                title=f"{len(ids)} ElastiCache node(s) on end-of-support {engine} {version} in {region}",
                description=description,
                resource_type="aws:elasticache:cluster",
                resource_ids=sorted(ids),
                region=region,
                evidence_query=(
                    "running EngineVersion absent from elasticache.describe_cache_engine_versions, "
                    "or past ELASTICACHE_STANDARD_SUPPORT_END"
                ),
                evidence_raw={"engine": engine, "version": version, "resources": sorted(ids)},
                rec_summary=f"Upgrade these {engine} nodes off {version} to a currently-offered engine version.",
                rec_warning=(
                    "Upgrading a Memcached cluster clears everything in its cache, so choose a time "
                    "when the systems behind it can take the extra load."
                    if engine == "memcached"
                    else "The upgrade ends client connections and briefly interrupts writes, and most "
                    "versions cannot be downgraded afterwards, so take a backup first."
                ),
                tags=["elasticache", "engine", "end-of-support"],
                metadata={
                    **signals_for(ids),
                    "forced": False,
                    "days_until": 0,
                    "eol_date": support_end.isoformat() if support_end else None,
                    "severity_ceiling": "high",  # advisory: no forced date, so not the top urgency band
                },
            )
        )
    return out


def scan_eks_version_eol(
    region: str,
    eks,
    now: date | None = None,
    table: dict | None = None,
    extended_table: dict | None = None,
) -> list[Finding]:
    """EKS clusters at or approaching end of Kubernetes STANDARD support (curated tables).

    Two severity states, because two different things happen on two different dates. The end
    of STANDARD support is a billing change: unless extended support is disabled for the
    cluster, EKS moves it into extended support and charges per cluster hour. The end of
    EXTENDED support is the forced action: EKS upgrades the cluster itself. Grading the first
    date as forced read `critical` a full year before AWS did anything but bill, which is not
    what an urgency-banded agent's top tier is for.
    """
    now = now or datetime.now(timezone.utc).date()
    table = table if table is not None else EKS_STANDARD_SUPPORT_END
    extended_table = extended_table if extended_table is not None else EKS_EXTENDED_SUPPORT_END

    names: list[str] = [
        c
        for page in eks.get_paginator("list_clusters").paginate()
        for c in page.get("clusters", [])
    ]
    out: list[Finding] = []
    for name in sorted(names):
        version = eks.describe_cluster(name=name).get("cluster", {}).get("version")
        standard_end = table.get(version)
        if standard_end is None:
            continue
        days_until_standard = (standard_end - now).days
        if days_until_standard > 180:
            continue  # more than 2 quarters of standard support left
        extended_end = extended_table.get(version)
        if days_until_standard > 0:
            phase = "standard"
            forced = False
            days_until = days_until_standard
        else:
            # Past end of standard support: the account is paying extended-support rates now,
            # and the forced upgrade lands at the end of EXTENDED support. Grade on the date
            # AWS will actually act.
            phase = "extended"
            days_until = (extended_end - now).days if extended_end else None
            forced = days_until is not None and days_until <= 90
        metadata = {
            **signals_for([name]),
            "forced": forced,
            "days_until": days_until,
            "eol_date": standard_end.isoformat(),
            "extended_support_end": extended_end.isoformat() if extended_end else None,
            "support_phase": phase,
        }
        if not forced:
            # Same rule as the other unforced sunset checks: an undated or not-yet-forced item
            # must not sit in the same band as a blocked runtime or an imminent retirement.
            metadata["severity_ceiling"] = "high"
        out.append(
            _candidate(
                finding_id=f"sun-eks-version-eol-{name}-{region}",
                severity_str=base_severity(days_until, forced),
                title=(
                    f"EKS cluster {name} on Kubernetes {version} "
                    f"{'past' if phase == 'extended' else 'nearing'} standard support in {region}"
                ),
                description=(
                    f"EKS cluster {name} runs Kubernetes {version}; AWS standard support "
                    f"{'ended' if days_until_standard <= 0 else 'ends'} "
                    f"{standard_end.isoformat()}, and unless extended support is disabled for "
                    "the cluster, it then moves into extended support, billed per cluster hour, "
                    "and EKS upgrades it automatically when extended support ends"
                    + (f" on {extended_end.isoformat()}" if extended_end else "")
                    + ". With extended support disabled, EKS upgrades it automatically at the "
                    "end of standard support instead."
                ),
                resource_type="aws:eks:cluster",
                resource_ids=[name],
                region=region,
                evidence_query="eks.describe_cluster version vs EKS_STANDARD_SUPPORT_END",
                evidence_raw={
                    "cluster": name,
                    "version": version,
                    "standard_support_end": standard_end.isoformat(),
                    "extended_support_end": extended_end.isoformat() if extended_end else None,
                    "support_phase": phase,
                },
                rec_summary=f"Upgrade cluster {name} to a supported Kubernetes version before "
                f"{(extended_end or standard_end).isoformat()}.",
                rec_warning=(
                    "Workloads that call a Kubernetes API the new version removes stop working, so "
                    "check the cluster's upgrade insights first. Only the latest upgrade can be "
                    "rolled back, and only within 7 days."
                ),
                tags=["eks", "kubernetes", "end-of-support"],
                metadata=metadata,
            )
        )
    return out


def scan_opensearch_engine_eol(region: str, opensearch) -> list[Finding]:
    """OpenSearch Service domains on a legacy Elasticsearch or past-EOL OpenSearch version."""
    names = [d["DomainName"] for d in opensearch.list_domain_names().get("DomainNames", [])]
    if not names:
        return []
    # DescribeDomains accepts at most 5 DomainNames per call.
    domains: list[dict] = []
    batch_size = 5
    for i in range(0, len(names), batch_size):
        batch = names[i : i + batch_size]
        domains.extend(opensearch.describe_domains(DomainNames=batch).get("DomainStatusList", []))

    out: list[Finding] = []
    for d in sorted(domains, key=lambda x: x.get("DomainName", "")):
        version = d.get("EngineVersion", "")
        status = opensearch_status(version)
        if status is None:
            continue
        _eol, note = status
        name = d["DomainName"]
        out.append(
            _candidate(
                finding_id=f"sun-opensearch-engine-eol-{name}-{region}",
                severity_str=base_severity(0, False),
                title=f"OpenSearch domain {name} on end-of-support {version} in {region}",
                description=f"OpenSearch Service domain {name} runs {version}: {note}.",
                resource_type="aws:opensearch:domain",
                resource_ids=[name],
                region=region,
                evidence_query="opensearch.describe_domains EngineVersion vs EOL policy",
                evidence_raw={"domain": name, "engine_version": version, "note": note},
                rec_summary=f"Upgrade domain {name} off {version} to a supported OpenSearch version.",
                rec_warning="An in-place upgrade cannot be stopped or undone once it starts, so take a snapshot first.",
                tags=["opensearch", "engine", "end-of-support"],
                metadata={
                    **signals_for([name]),
                    "forced": False,
                    "days_until": 0,
                    "eol_date": (
                        opensearch_support_end(version).isoformat()
                        if opensearch_support_end(version)
                        else None
                    ),
                    "severity_ceiling": "high",  # advisory: no forced date, so not the top urgency band
                },
            )
        )
    return out


def scan_msk_version_eol(
    region: str, kafka, now: date | None = None, table: dict | None = None
) -> list[Finding]:
    """Amazon MSK (provisioned) clusters on an end-of-support Apache Kafka version (curated table)."""
    now = now or datetime.now(timezone.utc).date()
    table = table if table is not None else MSK_VERSION_EOL

    clusters: list[dict] = []
    for page in kafka.get_paginator("list_clusters_v2").paginate():
        clusters.extend(page.get("ClusterInfoList", []))

    out: list[Finding] = []
    for c in sorted(clusters, key=lambda x: x.get("ClusterName", "")):
        prov = c.get("Provisioned") or {}
        version = prov.get("CurrentBrokerSoftwareInfo", {}).get("KafkaVersion")
        end = table.get(version)
        if end is None:
            continue
        days_until = (end - now).days
        name = c.get("ClusterName", version)
        out.append(
            _candidate(
                finding_id=f"sun-msk-version-eol-{name}-{region}",
                severity_str=base_severity(days_until, True),
                title=f"MSK cluster {name} on end-of-support Kafka {version} in {region}",
                description=(
                    f"MSK cluster {name} runs Apache Kafka {version}; Amazon MSK "
                    f"{'ended' if days_until <= 0 else 'ends'} support {end.isoformat()}. "
                    "After that date MSK auto-upgrades the cluster to its recommended Kafka "
                    "version at any time, with no notification beforehand, so the upgrade can "
                    "land on a running workload without warning."
                ),
                resource_type="aws:kafka:cluster",
                resource_ids=[name],
                region=region,
                evidence_query="kafka.list_clusters_v2 KafkaVersion vs MSK_VERSION_EOL",
                evidence_raw={"cluster": name, "kafka_version": version, "eol": end.isoformat()},
                rec_summary=f"Upgrade MSK cluster {name} off Kafka {version} to a supported version.",
                rec_warning=(
                    "The upgrade cannot be undone, and a topic with only one or two replicas, or one "
                    "that needs all its replicas in sync, can stop working or lose messages during it, "
                    "so check those settings first."
                ),
                tags=["msk", "kafka", "end-of-support"],
                metadata={
                    **signals_for([name]),
                    # forced, and uncapped. AWS states the auto-upgrade "can happen at any time
                    # after the end of support date" and "You will not receive any notification
                    # before the upgrade", which is LESS warning than every other forced check
                    # in this agent, each of which at least names a window or a date. Capping
                    # this at high said the opposite.
                    "forced": True,
                    "days_until": days_until,
                    "eol_date": end.isoformat(),
                },
            )
        )
    return out
