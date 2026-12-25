# SPDX-License-Identifier: Apache-2.0
from datetime import date

import pytest
from botocore.exceptions import ClientError

from opsybots_agents.refusals import capture_refusals

from sunset_scanner.scanners.engine import (
    scan_eks_version_eol,
    scan_elasticache_engine_eol,
    scan_msk_version_eol,
    scan_opensearch_engine_eol,
    scan_rds_engine_eol,
)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _EngineVersionsPaginator:
    def __init__(self, rds):
        self._rds = rds

    def paginate(self, Engine, EngineVersion):
        key = (Engine, EngineVersion)
        if key in self._rds._version_pages:
            return iter(self._rds._version_pages[key])
        status = self._rds._versions.get(key, "available")
        return iter(
            [
                {
                    "DBEngineVersions": [
                        {"Engine": Engine, "EngineVersion": EngineVersion, "Status": status}
                    ]
                }
            ]
        )


class _FakeRDS:
    def __init__(self, instances=None, clusters=None, versions=None, version_pages=None):
        self._i = instances or []
        self._c = clusters or []
        self._versions = versions or {}  # (engine, version) -> Status
        # version_pages: (engine, version) -> list of pages, each a dict {"DBEngineVersions": [...]}
        self._version_pages = version_pages or {}

    def get_paginator(self, name):
        if name == "describe_db_instances":
            return _FakePaginator([{"DBInstances": self._i}])
        if name == "describe_db_clusters":
            return _FakePaginator([{"DBClusters": self._c}])
        if name == "describe_db_engine_versions":
            return _EngineVersionsPaginator(self)
        raise AssertionError(name)


def test_rds_deprecated_engine_is_critical():
    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "prod-pg", "Engine": "postgres", "EngineVersion": "11.22"}
        ],
        versions={("postgres", "11.22"): "deprecated"},
    )
    findings = scan_rds_engine_eol("us-east-1", rds)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "critical" and f.metadata["forced"] is True
    assert f.resource.ids == ["prod-pg"]


def test_rds_available_engine_is_empty():
    rds = _FakeRDS(
        instances=[{"DBInstanceIdentifier": "db", "Engine": "postgres", "EngineVersion": "16.4"}],
        versions={("postgres", "16.4"): "available"},
    )
    assert scan_rds_engine_eol("us-east-1", rds) == []


def test_rds_aurora_cluster_engine_checked():
    rds = _FakeRDS(
        clusters=[
            {
                "DBClusterIdentifier": "aur",
                "Engine": "aurora-mysql",
                "EngineVersion": "5.7.mysql_aurora.2.11.0",
            }
        ],
        versions={("aurora-mysql", "5.7.mysql_aurora.2.11.0"): "deprecated"},
    )
    findings = scan_rds_engine_eol("us-east-1", rds)
    assert len(findings) == 1 and findings[0].resource.ids == ["aur"]


def test_rds_deprecated_status_found_on_second_page():
    # describe_db_engine_versions must accumulate every page, not just the first, or a
    # deprecated status that only shows up on page two is silently dropped.
    rds = _FakeRDS(
        instances=[
            {"DBInstanceIdentifier": "prod-pg", "Engine": "postgres", "EngineVersion": "11.22"}
        ],
        version_pages={
            ("postgres", "11.22"): [
                {"DBEngineVersions": []},
                {
                    "DBEngineVersions": [
                        {"Engine": "postgres", "EngineVersion": "11.22", "Status": "deprecated"}
                    ]
                },
            ]
        },
    )
    findings = scan_rds_engine_eol("us-east-1", rds)
    assert len(findings) == 1
    f = findings[0]
    assert f.severity == "critical" and f.metadata["forced"] is True
    assert f.resource.ids == ["prod-pg"]


class _FakeElastiCache:
    def __init__(self, clusters=None, groups=None, offered=None):
        self._clusters = clusters or []
        self._groups = groups or []
        self._offered = offered or []  # list of {"Engine":..,"EngineVersion":..}

    def get_paginator(self, name):
        if name == "describe_cache_clusters":
            return _FakePaginator([{"CacheClusters": self._clusters}])
        if name == "describe_replication_groups":
            return _FakePaginator([{"ReplicationGroups": self._groups}])
        if name == "describe_cache_engine_versions":
            return _FakePaginator([{"CacheEngineVersions": self._offered}])
        raise AssertionError(name)


def test_elasticache_unoffered_version_is_high():
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "old-redis", "Engine": "redis", "EngineVersion": "5.0.6"}],
        offered=[{"Engine": "redis", "EngineVersion": "7.1"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    assert len(findings) == 1 and findings[0].severity == "high"
    assert findings[0].resource.ids == ["old-redis"]


def test_elasticache_offered_version_is_empty():
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "r", "Engine": "redis", "EngineVersion": "7.1"}],
        offered=[{"Engine": "redis", "EngineVersion": "7.1"}],
    )
    assert scan_elasticache_engine_eol("us-east-1", ec) == []


def test_elasticache_valkey_replication_group_uses_real_engine():
    # A current Valkey replication group must not be false-flagged as an EOL redis version.
    ec = _FakeElastiCache(
        groups=[{"ReplicationGroupId": "valkey-rg", "Engine": "valkey", "EngineVersion": "8.0"}],
        offered=[{"Engine": "valkey", "EngineVersion": "8.0"}],
    )
    assert scan_elasticache_engine_eol("us-east-1", ec) == []


def test_elasticache_redis_replication_group_unoffered_version_flagged():
    ec = _FakeElastiCache(
        groups=[
            {"ReplicationGroupId": "old-redis-rg", "Engine": "redis", "EngineVersion": "5.0.6"}
        ],
        offered=[{"Engine": "redis", "EngineVersion": "7.1"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    assert len(findings) == 1 and findings[0].resource.ids == ["old-redis-rg"]


def test_elasticache_current_patch_version_is_not_flagged():
    """From Redis OSS 6.0 and Valkey 7.2 ElastiCache offers ONE version per minor release, so a
    running cluster's patch-suffixed EngineVersion never appears verbatim in the offered set
    and tuple equality read a fully current cluster as end-of-support: customers who did
    exactly what the check recommends were penalised for it."""
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "redis-1", "Engine": "redis", "EngineVersion": "7.0.7"}],
        offered=[{"Engine": "redis", "EngineVersion": "7.0"}],
    )
    assert scan_elasticache_engine_eol("us-east-1", ec) == []


def test_elasticache_valkey_current_patch_version_is_not_flagged():
    ec = _FakeElastiCache(
        groups=[{"ReplicationGroupId": "vk", "Engine": "valkey", "EngineVersion": "7.2.6"}],
        offered=[{"Engine": "valkey", "EngineVersion": "7.2"}],
    )
    assert scan_elasticache_engine_eol("us-east-1", ec) == []


def test_elasticache_below_the_single_version_threshold_still_uses_the_offered_set():
    """Redis OSS below 6.0 predates the single-version policy, so exact matching is still the
    right comparison there and must keep working.

    Uses 3.2.10, NOT a 4.x or 5.x version: those are keys in ELASTICACHE_STANDARD_SUPPORT_END,
    so `past_standard_support` would be True and the finding would come from the DATE path.
    The test would then pass with `_elasticache_is_offered` deleted entirely, which is the
    opposite of what it claims to check.
    """
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "old", "Engine": "redis", "EngineVersion": "3.2.10"}],
        offered=[{"Engine": "redis", "EngineVersion": "7.1"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    assert len(findings) == 1 and findings[0].resource.ids == ["old"]


def test_elasticache_memcached_still_uses_the_offered_set():
    """The single-version policy does not apply to Memcached."""
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "mc", "Engine": "memcached", "EngineVersion": "1.6.17"}],
        offered=[{"Engine": "memcached", "EngineVersion": "1.6.22"}],
    )
    assert len(scan_elasticache_engine_eol("us-east-1", ec)) == 1


def test_elasticache_v5_in_paid_extended_support_is_flagged_even_when_offered():
    """Extended Support exists precisely so these versions keep receiving patches, so they
    plausibly stay in the offered set and the offered-set check missed them entirely."""
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "legacy", "Engine": "redis", "EngineVersion": "5.0.6"}],
        offered=[{"Engine": "redis", "EngineVersion": "5.0.6"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    assert len(findings) == 1 and findings[0].resource.ids == ["legacy"]


def test_elasticache_past_standard_support_description_does_not_claim_aws_stopped_offering_it():
    """REGRESSION GUARD. A version caught via the past-standard-support date path is, BY
    DEFINITION, still in the offered set (that is the whole reason the offered-set check alone
    missed it: AWS keeps patching an Extended Support version, so it plausibly stays offered).
    The generic 'AWS no longer offers this for new clusters' wording is backwards for this path,
    and it shipped that way once: a customer would be told AWS stopped offering a version AWS
    still offers, for a finding whose whole point is the opposite fact (it IS still offered, and
    that is exactly why it costs money to stay on it)."""
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "legacy", "Engine": "redis", "EngineVersion": "5.0.6"}],
        offered=[{"Engine": "redis", "EngineVersion": "5.0.6"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    f = findings[0]
    assert "passed end of standard support on 2026-01-31" in f.description
    assert "Extended Support" in f.description
    assert "no longer offers" not in f.description
    assert f.metadata["eol_date"] == "2026-01-31"


def test_elasticache_absent_from_offered_set_description_and_eol_date_are_unchanged():
    """The negative control for the sibling test above: a version genuinely absent from the
    offered set, with no ELASTICACHE_STANDARD_SUPPORT_END entry at all, keeps the original 'AWS
    no longer offers this' wording, which is correct for this path, and carries no eol_date
    since AWS publishes no date for it.

    Uses 3.2.10, NOT 5.0.6: 5.0.6 IS in ELASTICACHE_STANDARD_SUPPORT_END and past its date
    (2026-01-31), so it is caught by BOTH paths and the standard-support wording is preferred
    (see the sibling test above). A version with no table entry at all isolates the
    offered-absence wording on its own.
    """
    ec = _FakeElastiCache(
        clusters=[{"CacheClusterId": "old", "Engine": "redis", "EngineVersion": "3.2.10"}],
        offered=[{"Engine": "redis", "EngineVersion": "7.1"}],
    )
    findings = scan_elasticache_engine_eol("us-east-1", ec)
    f = findings[0]
    assert "no longer offers" in f.description
    assert "Extended Support" not in f.description
    assert f.metadata["eol_date"] is None


class _FakeEKS:
    def __init__(self, clusters, cluster_pages=None):
        self._clusters = clusters  # {name: version}
        # cluster_pages: list of pages, each a list of cluster names. Defaults to one page
        # holding every cluster.
        self._cluster_pages = cluster_pages if cluster_pages is not None else [list(clusters)]

    def get_paginator(self, name):
        assert name == "list_clusters"
        return _FakePaginator([{"clusters": p} for p in self._cluster_pages])

    def describe_cluster(self, name):
        return {"cluster": {"name": name, "version": self._clusters[name]}}


def test_eks_past_standard_support_without_an_extended_date_is_not_forced():
    """RENAMED and re-premised. Past standard support, but the extended-support table for this
    version is unknown: there is no date AWS will act on, and inventing urgency from its
    absence is the defect in miniature."""
    eks = _FakeEKS({"prod-cluster": "1.24"})
    table = {"1.24": date(2025, 1, 31)}
    findings = scan_eks_version_eol(
        "us-east-1", eks, now=date(2026, 1, 1), table=table, extended_table={}
    )
    assert len(findings) == 1
    assert findings[0].metadata["forced"] is False


def test_eks_current_version_is_empty():
    eks = _FakeEKS({"c": "1.31"})
    table = {"1.24": date(2025, 1, 31)}
    assert scan_eks_version_eol("us-east-1", eks, now=date(2026, 1, 1), table=table) == []


def test_eks_cluster_on_second_page_is_evaluated():
    # A cluster that only shows up on page two of list_clusters must still be evaluated for
    # version EOL, not silently dropped by reading page one only.
    eks = _FakeEKS(
        {"healthy": "1.31", "prod-cluster": "1.24"},
        cluster_pages=[["healthy"], ["prod-cluster"]],
    )
    table = {"1.24": date(2025, 1, 31)}
    findings = scan_eks_version_eol("us-east-1", eks, now=date(2026, 1, 1), table=table)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["prod-cluster"]


_EKS_STD = {"1.30": date(2025, 7, 23)}
_EKS_EXT = {"1.30": date(2026, 7, 23)}


def test_eks_approaching_end_of_standard_support_is_not_forced():
    """What happens at the end of standard support is a BILLING change, not an action AWS
    takes to the cluster, so it is not a forced deadline. Grading it forced read critical a
    full year before AWS does anything but bill."""
    eks = _FakeEKS({"c": "1.30"})
    findings = scan_eks_version_eol(
        "us-east-1", eks, now=date(2025, 7, 1), table=_EKS_STD, extended_table=_EKS_EXT
    )
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is False
    assert f.metadata["support_phase"] == "standard"
    assert f.severity == "high"  # 22 days out, unforced
    assert f.metadata["severity_ceiling"] == "high"


def test_eks_inside_the_extended_window_grades_on_the_extended_date():
    """Once standard support has ended the cluster is paying extended-support rates and the
    forced upgrade lands at the END of extended support, so that is the date the urgency band
    must measure."""
    eks = _FakeEKS({"c": "1.30"})
    findings = scan_eks_version_eol(
        "us-east-1", eks, now=date(2025, 10, 1), table=_EKS_STD, extended_table=_EKS_EXT
    )
    f = findings[0]
    assert f.metadata["support_phase"] == "extended"
    assert f.metadata["forced"] is False  # extended support ends 295 days out
    assert f.metadata["days_until"] == (date(2026, 7, 23) - date(2025, 10, 1)).days
    assert f.severity == "low"


def test_eks_near_the_end_of_extended_support_is_forced_and_critical():
    """This is the date AWS actually upgrades the cluster, so this is where critical belongs."""
    eks = _FakeEKS({"c": "1.30"})
    findings = scan_eks_version_eol(
        "us-east-1", eks, now=date(2026, 7, 1), table=_EKS_STD, extended_table=_EKS_EXT
    )
    f = findings[0]
    assert f.metadata["forced"] is True
    assert f.severity == "critical"
    assert "severity_ceiling" not in f.metadata


def test_eks_records_both_dates_for_the_reader():
    eks = _FakeEKS({"c": "1.30"})
    f = scan_eks_version_eol(
        "us-east-1", eks, now=date(2026, 1, 1), table=_EKS_STD, extended_table=_EKS_EXT
    )[0]
    assert f.metadata["eol_date"] == "2025-07-23"
    assert f.metadata["extended_support_end"] == "2026-07-23"


def test_eks_well_before_end_of_standard_support_is_silent():
    eks = _FakeEKS({"c": "1.30"})
    assert (
        scan_eks_version_eol(
            "us-east-1", eks, now=date(2024, 1, 1), table=_EKS_STD, extended_table=_EKS_EXT
        )
        == []
    )


def test_eks_description_does_not_claim_extended_support_is_automatic():
    """The Task 16 follow-up. Console-created clusters default to extended support DISABLED,
    so "by default, it moves into extended support" is wrong for them, and for those clusters
    EKS upgrades at the END OF STANDARD support instead."""
    eks = _FakeEKS({"c": "1.30"})
    description = scan_eks_version_eol(
        "us-east-1", eks, now=date(2025, 7, 1), table=_EKS_STD, extended_table=_EKS_EXT
    )[0].description
    assert "unless extended support is disabled" in description
    assert "by default, it moves into extended support" not in description


class _FakeOpenSearch:
    def __init__(self, domains):
        self._domains = domains  # {name: engine_version}
        self.max_batch_size = 0

    def list_domain_names(self, **kwargs):
        return {"DomainNames": [{"DomainName": n} for n in self._domains]}

    def describe_domains(self, DomainNames):
        self.max_batch_size = max(self.max_batch_size, len(DomainNames))
        return {
            "DomainStatusList": [
                {"DomainName": n, "EngineVersion": self._domains[n]} for n in DomainNames
            ]
        }


def test_opensearch_legacy_elasticsearch_flagged():
    # Elasticsearch_7.1 rather than 7.10: 6.8, 7.9 and 7.10 carry standard support until
    # 2027-11-07 and are no longer flagged, per D5/L8.
    os_ = _FakeOpenSearch({"logs": "Elasticsearch_7.1"})
    findings = scan_opensearch_engine_eol("us-east-1", os_)
    assert len(findings) == 1 and findings[0].resource.ids == ["logs"]


def test_opensearch_current_is_empty():
    os_ = _FakeOpenSearch({"logs": "OpenSearch_2.19"})
    assert scan_opensearch_engine_eol("us-east-1", os_) == []


def test_opensearch_batches_describe_domains_by_five():
    # DescribeDomains accepts at most 5 DomainNames per call; 6 domains must be chunked.
    # Elasticsearch_7.1 rather than 7.10: 6.8, 7.9 and 7.10 carry standard support until
    # 2027-11-07 and are no longer flagged, per D5/L8.
    domains = {f"domain-{i}": "Elasticsearch_7.1" for i in range(6)}
    os_ = _FakeOpenSearch(domains)
    findings = scan_opensearch_engine_eol("us-east-1", os_)
    assert len(findings) == 6
    assert os_.max_batch_size <= 5


def test_opensearch_finding_carries_the_support_end_date():
    os_ = _FakeOpenSearch({"logs": "OpenSearch_2.5"})
    findings = scan_opensearch_engine_eol("us-east-1", os_)
    assert len(findings) == 1
    assert findings[0].metadata["eol_date"] == "2025-11-07"


class _FakeKafkaPaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


class _FakeKafka:
    def __init__(self, clusters):
        self._clusters = clusters  # list of ClusterInfoV2 dicts

    def get_paginator(self, name):
        assert name == "list_clusters_v2"
        return _FakeKafkaPaginator([{"ClusterInfoList": self._clusters}])


def test_msk_eol_version_flagged():
    kafka = _FakeKafka(
        [
            {
                "ClusterName": "events",
                "Provisioned": {"CurrentBrokerSoftwareInfo": {"KafkaVersion": "2.6.0"}},
            }
        ]
    )
    table = {"2.6.0": date(2024, 9, 11)}
    findings = scan_msk_version_eol("us-east-1", kafka, now=date(2026, 1, 1), table=table)
    assert len(findings) == 1 and findings[0].resource.ids == ["events"]


def test_msk_current_version_is_empty():
    kafka = _FakeKafka(
        [
            {
                "ClusterName": "e",
                "Provisioned": {"CurrentBrokerSoftwareInfo": {"KafkaVersion": "3.6.0"}},
            }
        ]
    )
    table = {"2.6.0": date(2024, 9, 11)}
    assert scan_msk_version_eol("us-east-1", kafka, now=date(2026, 1, 1), table=table) == []


def test_msk_past_eol_is_forced_and_can_reach_critical():
    """AWS: a cluster past its end-of-support date "is auto-upgraded ... at any time ... You
    will not receive any notification before the upgrade." That is a forced action with LESS
    warning than any other forced check here, and it was capped at high."""
    kafka = _FakeKafka(
        [
            {
                "ClusterName": "events",
                "Provisioned": {"CurrentBrokerSoftwareInfo": {"KafkaVersion": "2.6.0"}},
            }
        ]
    )
    table = {"2.6.0": date(2024, 9, 11)}
    findings = scan_msk_version_eol("us-east-1", kafka, now=date(2026, 1, 1), table=table)
    assert len(findings) == 1
    f = findings[0]
    assert f.metadata["forced"] is True
    assert f.severity == "critical"
    assert "severity_ceiling" not in f.metadata
    assert "without notice" in f.description or "no notification" in f.description


def test_msk_versions_past_eol_today_are_flagged_against_the_real_table():
    """The four versions the table missed span MSK releases customers are actively running."""
    from sunset_scanner.eol_tables import MSK_VERSION_EOL

    for version in ("3.4.0", "3.5.1", "3.6.0", "3.7.x"):
        kafka = _FakeKafka(
            [
                {
                    "ClusterName": "events",
                    "Provisioned": {"CurrentBrokerSoftwareInfo": {"KafkaVersion": version}},
                }
            ]
        )
        findings = scan_msk_version_eol(
            "us-east-1", kafka, now=date(2026, 9, 11), table=MSK_VERSION_EOL
        )
        assert len(findings) == 1, version
        assert findings[0].metadata["days_until"] <= 0, version


class _RefusingVersionsPaginator:
    def __init__(self, code, refused):
        self._code = code
        self._refused = refused

    def paginate(self, Engine, EngineVersion):
        if (Engine, EngineVersion) in self._refused:
            raise ClientError(
                {"Error": {"Code": self._code, "Message": "no"}}, "DescribeDBEngineVersions"
            )
        return iter(
            [
                {
                    "DBEngineVersions": [
                        {"Engine": Engine, "EngineVersion": EngineVersion, "Status": "deprecated"}
                    ]
                }
            ]
        )


class _RefusingRDS(_FakeRDS):
    def __init__(self, instances, refused, code="AccessDenied"):
        super().__init__(instances=instances)
        self._refused = refused
        self._code = code

    def get_paginator(self, name):
        if name == "describe_db_engine_versions":
            return _RefusingVersionsPaginator(self._code, self._refused)
        return super().get_paginator(name)


def _db(ident, engine, version):
    return {"DBInstanceIdentifier": ident, "Engine": engine, "EngineVersion": version}


def test_rds_engine_eol_whole_refusal_records_every_refused_read():
    rds = _RefusingRDS(
        [_db("a", "mysql", "5.7.1"), _db("b", "postgres", "11.1")],
        refused={("mysql", "5.7.1"), ("postgres", "11.1")},
    )
    with capture_refusals() as rec:
        assert scan_rds_engine_eol("us-east-1", rds) == []
    assert rec == {"rds:DescribeDBEngineVersions": 2}


def test_rds_engine_eol_one_refused_among_readable_keeps_the_other_verdict():
    rds = _RefusingRDS(
        [_db("a", "mysql", "5.7.1"), _db("b", "postgres", "11.1")],
        refused={("mysql", "5.7.1")},
    )
    with capture_refusals() as rec:
        findings = scan_rds_engine_eol("us-east-1", rds)
    assert [f.resource.ids for f in findings] == [["b"]]
    assert rec == {"rds:DescribeDBEngineVersions": 1}


def test_rds_engine_eol_throttling_raises():
    rds = _RefusingRDS(
        [_db("a", "mysql", "5.7.1")], refused={("mysql", "5.7.1")}, code="ThrottlingException"
    )
    with capture_refusals() as rec, pytest.raises(ClientError):
        scan_rds_engine_eol("us-east-1", rds)
    assert rec == {}
