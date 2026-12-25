# SPDX-License-Identifier: Apache-2.0
"""scan_elasticache_transit_encryption: node-based caches that accept plaintext connections."""

import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals

from security_scanner.scanners import scan_elasticache_transit_encryption

_ARN = "arn:aws:elasticache:us-east-1:111122223333"


def _err(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


class _Paginator:
    def __init__(self, pages, error=None):
        self._pages = pages
        self._error = error

    def paginate(self, **kwargs):
        if self._error is not None:
            raise self._error
        return iter(self._pages)


class _FakeElastiCache:
    """Serves cluster and replication-group pages; tags by ARN. `*_error` raises on that read."""

    def __init__(
        self,
        clusters=(),
        groups=(),
        tags=None,
        cluster_pages=None,
        group_pages=None,
        clusters_error=None,
        groups_error=None,
        tags_error=None,
    ):
        self._cluster_pages = cluster_pages or [{"CacheClusters": list(clusters)}]
        self._group_pages = group_pages or [{"ReplicationGroups": list(groups)}]
        self._tags = tags or {}
        self._clusters_error = clusters_error
        self._groups_error = groups_error
        self._tags_error = tags_error
        self.tag_reads: list[str] = []

    def get_paginator(self, name):
        if name == "describe_cache_clusters":
            return _Paginator(self._cluster_pages, self._clusters_error)
        assert name == "describe_replication_groups", name
        return _Paginator(self._group_pages, self._groups_error)

    def list_tags_for_resource(self, ResourceName):
        self.tag_reads.append(ResourceName)
        if self._tags_error is not None:
            raise self._tags_error
        return {"TagList": self._tags.get(ResourceName, [])}


def _group(gid, enabled=False, mode=None, engine="redis", description="cache"):
    g = {
        "ReplicationGroupId": gid,
        "Description": description,
        "Engine": engine,
        "TransitEncryptionEnabled": enabled,
        "ARN": f"{_ARN}:replicationgroup:{gid}",
    }
    if mode is not None:
        g["TransitEncryptionMode"] = mode
    return g


def _member(cid, gid, version, engine="redis"):
    return {
        "CacheClusterId": cid,
        "ReplicationGroupId": gid,
        "Engine": engine,
        "EngineVersion": version,
        "TransitEncryptionEnabled": False,
        "ARN": f"{_ARN}:cluster:{cid}",
    }


def _standalone(cid, engine="memcached", version="1.6.22", enabled=False):
    return {
        "CacheClusterId": cid,
        "Engine": engine,
        "EngineVersion": version,
        "TransitEncryptionEnabled": enabled,
        "ARN": f"{_ARN}:cluster:{cid}",
    }


def _by_id(findings):
    return {f.finding_id: f for f in findings}


# --- the verdict -----------------------------------------------------------------------------


def test_a_replication_group_with_transit_encryption_off_is_flagged():
    ec = _FakeElastiCache(
        clusters=[_member("sessions-001", "sessions", "7.1.0")],
        groups=[_group("sessions")],
    )

    by_id = _by_id(scan_elasticache_transit_encryption("us-east-1", ec))

    assert set(by_id) == {"sec-elasticache-no-transit-encryption-us-east-1"}
    f = by_id["sec-elasticache-no-transit-encryption-us-east-1"]
    assert f.severity == "medium"
    assert f.resource.type == "aws:elasticache:replication-group"
    assert f.resource.ids == ["sessions"]
    assert f.metadata == {"compliance_signal": True, "phi_signal": False}
    row = f.evidence.raw[0]
    assert row["transit_encryption_enabled"] is False
    assert row["engine_version"] == "7.1.0"
    assert row["modifiable_in_place"] is True


def test_preferred_mode_is_flagged_because_it_still_accepts_plaintext():
    """FSBP ElastiCache.5 passes `preferred`; AWS requires `required` for AUTH and HIPAA."""
    ec = _FakeElastiCache(groups=[_group("sessions", enabled=True, mode="preferred")])

    (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.resource.ids == ["sessions"]
    assert f.evidence.raw[0]["transit_encryption_mode"] == "preferred"


@pytest.mark.parametrize("mode", ["required", None])
def test_a_group_requiring_tls_is_clean(mode):
    """A group created before modes existed reports enabled with no mode, which is required."""
    ec = _FakeElastiCache(groups=[_group("sessions", enabled=True, mode=mode)])

    assert scan_elasticache_transit_encryption("us-east-1", ec) == []


def test_member_clusters_are_judged_at_their_group_not_as_standalone_clusters():
    ec = _FakeElastiCache(
        clusters=[_member("sessions-001", "sessions", "7.1.0")],
        groups=[_group("sessions", enabled=True, mode="required")],
    )

    assert scan_elasticache_transit_encryption("us-east-1", ec) == []


@pytest.mark.parametrize(
    ("engine", "version", "expected"),
    [
        ("redis", "7.1.0", True),
        ("redis", "6.2.6", False),
        ("valkey", "8.0.1", True),
        ("redis", None, None),  # no member cluster read: the hint stays unknown
    ],
)
def test_modifiable_in_place_follows_aws_engine_floor(engine, version, expected):
    clusters = [_member("g-001", "g", version, engine=engine)] if version else []
    ec = _FakeElastiCache(clusters=clusters, groups=[_group("g", engine=engine)])

    (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.evidence.raw[0]["modifiable_in_place"] is expected


def test_a_standalone_memcached_cluster_without_tls_gets_its_own_finding():
    ec = _FakeElastiCache(
        clusters=[_standalone("mc-plain"), _standalone("mc-tls", enabled=True)],
    )

    by_id = _by_id(scan_elasticache_transit_encryption("us-east-1", ec))

    assert set(by_id) == {"sec-elasticache-cluster-no-transit-encryption-us-east-1"}
    f = by_id["sec-elasticache-cluster-no-transit-encryption-us-east-1"]
    assert f.resource.type == "aws:elasticache:cluster"
    assert f.resource.ids == ["mc-plain"]
    assert f.severity == "medium"
    assert f.evidence.raw[0]["modifiable_in_place"] is False


def test_both_shapes_in_one_region_give_two_findings():
    ec = _FakeElastiCache(clusters=[_standalone("mc-plain")], groups=[_group("sessions")])

    assert set(_by_id(scan_elasticache_transit_encryption("us-east-1", ec))) == {
        "sec-elasticache-no-transit-encryption-us-east-1",
        "sec-elasticache-cluster-no-transit-encryption-us-east-1",
    }


def test_a_clean_region_reads_no_tags_and_reports_nothing():
    ec = _FakeElastiCache()

    assert scan_elasticache_transit_encryption("us-east-1", ec) == []
    assert ec.tag_reads == []


def test_groups_and_clusters_on_later_pages_are_read():
    ec = _FakeElastiCache(
        cluster_pages=[{"CacheClusters": []}, {"CacheClusters": [_standalone("mc-plain")]}],
        group_pages=[
            {"ReplicationGroups": [_group("ok", enabled=True, mode="required")]},
            {"ReplicationGroups": [_group("sessions")]},
        ],
    )

    by_id = _by_id(scan_elasticache_transit_encryption("us-east-1", ec))

    assert by_id["sec-elasticache-no-transit-encryption-us-east-1"].resource.ids == ["sessions"]
    assert by_id["sec-elasticache-cluster-no-transit-encryption-us-east-1"].resource.ids == [
        "mc-plain"
    ]


# --- the PHI signal: name, description and tags ---------------------------------------------


def test_a_phi_adjacent_group_name_sets_the_phi_signal():
    ec = _FakeElastiCache(groups=[_group("patient-sessions"), _group("web")])

    (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.metadata == {"compliance_signal": True, "phi_signal": True}
    assert {r["id"]: r["phi_adjacent"] for r in f.evidence.raw} == {
        "patient-sessions": True,
        "web": False,
    }


def test_a_hipaa_tag_sets_the_phi_signal_on_a_neutrally_named_cache():
    arn = f"{_ARN}:replicationgroup:web"
    ec = _FakeElastiCache(
        groups=[_group("web")], tags={arn: [{"Key": "Compliance", "Value": "HIPAA"}]}
    )

    (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.metadata["phi_signal"] is True
    assert ec.tag_reads == [arn]


def test_only_flagged_resources_have_their_tags_read():
    ec = _FakeElastiCache(
        clusters=[_standalone("mc-tls", enabled=True)],
        groups=[_group("ok", enabled=True, mode="required"), _group("web")],
    )

    scan_elasticache_transit_encryption("us-east-1", ec)

    assert ec.tag_reads == [f"{_ARN}:replicationgroup:web"]


# --- refusals and answers (#903) ------------------------------------------------------------


def test_a_refused_cluster_listing_is_recorded_and_groups_are_still_judged():
    ec = _FakeElastiCache(groups=[_group("sessions")], clusters_error=_err("AccessDenied"))

    with capture_refusals() as rec:
        (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.resource.ids == ["sessions"]
    assert f.evidence.raw[0]["modifiable_in_place"] is None
    assert rec == {"elasticache:DescribeCacheClusters": 1}


def test_a_refused_group_listing_is_recorded_and_standalone_clusters_are_still_judged():
    ec = _FakeElastiCache(clusters=[_standalone("mc-plain")], groups_error=_err("AccessDenied"))

    with capture_refusals() as rec:
        (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.resource.ids == ["mc-plain"]
    assert rec == {"elasticache:DescribeReplicationGroups": 1}


def test_both_listings_refused_records_both_and_reports_nothing():
    ec = _FakeElastiCache(
        clusters_error=_err("AccessDenied"), groups_error=_err("AccessDeniedException")
    )

    with capture_refusals() as rec:
        assert scan_elasticache_transit_encryption("us-east-1", ec) == []

    assert rec == {
        "elasticache:DescribeCacheClusters": 1,
        "elasticache:DescribeReplicationGroups": 1,
    }


def test_a_refused_tag_read_is_recorded_and_the_finding_still_ships():
    ec = _FakeElastiCache(groups=[_group("web")], tags_error=_err("AccessDenied"))

    with capture_refusals() as rec:
        (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.metadata["phi_signal"] is False
    assert rec == {"elasticache:ListTagsForResource": 1}


@pytest.mark.parametrize(
    "code",
    ["ReplicationGroupNotFoundFault", "CacheClusterNotFound", "InvalidReplicationGroupState"],
)
def test_a_tag_read_on_a_vanished_or_changing_resource_is_an_answer(code):
    ec = _FakeElastiCache(groups=[_group("web")], tags_error=_err(code))

    with capture_refusals() as rec:
        (f,) = scan_elasticache_transit_encryption("us-east-1", ec)

    assert f.resource.ids == ["web"]
    assert rec == {}


@pytest.mark.parametrize("which", ["clusters_error", "groups_error", "tags_error"])
def test_throttling_on_any_read_raises(which):
    kwargs = {"groups": [_group("web")], which: _err("Throttling")}
    ec = _FakeElastiCache(**kwargs)

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_elasticache_transit_encryption("us-east-1", ec)
