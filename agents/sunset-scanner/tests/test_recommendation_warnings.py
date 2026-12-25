# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cause an outage, lose data or an address, or cannot be undone,
end with a warning that says so."""

import json
from datetime import datetime, timedelta, timezone

import boto3
import pytest
from opsybots_agents.compute_optimizer import RESIZE_WARNINGS
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from sunset_scanner import runner
from sunset_scanner.agent import _candidate_payload
from sunset_scanner.scanners.certificate import scan_rds_ca_expiry
from sunset_scanner.scanners.engine import (
    scan_eks_version_eol,
    scan_elasticache_engine_eol,
    scan_msk_version_eol,
    scan_opensearch_engine_eol,
    scan_rds_engine_eol,
)
from sunset_scanner.scanners.generation import scan_ec2_prev_generation
from sunset_scanner.scanners.maintenance import scan_ec2_scheduled_events

_REGION = "us-east-1"
_ACCOUNT = "111122223333"

WARNINGS = {
    f"sun-ec2-event-instance-retirement-{_REGION}": (
        "Stopping an instance clears its instance store volumes and releases its public IP address, unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may terminate it when it stops and launch a replacement."
    ),
    f"sun-rds-engine-eol-postgres-11.22-{_REGION}": (
        "Upgrading in place takes the database offline and cannot be undone, so take a snapshot and test the new version on a restored copy first."
    ),
    f"sun-opensearch-engine-eol-catalog-search-{_REGION}": (
        "An in-place upgrade cannot be stopped or undone once it starts, so take a snapshot first."
    ),
    f"sun-msk-version-eol-order-events-{_REGION}": (
        "The upgrade cannot be undone, and a topic with only one or two replicas, or one that needs all its replicas in sync, can stop working or lose messages during it, so check those settings first."
    ),
    f"sun-ec2-prev-gen-m3-{_REGION}": (
        "Stopping an instance clears its instance store volumes and releases its public IP address, unless that is an Elastic IP. If the instance belongs to an Auto Scaling group, the group may terminate it when it stops and launch a replacement. An older image may not boot on the new type without HVM and the ENA and NVMe drivers, so check it first."
    ),
    f"sun-elasticache-engine-eol-memcached-1.4.5-{_REGION}": (
        "Upgrading a Memcached cluster clears everything in its cache, so choose a time when the systems behind it can take the extra load."
    ),
    f"sun-elasticache-engine-eol-redis-5.0.6-{_REGION}": (
        "The upgrade ends client connections and briefly interrupts writes, and most versions cannot be downgraded afterwards, so take a backup first."
    ),
    f"sun-eks-version-eol-storefront-{_REGION}": (
        "Workloads that call a Kubernetes API the new version removes stop working, so check the cluster's upgrade insights first. Only the latest upgrade can be rolled back, and only within 7 days."
    ),
    f"sun-rds-ca-expiry-rds-ca-2019-{_REGION}": (
        "Unless the engine version can rotate its certificate without a restart, the instance restarts when the certificate changes, which drops its connections."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


class _Client:
    """Serves one page per paginated operation, which is all these scanners read."""

    def __init__(self, **operations):
        self._operations = operations

    def get_paginator(self, name):
        return _Paginator(*self._operations[name])


class _OpenSearch:
    def list_domain_names(self):
        return {"DomainNames": [{"DomainName": "catalog-search"}]}

    def describe_domains(self, DomainNames):
        domains = [{"DomainName": n, "EngineVersion": "OpenSearch_2.3"} for n in DomainNames]
        return {"DomainStatusList": domains}


class _EKS:
    def get_paginator(self, name):
        assert name == "list_clusters"
        return _Paginator("clusters", ["storefront"])

    def describe_cluster(self, name):
        return {"cluster": {"name": name, "version": "1.29"}}


def warned_candidates() -> dict[str, Finding]:
    ec2 = _Client(
        describe_instance_status=(
            "InstanceStatuses",
            [{"InstanceId": "i-0a1b2c3d4e5f67890", "Events": [{"Code": "instance-retirement"}]}],
        ),
        describe_instances=(
            "Reservations",
            [
                {
                    "Instances": [
                        {
                            "InstanceId": "i-0f9e8d7c6b5a43210",
                            "InstanceType": "m3.large",
                            "State": {"Name": "running"},
                        }
                    ]
                }
            ],
        ),
    )
    rds = _Client(
        describe_db_instances=(
            "DBInstances",
            [{"DBInstanceIdentifier": "orders-db", "Engine": "postgres", "EngineVersion": "11.22"}],
        ),
        describe_db_clusters=("DBClusters", []),
        describe_db_engine_versions=("DBEngineVersions", [{"Status": "deprecated"}]),
    )
    kafka = _Client(
        list_clusters_v2=(
            "ClusterInfoList",
            [
                {
                    "ClusterName": "order-events",
                    "Provisioned": {"CurrentBrokerSoftwareInfo": {"KafkaVersion": "2.6.2"}},
                }
            ],
        )
    )
    elasticache = _Client(
        describe_cache_engine_versions=("CacheEngineVersions", []),
        describe_cache_clusters=(
            "CacheClusters",
            [{"CacheClusterId": "sessions", "Engine": "memcached", "EngineVersion": "1.4.5"}],
        ),
        describe_replication_groups=(
            "ReplicationGroups",
            [{"ReplicationGroupId": "carts", "Engine": "redis", "EngineVersion": "5.0.6"}],
        ),
    )
    ca_rds = _Client(
        describe_certificates=(
            "Certificates",
            [
                {
                    "CertificateIdentifier": "rds-ca-2019",
                    "ValidTill": datetime.now(timezone.utc) + timedelta(days=90),
                }
            ],
        ),
        describe_db_instances=(
            "DBInstances",
            [
                {
                    "DBInstanceIdentifier": "orders-db",
                    "CertificateDetails": {"CAIdentifier": "rds-ca-2019"},
                }
            ],
        ),
    )
    findings = [
        *scan_elasticache_engine_eol(_REGION, elasticache),
        *scan_eks_version_eol(_REGION, _EKS()),
        *scan_rds_ca_expiry(_REGION, ca_rds),
        *scan_ec2_scheduled_events(_REGION, ec2),
        *scan_rds_engine_eol(_REGION, rds),
        *scan_opensearch_engine_eol(_REGION, _OpenSearch()),
        *scan_msk_version_eol(_REGION, kafka),
        *scan_ec2_prev_generation(_REGION, ec2),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("sunset-scanner", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    assert check_recommendation(summary) == (summary, {})
    assert warning not in json.dumps(_candidate_payload([draft]))


def test_the_scheduled_event_warning_is_the_resize_warning():
    finding = warned_candidates()[f"sun-ec2-event-instance-retirement-{_REGION}"]
    assert finding.recommendation.warning == RESIZE_WARNINGS["ec2"]


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()[f"sun-rds-engine-eol-postgres-11.22-{_REGION}"]
    plan = PlannedScan("fake", None, lambda: [draft])
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [plan])
    run, _results = runner.run_region(
        "111122223333",
        "us-east-1",
        use_llm=use_llm,
        session=boto3.Session(region_name="us-east-1"),
    )
    (finding,) = run.findings
    return finding.recommendation.summary, (
        f"{draft.recommendation.summary} {WARNINGS[f'sun-rds-engine-eol-postgres-11.22-{_REGION}']}"
    )


def test_a_run_without_the_model_stores_the_warning(monkeypatch):
    stored, expected = _stored_run(monkeypatch, use_llm=False)
    assert stored == expected


def test_a_run_whose_review_raises_stores_the_warning(monkeypatch):
    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)
    stored, expected = _stored_run(monkeypatch, use_llm=True)
    assert stored == expected
