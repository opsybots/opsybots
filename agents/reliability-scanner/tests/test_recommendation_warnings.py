# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cause an outage or lose writes end with a warning that says so."""

import json

import boto3
import pytest
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from reliability_scanner import runner
from reliability_scanner.agent import _candidate_payload
from reliability_scanner.scanners import scan_rds_backups, scan_rds_multi_az

_REGION = "us-east-1"

WARNINGS = {
    f"rel-rds-backups-disabled-{_REGION}": (
        "Turning automated backups on briefly takes the instance offline."
    ),
    f"rel-rds-single-az-{_REGION}": (
        "If you promote a read replica instead of converting in place, it becomes a separate DB instance that gets no later writes from the old primary, so stop writes before you promote it and point the application at it afterwards."
    ),
}


class _Paginator:
    def __init__(self, key, items):
        self._page = {key: items}

    def paginate(self, **kwargs):
        return iter([self._page])


class _RDS:
    """One standalone instance with no standby and no automated backups."""

    def get_paginator(self, name):
        if name == "describe_db_clusters":
            return _Paginator("DBClusters", [])
        assert name == "describe_db_instances"
        return _Paginator(
            "DBInstances",
            [
                {
                    "DBInstanceIdentifier": "orders-db",
                    "Engine": "postgres",
                    "MultiAZ": False,
                    "BackupRetentionPeriod": 0,
                }
            ],
        )


def warned_candidates() -> dict[str, Finding]:
    findings = [
        *scan_rds_backups(_REGION, _RDS()),
        *scan_rds_multi_az(_REGION, _RDS()),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("reliability-scanner", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    assert check_recommendation(summary) == (summary, {})
    assert warning not in json.dumps(_candidate_payload([draft]))


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()[f"rel-rds-single-az-{_REGION}"]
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
        f"{draft.recommendation.summary} {WARNINGS[f'rel-rds-single-az-{_REGION}']}"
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
