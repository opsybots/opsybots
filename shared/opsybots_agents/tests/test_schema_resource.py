# SPDX-License-Identifier: Apache-2.0
from opsybots_agents.schema import RESOURCE_ID_CAP, Resource


def test_capped_keeps_every_id_when_under_the_cap():
    r = Resource.capped(type="aws:s3:bucket", ids=["a", "b", "c"], region="us-east-1")
    assert r.ids == ["a", "b", "c"]
    assert r.total_count == 3
    assert r.region == "us-east-1"


def test_capped_truncates_and_records_the_true_total():
    ids = [f"log-group-{i}" for i in range(214)]
    r = Resource.capped(type="aws:logs:log-group", ids=ids, region="us-east-1")
    assert len(r.ids) == RESOURCE_ID_CAP
    assert r.ids[0] == "log-group-0"
    assert r.ids[-1] == f"log-group-{RESOURCE_ID_CAP - 1}"
    # THE point of #226: the finding can still say how many there really were.
    assert r.total_count == 214


def test_capped_handles_an_empty_list():
    r = Resource.capped(type="aws:s3:bucket", ids=[])
    assert r.ids == []
    assert r.total_count == 0


def test_capped_does_not_alias_the_caller_list():
    ids = ["a", "b"]
    r = Resource.capped(type="aws:s3:bucket", ids=ids)
    ids.append("c")
    assert r.ids == ["a", "b"]


def test_capped_accepts_an_explicit_cap():
    r = Resource.capped(type="aws:s3:bucket", ids=["a", "b", "c"], cap=2)
    assert r.ids == ["a", "b"]
    assert r.total_count == 3


def test_plain_construction_leaves_total_count_unrecorded():
    # Every finding written before this field existed parses with total_count None, and the
    # suppression notice finding still builds a Resource directly.
    r = Resource(type="aws:meta:suppression", ids=["x"])
    assert r.total_count is None


def test_contract_violations_defaults_to_none_for_pre_v0_16_runs():
    from opsybots_agents.schema import AgentRun

    doc = {
        "agent_id": "cost-watchdog",
        "agent_version": "0.15.0",
        "run_id": "01J000000000000000000000",
        "run_started_at": "2026-07-30T00:00:00Z",
        "run_completed_at": "2026-07-30T00:01:00Z",
        "run_status": "success",
        "scope": {"aws_account_id": "1", "aws_region": "us-east-1", "environment": "prod"},
        "summary": {
            "findings_count": 0,
            "severity_counts": {},
            "headline": "No findings",
        },
        "metrics": {
            "tokens_input": 0,
            "tokens_output": 0,
            "model_cost_usd": 0.0,
            "duration_seconds": 1.0,
        },
        "findings": [],
    }
    run = AgentRun.model_validate(doc)
    assert run.contract_violations is None


def test_contract_violations_round_trips_an_empty_dict():
    from opsybots_agents.schema import AgentRun

    doc = {
        "agent_id": "cost-watchdog",
        "agent_version": "0.16.0",
        "run_id": "01J000000000000000000000",
        "run_started_at": "2026-07-30T00:00:00Z",
        "run_completed_at": "2026-07-30T00:01:00Z",
        "run_status": "success",
        "contract_violations": {},
        "scope": {"aws_account_id": "1", "aws_region": "us-east-1", "environment": "prod"},
        "summary": {
            "findings_count": 0,
            "severity_counts": {},
            "headline": "No findings",
        },
        "metrics": {
            "tokens_input": 0,
            "tokens_output": 0,
            "model_cost_usd": 0.0,
            "duration_seconds": 1.0,
        },
        "findings": [],
    }
    run = AgentRun.model_validate(doc)
    # {} means the contract ran and found nothing. None means no review existed to check.
    # Collapsing the two would make it impossible to tell whether the rules ran at all.
    assert run.contract_violations == {}
    assert run.model_dump(mode="json")["contract_violations"] == {}


def test_scan_mode_is_absent_from_every_run_written_before_310():
    # Not a hypothetical: every security-scanner document written before #310 has no
    # scan_mode key at all. They must keep parsing, and they must read as None rather than
    # defaulting to a tier -- claiming a 10-check daily pass was the 17-check full one is the
    # exact overstatement this field exists to prevent.
    from opsybots_agents.schema import Scope

    s = Scope.model_validate(
        {"aws_account_id": "1", "aws_region": "us-east-1", "environment": "prod"}
    )
    assert s.scan_mode is None


def test_scan_mode_round_trips_when_the_agent_sets_it():
    from opsybots_agents.schema import Scope

    s = Scope.model_validate(
        {
            "aws_account_id": "1",
            "aws_region": "us-east-1",
            "environment": "prod",
            "scan_mode": "tier1",
        }
    )
    assert s.scan_mode == "tier1"
    assert s.model_dump(mode="json")["scan_mode"] == "tier1"


def test_scope_still_forbids_genuinely_unknown_keys():
    # The load-bearing half of "additive": #310 added ONE field, it did not open the model.
    # Without this, dropping extra="forbid" would look identical to every other test here.
    import pytest
    from pydantic import ValidationError

    from opsybots_agents.schema import Scope

    with pytest.raises(ValidationError):
        Scope.model_validate(
            {
                "aws_account_id": "1",
                "aws_region": "us-east-1",
                "environment": "prod",
                "scan_tier": "tier1",  # plausible near-miss for the real field name
            }
        )
