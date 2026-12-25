# SPDX-License-Identifier: Apache-2.0
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).parent))

from finding_quality import latest_per_region


def _run(agent, region, started, marker):
    return {
        "agent_id": agent,
        "scope": {"aws_region": region},
        "run_started_at": started,
        "findings": [{"severity": "low", "resource": {"ids": [marker]}}],
    }


def test_keeps_only_the_newest_run_per_agent_and_region():
    runs = [
        _run("a", "us-east-1", "2026-08-01T00:00:00Z", "old"),
        _run("a", "us-east-1", "2026-08-03T00:00:00Z", "new"),
    ]
    kept = latest_per_region(runs)
    assert len(kept) == 1
    assert kept[0]["findings"][0]["resource"]["ids"] == ["new"]


def test_keeps_one_run_per_region_of_the_same_agent():
    runs = [
        _run("a", "us-east-1", "2026-08-01T00:00:00Z", "east"),
        _run("a", "sa-east-1", "2026-08-01T00:00:00Z", "south"),
    ]
    assert len(latest_per_region(runs)) == 2


def test_keeps_one_run_per_agent_in_the_same_region():
    runs = [
        _run("a", "us-east-1", "2026-08-01T00:00:00Z", "a"),
        _run("b", "us-east-1", "2026-08-01T00:00:00Z", "b"),
    ]
    assert len(latest_per_region(runs)) == 2
