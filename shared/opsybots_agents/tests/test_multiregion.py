# SPDX-License-Identifier: Apache-2.0
from opsybots_agents import multiregion


def test_regions_from_env_parses_and_trims(monkeypatch):
    monkeypatch.setenv("REGIONS", " us-east-1 , us-west-2 ,, eu-west-1 ")
    assert multiregion.regions_from_env() == ["us-east-1", "us-west-2", "eu-west-1"]


def test_regions_from_env_defaults_when_unset(monkeypatch):
    monkeypatch.delenv("REGIONS", raising=False)
    assert multiregion.regions_from_env() == ["us-east-1"]


def test_run_multiregion_loops_each_region(monkeypatch):
    monkeypatch.setenv("REGIONS", "us-east-1,us-west-2")
    seen = []

    def fake_handler(event, context):
        seen.append(event["region"])
        return {"run_id": event["region"], "status": "success"}

    out = multiregion.run_multiregion(fake_handler, {"mode": "tier1"}, None)
    assert seen == ["us-east-1", "us-west-2"]
    assert [r["run_id"] for r in out["runs"]] == ["us-east-1", "us-west-2"]
    assert out["regions"] == ["us-east-1", "us-west-2"]
    assert out["errors"] == []


def test_run_multiregion_isolates_a_failing_region(monkeypatch):
    monkeypatch.setenv("REGIONS", "us-east-1,us-west-2")

    def fake_handler(event, context):
        if event["region"] == "us-east-1":
            raise RuntimeError("boom")
        return {"run_id": "ok", "status": "success"}

    out = multiregion.run_multiregion(fake_handler, {}, None)
    assert len(out["runs"]) == 1
    assert out["errors"] == [{"region": "us-east-1", "error": "boom"}]


def test_run_multiregion_account_global_ignores_regions(monkeypatch):
    monkeypatch.setenv("REGIONS", "us-east-1,us-west-2")
    calls = []

    def fake_handler(event, context):
        calls.append(event)
        return {"run_id": "acct", "status": "success"}

    out = multiregion.run_multiregion(fake_handler, {"x": 1}, None, account_global=True)
    assert calls == [{"x": 1}]
    assert len(out["runs"]) == 1
    assert out["regions"] == ["global"]
    assert out["errors"] == []


class _Clock:
    """Fake Lambda context whose remaining time drops by `cost_ms` per handler call."""

    def __init__(self, start_ms: int, cost_ms: int):
        self.remaining = start_ms
        self.cost_ms = cost_ms

    def get_remaining_time_in_millis(self) -> int:
        return self.remaining

    def spend(self) -> None:
        self.remaining -= self.cost_ms


def test_rotated_regions_offsets_by_week():
    r = ["a", "b", "c"]
    assert multiregion.rotated_regions(r, 0) == ["a", "b", "c"]
    assert multiregion.rotated_regions(r, 1) == ["b", "c", "a"]
    assert multiregion.rotated_regions(r, 2) == ["c", "a", "b"]
    assert multiregion.rotated_regions(r, 3) == ["a", "b", "c"]


def test_rotated_regions_never_drops_or_adds_a_region():
    r = ["a", "b", "c", "d"]
    for week in range(10):
        assert sorted(multiregion.rotated_regions(r, week)) == sorted(r)


def test_rotated_regions_handles_empty_and_single():
    assert multiregion.rotated_regions([], 5) == []
    assert multiregion.rotated_regions(["only"], 7) == ["only"]


def test_budget_allows_uses_floor_before_any_region_completes():
    floor = multiregion.REGION_BUDGET_FLOOR_MS
    assert multiregion.budget_allows(floor + 1, []) is True
    assert multiregion.budget_allows(floor, []) is False
    assert multiregion.budget_allows(floor - 1, []) is False


def test_budget_allows_uses_observed_max_with_headroom():
    # Slowest observed region was 100s, so 120s is required to start another.
    assert multiregion.budget_allows(130_000, [40_000, 100_000]) is True
    assert multiregion.budget_allows(110_000, [40_000, 100_000]) is False


def test_run_multiregion_skips_regions_when_the_clock_runs_out(monkeypatch):
    monkeypatch.setenv("REGIONS", "r1,r2,r3,r4")
    clock = _Clock(start_ms=400_000, cost_ms=150_000)
    seen = []

    def fake_handler(event, context):
        seen.append(event["region"])
        clock.spend()
        return {"run_id": event["region"], "status": "success"}

    out = multiregion.run_multiregion(fake_handler, {}, clock)
    # Two regions run. Each costs 150s, so after two the remaining 100s is under the
    # 150s * 1.2 needed for a third.
    assert len(seen) == 2
    assert out["skipped"] == out["regions"][2:]
    assert len(out["runs"]) == 2


def test_run_multiregion_without_a_clock_runs_every_region_unrotated(monkeypatch):
    # No Lambda clock means no budget to enforce, so no starvation to mitigate and no
    # rotation either. This is what keeps local runs and the agent handler tests stable.
    monkeypatch.setenv("REGIONS", "r1,r2,r3")
    seen = []
    out = multiregion.run_multiregion(
        lambda event, context: seen.append(event["region"]) or {"status": "success"},
        {},
        None,
    )
    assert seen == ["r1", "r2", "r3"]
    assert out["skipped"] == []


def test_run_multiregion_rotates_when_a_clock_is_present(monkeypatch):
    monkeypatch.setenv("REGIONS", "r1,r2,r3")
    clock = _Clock(start_ms=10_000_000, cost_ms=0)
    seen = []
    out = multiregion.run_multiregion(
        lambda event, context: seen.append(event["region"]) or {"status": "success"},
        {},
        clock,
        week=1,
    )
    assert seen == ["r2", "r3", "r1"]
    assert out["regions"] == ["r2", "r3", "r1"]
    assert out["skipped"] == []


def test_run_multiregion_account_global_reports_no_skips(monkeypatch):
    monkeypatch.setenv("REGIONS", "r1,r2")
    out = multiregion.run_multiregion(
        lambda event, context: {"status": "success"}, {}, None, account_global=True
    )
    assert out["skipped"] == []
    assert out["regions"] == ["global"]
