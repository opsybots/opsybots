# SPDX-License-Identifier: Apache-2.0
from drift_watcher.diff import (
    diff_inventory,
    type_slug,
    build_added_findings,
    build_removed_finding,
    build_baseline_finding,
)


def test_diff_inventory():
    added, removed = diff_inventory({"a", "b"}, {"b", "c"})
    assert added == ["c"] and removed == ["a"]


def test_type_slug():
    assert type_slug("rds:db") == "rds-db"
    assert type_slug("elasticloadbalancing:loadbalancer") == "elasticloadbalancing-loadbalancer"


def test_added_grouped_by_type_stable_id():
    added = [
        "arn:aws:rds:us-east-1:1:db:d1",
        "arn:aws:rds:us-east-1:1:db:d2",
        "arn:aws:elasticloadbalancing:us-east-1:1:loadbalancer/app/lb/x",
    ]
    findings = build_added_findings(added, "us-east-1")
    by_id = {f.finding_id: f for f in findings}
    assert "drift-added-rds-db-us-east-1" in by_id
    assert "drift-added-elasticloadbalancing-loadbalancer-us-east-1" in by_id
    rds = by_id["drift-added-rds-db-us-east-1"]
    assert rds.severity == "info"
    assert set(rds.resource.ids) == {
        "arn:aws:rds:us-east-1:1:db:d1",
        "arn:aws:rds:us-east-1:1:db:d2",
    }
    # stability: same type+region -> same id regardless of which resources
    again = build_added_findings(["arn:aws:rds:us-east-1:1:db:d9"], "us-east-1")
    assert again[0].finding_id == "drift-added-rds-db-us-east-1"


def test_added_slug_collision_merges_into_one_finding():
    # raw type "a:b" and raw type "a-b" both slug to "a-b" -> must merge, not collide.
    added = ["arn:aws:a:us-east-1:1:b:thing1", "arn:aws:a-b:us-east-1:1:thing2"]
    findings = build_added_findings(added, "us-east-1")
    assert len(findings) == 1
    assert findings[0].finding_id == "drift-added-a-b-us-east-1"
    assert set(findings[0].resource.ids) == {
        "arn:aws:a:us-east-1:1:b:thing1",
        "arn:aws:a-b:us-east-1:1:thing2",
    }
    # no two findings share a finding_id
    ids = [f.finding_id for f in findings]
    assert len(ids) == len(set(ids))


def test_type_slug_edge_cases():
    assert type_slug("") == "unknown"
    assert type_slug(":::") == "unknown"
    assert type_slug("rds:db") == "rds-db"


def test_removed_summary_single_finding():
    f = build_removed_finding(["arn:aws:rds:us-east-1:1:db:d1", "arn:aws:s3:::b"], "us-east-1")
    assert f is not None and f.finding_id == "drift-removed-us-east-1" and f.severity == "info"
    assert set(f.resource.ids) == {"arn:aws:rds:us-east-1:1:db:d1", "arn:aws:s3:::b"}
    assert build_removed_finding([], "us-east-1") is None


def test_baseline_finding():
    f = build_baseline_finding(42, "us-east-1")
    assert f.finding_id == "drift-baseline-us-east-1" and f.severity == "info"
    assert "42" in f.title
