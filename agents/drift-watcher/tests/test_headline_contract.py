# SPDX-License-Identifier: Apache-2.0
"""drift-watcher's headline must be supported by its own findings (#297).

This agent's headline is unusual: it states resource counts rather than finding counts, and it
gets them by summing `len(f.resource.ids)`. Findings are built through `Resource.capped`, which
stores at most RESOURCE_ID_CAP ids and records the true total in `total_count` (#226), so the
id list is the wrong thing to count as soon as an account crosses the cap.
"""

from opsybots_agents.headline_audit import Claim, audit_headline, sample_finding
from opsybots_agents.schema import RESOURCE_ID_CAP

from drift_watcher.runner import _headline

REGION = "us-east-1"


def _drift(finding_id, ids, total_count=None):
    return sample_finding(finding_id=finding_id, severity="info", ids=ids, total_count=total_count)


def _affected(f):
    """What the finding says it found, which is the pre-cap total when one was recorded.

    Mirrors the dashboard's `affectedTotal` (`total_count ?? ids.length`), so the headline and
    the Affected panel cannot disagree about the same finding.
    """
    return f.resource.total_count if f.resource.total_count is not None else len(f.resource.ids)


def _claims(findings):
    added = sum(_affected(f) for f in findings if f.finding_id.startswith("drift-added-"))
    removed = sum(_affected(f) for f in findings if f.finding_id.startswith("drift-removed-"))
    return [
        Claim(label="appeared", pattern=r"(\d+) resource\(s\) appeared", expected=added),
        Claim(label="disappeared", pattern=r"(\d+) disappeared", expected=removed),
    ]


def _audit(findings):
    headline = _headline(findings, REGION, baseline=False, errors=[])
    return audit_headline(headline, findings, claims=_claims(findings)), headline


def test_headline_counts_a_small_change_set():
    findings = [
        _drift("drift-added-ec2", ["i-1", "i-2"], total_count=2),
        _drift("drift-removed-us-east-1", ["i-9"], total_count=1),
    ]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert headline == "2 resource(s) appeared, 1 disappeared in us-east-1"


def test_headline_reports_the_pre_cap_total_not_the_truncated_id_list():
    """A burst of new resources is exactly when this agent matters most, and it is also the
    only time the cap binds. Counting the stored ids understates the change by everything past
    RESOURCE_ID_CAP, so the headline gets quieter the bigger the drift is."""
    ids = [f"i-{i}" for i in range(RESOURCE_ID_CAP)]
    findings = [_drift("drift-added-ec2", ids, total_count=814)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "814 resource(s) appeared" in headline


def test_a_finding_written_before_total_count_existed_falls_back_to_its_ids():
    """total_count is None on every finding written before v0.15.0, and absent means unknown,
    never zero. The id count is the best available answer there."""
    findings = [_drift("drift-added-ec2", ["i-1", "i-2", "i-3"], total_count=None)]

    problems, headline = _audit(findings)

    assert problems == [], headline
    assert "3 resource(s) appeared" in headline


def test_no_changes_states_no_numbers():
    problems, headline = _audit([])

    assert problems == []
    assert headline == f"No resource changes in {REGION}"
