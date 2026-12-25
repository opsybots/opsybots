# SPDX-License-Identifier: Apache-2.0
"""A roll-up's evidence must record the severity mix that decided its grade (#390).

Findings are immutable output and no run stores a draft severity, so `evidence.raw` is the
whole audit trail for why a finding got the grade it did. All three `*-minor-*` roll-ups
grade on the tier mix inside the bucket, and none of them recorded it: a single grouped
finding dropping medium to low flipped the draft while `total` / `controls` / `units` stayed
put, so a stored run looked byte-identical when the deciding input had actually moved.
"""

from __future__ import annotations

from threat_scanner.scanners.controls import scan_securityhub_controls
from threat_scanner.scanners.threats import scan_guardduty_threats
from threat_scanner.scanners.vulnerabilities import _minor_summary

from test_controls import _FakeSH
from test_threats import _FakeGD, _gd_finding


def _only(findings, fid):
    return next(f for f in findings if f.finding_id == fid)


class TestGuardDutyRollup:
    def _scan(self, scores):
        ids = [f"f-{i}" for i in range(len(scores))]
        gd = _FakeGD(
            finding_ids=ids,
            findings=[
                _gd_finding(i, "Recon:EC2/Portscan", s, instance=f"i-{i}")
                for i, s in zip(ids, scores)
            ],
        )
        return _only(scan_guardduty_threats("us-east-1", gd), "threat-gd-minor-us-east-1")

    def test_the_mix_that_produced_a_medium_is_recorded(self):
        f = self._scan([5.0, 2.0, 2.0])  # one medium, two low

        assert f.severity == "medium"
        assert f.evidence.raw["by_severity"] == {"medium": 1, "low": 2}

    def test_the_mix_that_produced_a_low_is_recorded(self):
        f = self._scan([2.0, 2.0, 2.0])

        assert f.severity == "low"
        assert f.evidence.raw["by_severity"] == {"medium": 0, "low": 3}

    def test_losing_the_only_medium_is_visible_in_evidence(self):
        """The #390 case: the draft flips while `total` stays put."""
        before = self._scan([5.0, 2.0, 2.0])
        after = self._scan([2.0, 2.0, 2.0])

        assert (before.severity, after.severity) == ("medium", "low")
        assert before.evidence.raw["total"] == after.evidence.raw["total"]
        assert before.evidence.raw["by_severity"] != after.evidence.raw["by_severity"]

    def test_the_existing_evidence_keys_are_kept(self):
        f = self._scan([2.0, 2.0])

        assert f.evidence.raw["total"] == 2
        assert f.evidence.raw["top_types"] == [{"type": "Recon:EC2/Portscan", "count": 2}]


class TestSecurityHubRollup:
    def _scan(self, sevs):
        sh = _FakeSH(
            findings=[
                {
                    "Id": f"c-{i}",
                    "GeneratorId": f"control-{i}",
                    "Title": f"control {i}",
                    "Description": "d",
                    "Severity": {"Label": s.upper(), "Normalized": 40},
                    "Compliance": {"Status": "FAILED"},
                    "ProductName": "Security Hub",
                    "Resources": [{"Id": f"arn:res:{i}"}],
                }
                for i, s in enumerate(sevs)
            ]
        )
        return _only(scan_securityhub_controls("us-east-1", sh), "threat-control-minor-us-east-1")

    def test_the_mix_that_produced_a_medium_is_recorded(self):
        f = self._scan(["medium", "low", "low"])

        assert f.severity == "medium"
        assert f.evidence.raw["by_severity"] == {"medium": 1, "low": 2}

    def test_the_mix_that_produced_a_low_is_recorded(self):
        f = self._scan(["low", "low"])

        assert f.severity == "low"
        assert f.evidence.raw["by_severity"] == {"medium": 0, "low": 2}

    def test_the_control_count_is_kept(self):
        f = self._scan(["low", "low"])

        assert f.evidence.raw["controls"] == 2


class TestVulnerabilityRollup:
    def test_the_low_count_is_recorded_so_low_is_separable_from_info(self):
        """`severity_from_counts` falls medium -> low -> info, so `low` decides the last step."""
        low = _minor_summary("us-east-1", "ec2", ["i-1"], {"medium": 0, "low": 4})
        info = _minor_summary("us-east-1", "ec2", ["i-2"], {"medium": 0, "low": 0})

        assert (low.severity, info.severity) == ("low", "info")
        assert low.evidence.raw["by_severity"] != info.evidence.raw["by_severity"]

    def test_the_mix_that_produced_a_medium_is_recorded(self):
        f = _minor_summary("us-east-1", "ec2", ["i-1"], {"medium": 3, "low": 9})

        assert f.severity == "medium"
        assert f.evidence.raw["by_severity"] == {"medium": 3, "low": 9}

    def test_the_unit_count_is_kept(self):
        f = _minor_summary("us-east-1", "ec2", ["i-1", "i-2"], {"medium": 1, "low": 0})

        assert f.evidence.raw["units"] == 2
