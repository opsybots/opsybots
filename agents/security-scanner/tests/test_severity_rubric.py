# SPDX-License-Identifier: Apache-2.0
"""The rubric must place every finding class this agent emits (#451).

`sec-guardduty-features` was added by #386 and the rubric was never updated, so the
model resolved it against whichever adjacent phrase it latched onto and cited the
rubric as authority for both answers: "rubric maps detection-coverage gaps to medium"
on one run and "rubric places detection-coverage gaps at info" on the next. It graded
`info` on 34 of 36 real runs, two levels below its draft and below its golden band,
because the `info` line read "detection coverage maps" and this finding is a GuardDuty
finding about detection coverage.

These are text assertions, which is all that can be checked without Bedrock. They do
not prove the model grades it correctly; they prove the rubric still answers the
question, so the ambiguity cannot come back silently.
"""

from security_scanner.agent import SYSTEM_PROMPT


def _rubric_line(level: str) -> str:
    """The rubric bullet for `level`, unwrapped to one line."""
    body = SYSTEM_PROMPT.split(f"- {level}:", 1)[1]
    for nxt in ("- critical:", "- high:", "- medium:", "- low:", "- info:", "\n\n"):
        body = body.split(nxt, 1)[0]
    return " ".join(body.split())


class TestDetectionSourcesAreScored:
    def test_the_medium_line_places_disabled_guardduty_detection_sources(self):
        line = _rubric_line("medium")

        assert "GuardDuty" in line
        assert "Runtime Monitoring" in line

    def test_it_sits_with_its_siblings(self):
        """Config recorder and Access Analyzer are the same class: detector not fully on."""
        line = _rubric_line("medium")

        assert "Config recorder" in line
        assert "Access Analyzer" in line

    def test_the_info_line_no_longer_claims_detection_coverage_generally(self):
        """`detection coverage maps` captured this finding by accident."""
        line = _rubric_line("info")

        assert "detection coverage maps" not in line

    def test_the_info_line_still_places_the_coverage_gap_report(self):
        line = _rubric_line("info")

        assert "coverage-gap" in line


class TestTheRubricStaysUnambiguous:
    def test_no_severity_level_claims_guardduty_detection_sources_twice(self):
        """Two lines matching one finding is what let the model answer either way."""
        claiming = [
            level
            for level in ("critical", "high", "medium", "low", "info")
            if "Runtime Monitoring" in _rubric_line(level)
        ]

        assert claiming == ["medium"]

    def test_the_low_line_places_buckets_that_accept_sse_c(self):
        """One line only, and the base: a sensitive bucket name is raised afterwards, in code."""
        claiming = [
            level
            for level in ("critical", "high", "medium", "low", "info")
            if "SSE-C" in _rubric_line(level)
        ]

        assert claiming == ["low"]

    def test_the_high_line_places_a_region_with_no_guardduty(self):
        """High, not medium: no detector must rank above one with optional sources off."""
        claiming = [
            level
            for level in ("critical", "high", "medium", "low", "info")
            if "GuardDuty not enabled" in _rubric_line(level)
        ]

        assert claiming == ["high"]

    def test_the_medium_line_places_a_region_with_no_config(self):
        """The same tier as a recorder that is not recording, which leaves the same gap."""
        assert "Config not enabled" in _rubric_line("medium")
        # However it is worded, no other level may speak about Config.
        claiming = [
            level
            for level in ("critical", "high", "medium", "low", "info")
            if "Config" in _rubric_line(level)
        ]

        assert claiming == ["medium"]


def _claiming(phrase: str) -> list[str]:
    return [
        level
        for level in ("critical", "high", "medium", "low", "info")
        if phrase in _rubric_line(level)
    ]


class TestAnAccountWithNoMultiRegionRecordIsCritical:
    """`sec-cloudtrail-no-multiregion` had no line of its own. Once its description named the
    single-region trail an account does have, 5 of 6 real reviews read it as the medium line's
    trail that is missing controls, two levels under its draft."""

    def test_the_critical_line_places_it_whatever_other_trails_exist(self):
        assert _claiming("no multi-region CloudTrail trail recording any management events") == [
            "critical"
        ]
        assert "single-region or data-events trail" in _rubric_line("critical")

    def test_a_trail_that_is_missing_a_control_stays_medium(self):
        assert _claiming("CloudTrail trail missing log file validation") == ["medium"]

    def test_a_trail_that_records_only_writes_stays_medium(self):
        """Without "any" above and this line, 10 of 12 real reviews graded a write-only trail
        critical, where all 12 with the earlier prompt had graded it medium."""
        assert _claiming("recording only read or only write management events") == ["medium"]


class TestEveryDraftIsARubricBase:
    """A scanner drafts the base its rubric line names, and a sensitive name is added in code on
    both paths, so a line may not grade by the name itself (test_encryption.py and
    test_data_exposure.py pin the grades both paths then show)."""

    def test_s3_versioning_is_graded_by_the_count_whatever_the_bucket_name(self):
        """Without the medium line the review could take a 25-bucket draft back to low."""
        from security_scanner.scanners.encryption import MANY_UNVERSIONED_BUCKETS as many

        assert _claiming(f"S3 missing versioning on {many} or more buckets") == ["medium"]
        assert _claiming(f"S3 missing versioning on fewer than {many} buckets") == ["low"]
        assert _claiming("S3 missing versioning") == ["medium", "low"]
        assert "sensitive-data signal" not in _rubric_line("low")

    def test_an_unused_default_vpc_has_its_own_line(self):
        """At info, the practice "Every VPC records flow logs" would pass."""
        assert _claiming("VPC without flow logs in production region") == ["high"]
        assert _claiming("no flow logs on a region's unused default VPC alone") == ["low"]

    def test_rds_deletion_protection_has_one_line_whatever_the_tags(self):
        assert _claiming("DeletionProtection") == ["medium"]
        assert "regulated data" not in _rubric_line("high")

    def test_rds_backups_off_and_short_retention_have_a_line_each(self):
        """The old line, "RDS without backups", left a retention of 1 to 6 days to inference."""
        assert _claiming("automated backups off (retention 0)") == ["high"]
        assert _claiming("backup retention of 1 to 6 days") == ["medium"]
        assert _claiming("RDS without backups") == []

    def test_public_snapshots_and_public_data_bearing_policies_are_critical(self):
        assert _claiming("EBS or RDS snapshots publicly restorable") == ["critical"]
        assert _claiming("secret, queue, topic or file system public") == ["critical"]

    def test_public_images_and_code_are_high(self):
        assert _claiming("public AMIs") == ["high"]
        assert _claiming("Lambda function, Lambda layer or ECR repository public") == ["high"]

    def test_a_policy_shared_with_another_account_is_medium(self):
        assert _claiming("shared with another account but not public") == ["medium"]
