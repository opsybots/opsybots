# SPDX-License-Identifier: BUSL-1.1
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
