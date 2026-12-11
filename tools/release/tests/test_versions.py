# SPDX-License-Identifier: BUSL-1.1
import json
from datetime import date
from pathlib import Path

import pytest

from versions import Line, Version, add_years, is_canonical, next_line_first_release, support_period

FIXTURE = Path(__file__).parent / "fixtures" / "support-dates.json"


@pytest.mark.parametrize("text", ["v0.36.0", "v1.0.0", "v1.10.3", "v10.0.12"])
def test_canonical_versions_parse(text):
    assert str(Version.parse(text)) == text


@pytest.mark.parametrize(
    "text", ["0.36.0", "v0.36", "v0.36.0-rc1", "v01.0.0", "v1.00.0", "v1.0.00", "V1.0.0", "v1.0.0 ", "v1.0.0\n", ""]
)
def test_anything_else_is_refused(text):
    assert not is_canonical(text)
    with pytest.raises(ValueError):
        Version.parse(text)


@pytest.mark.parametrize("text", ["1.0\n", "1.0 ", "01.0", "1", "1.0.0", ""])
def test_a_line_that_is_not_exactly_x_y_is_refused(text):
    with pytest.raises(ValueError):
        Line.parse(text)


def test_versions_order_numerically_not_as_text():
    assert Version.parse("v0.9.0") < Version.parse("v0.10.0")
    assert Version.parse("v1.9.3") < Version.parse("v1.10.0")
    assert Line.parse("0.9") < Line.parse("0.10")
    assert sorted(["v1.10.0", "v1.9.0", "v1.9.10", "v1.9.2"], key=Version.parse) == [
        "v1.9.0", "v1.9.2", "v1.9.10", "v1.10.0"
    ]


def test_a_version_knows_its_line_and_whether_it_cuts_one():
    v = Version.parse("v1.2.3")
    assert str(v.line) == "1.2"
    assert not v.starts_line
    assert Version.parse("v1.2.0").starts_line


@pytest.mark.parametrize(
    ("line", "kind", "anchor"),
    [("0.36", "none", "line-0-36"), ("1.0", "lts", "line-1-0"), ("1.1", "interim", "line-1-1"), ("2.0", "lts", "line-2-0")],
)
def test_line_kinds_and_anchors(line, kind, anchor):
    assert Line.parse(line).support_kind == kind
    assert Line.parse(line).anchor == anchor
    assert Line.parse(line).lts == (kind == "lts")


def test_29_february_plus_three_years_is_28_february():
    assert add_years(date(2028, 2, 29), 3) == date(2031, 2, 28)
    assert add_years(date(2028, 2, 28), 3) == date(2031, 2, 28)
    assert add_years(date(2028, 3, 1), 3) == date(2031, 3, 1)


def _d(text):
    return None if text is None else date.fromisoformat(text)


@pytest.mark.parametrize("case", json.loads(FIXTURE.read_text())["cases"], ids=lambda c: c["line"])
def test_the_shared_fixture(case):
    """The same file tools/dashboard/lib/license/support-period.test.ts reads."""
    period = support_period(
        Line.parse(case["line"]), _d(case["firstReleasedOn"]), _d(case["nextLineFirstReleasedOn"])
    )
    assert period.kind == case["kind"]
    if case["supportEndsOn"] == "absent":
        assert period.kind == "none" and period.ends_on is None
    else:
        assert period.ends_on == _d(case["supportEndsOn"])


def test_an_interim_line_covers_the_day_the_next_line_ships_and_not_the_day_after():
    period = support_period(Line.parse("1.1"), date(2027, 4, 1), date(2027, 7, 1))
    assert period.covers(date(2027, 7, 1))
    assert not period.covers(date(2027, 7, 2))


def test_the_newest_interim_line_is_open():
    period = support_period(Line.parse("1.2"), date(2027, 7, 1), None)
    assert period.open and period.covers(date(2099, 1, 1))


def test_an_lts_line_stays_supported_after_newer_lines_ship():
    first = {Line.parse("1.0"): date(2027, 1, 15), Line.parse("1.1"): date(2027, 4, 1), Line.parse("2.0"): date(2028, 1, 10)}
    lts = support_period(Line.parse("1.0"), first[Line.parse("1.0")], next_line_first_release(Line.parse("1.0"), first))
    assert lts.covers(date(2029, 6, 1))
    assert not lts.covers(date(2030, 1, 16))


def test_a_0_x_line_has_no_support_period():
    period = support_period(Line.parse("0.36"), date(2026, 10, 8), None)
    assert period.kind == "none" and not period.open and not period.covers(date(2026, 10, 8))


def test_the_next_line_is_the_smallest_greater_published_line():
    first = {Line.parse("1.1"): date(2027, 4, 1), Line.parse("1.10"): date(2028, 1, 1), Line.parse("1.2"): date(2027, 7, 1)}
    assert next_line_first_release(Line.parse("1.1"), first) == date(2027, 7, 1)
    assert next_line_first_release(Line.parse("1.10"), first) is None
