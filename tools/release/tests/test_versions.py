# SPDX-License-Identifier: Apache-2.0
from datetime import date

import pytest

from versions import Line, Version, is_canonical, next_line_first_release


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


@pytest.mark.parametrize(("line", "anchor"), [("0.36", "line-0-36"), ("1.10", "line-1-10"), ("2.0", "line-2-0")])
def test_a_lines_anchor(line, anchor):
    assert Line.parse(line).anchor == anchor


def test_the_next_line_is_the_smallest_greater_published_line():
    first = {Line.parse("1.1"): date(2027, 4, 1), Line.parse("1.10"): date(2028, 1, 1), Line.parse("1.2"): date(2027, 7, 1)}
    assert next_line_first_release(Line.parse("1.1"), first) == date(2027, 7, 1)
    assert next_line_first_release(Line.parse("1.10"), first) is None
