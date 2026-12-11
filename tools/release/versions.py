# SPDX-License-Identifier: BUSL-1.1
"""Product versions, version lines and support periods (customer-edition release engineering spec 4.1).

A version is canonical `vX.Y.Z` with no suffix and no leading zeros, ordered numerically by
(X, Y, Z), so 0.10 follows 0.9. Its line is `X.Y`. Every `X.0` line with X >= 1 is an LTS line,
supported for 3 years from its first release; every other line with X >= 1 is an interim line,
supported until the next line ships; a `0.Y` line carries no support period at all.

`supportEndsOn` is the LAST supported day, inclusive. An interim line's is the first release date of
the next line (the smallest published line greater than it), so a patch released the day the next
line ships is still inside support. 29 February plus three years is 28 February.

Standard library only, like everything in tools/release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

VERSION_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
LINE_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
LTS_YEARS = 3


@dataclass(frozen=True, order=True)
class Line:
    major: int
    minor: int

    @classmethod
    def parse(cls, text: str) -> "Line":
        m = LINE_RE.fullmatch(text)
        if not m:
            raise ValueError(f"not a version line (X.Y): {text!r}")
        return cls(int(m.group(1)), int(m.group(2)))

    def __str__(self) -> str:
        return f"{self.major}.{self.minor}"

    @property
    def lts(self) -> bool:
        return self.major >= 1 and self.minor == 0

    @property
    def support_kind(self) -> str:
        """"lts", "interim" or "none" (a 0.Y line)."""
        if self.major == 0:
            return "none"
        return "lts" if self.minor == 0 else "interim"

    @property
    def anchor(self) -> str:
        """The release page's anchor for this line: #line-X-Y (spec 4.9, 4.13)."""
        return f"line-{self.major}-{self.minor}"


@dataclass(frozen=True, order=True)
class Version:
    major: int
    minor: int
    patch: int

    @classmethod
    def parse(cls, text: str) -> "Version":
        m = VERSION_RE.fullmatch(text)
        if not m:
            raise ValueError(f"not a canonical version (vX.Y.Z, no suffix, no leading zeros): {text!r}")
        return cls(int(m.group(1)), int(m.group(2)), int(m.group(3)))

    def __str__(self) -> str:
        return f"v{self.major}.{self.minor}.{self.patch}"

    @property
    def line(self) -> Line:
        return Line(self.major, self.minor)

    @property
    def starts_line(self) -> bool:
        """True for X.Y.0, the release that cuts a line (kind "feature")."""
        return self.patch == 0


def is_canonical(text: str) -> bool:
    return VERSION_RE.fullmatch(text) is not None


def add_years(day: date, years: int) -> date:
    """`day` plus `years` calendar years, with 29 February becoming 28 February."""
    try:
        return day.replace(year=day.year + years)
    except ValueError:
        return day.replace(year=day.year + years, day=28)


@dataclass(frozen=True)
class SupportPeriod:
    kind: str  # "lts" | "interim" | "none"
    ends_on: date | None  # None: open (the newest interim line) or no period (kind "none")

    @property
    def open(self) -> bool:
        return self.kind != "none" and self.ends_on is None

    def covers(self, day: date) -> bool:
        if self.kind == "none":
            return False
        return self.ends_on is None or day <= self.ends_on


def support_period(line: Line, first_released_on: date, next_line_first_released_on: date | None) -> SupportPeriod:
    """The support period of `line`, from its own first release date and, for an interim line, the
    first release date of the next published line (None while it is the newest)."""
    if line.support_kind == "none":
        return SupportPeriod("none", None)
    if line.support_kind == "lts":
        return SupportPeriod("lts", add_years(first_released_on, LTS_YEARS))
    return SupportPeriod("interim", next_line_first_released_on)


def next_line_first_release(line: Line, first_released: dict[Line, date]) -> date | None:
    """The first release date of the smallest published line greater than `line`."""
    later = sorted(other for other in first_released if other > line)
    return first_released[later[0]] if later else None
