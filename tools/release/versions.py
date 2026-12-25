# SPDX-License-Identifier: Apache-2.0
"""Product versions and version lines (customer-edition release engineering spec 4.1, open source v2
design, section 6).

A version is canonical `vX.Y.Z` with no suffix and no leading zeros, ordered numerically by
(X, Y, Z), so 0.10 follows 0.9. Its line is `X.Y`. Only the newest line gets fixes: a line's support ends
on the day the next one ships (the smallest published line greater than it), and there is no long-term
line.

Standard library only, like everything in tools/release.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date

VERSION_RE = re.compile(r"^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")
LINE_RE = re.compile(r"^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$")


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


def next_line_first_release(line: Line, first_released: dict[Line, date]) -> date | None:
    """The first release date of the smallest published line greater than `line`."""
    later = sorted(other for other in first_released if other > line)
    return first_released[later[0]] if later else None
