# SPDX-License-Identifier: BUSL-1.1
"""Refuse a first-party source map in a zip the dashboard ships (G spec 12.3, decision A13).

The dashboard's source stays private, but its compiled bundle (web.zip, web-assets.zip and jobs.zip)
is publicly downloadable from v1.0.0. A source map would carry the original TypeScript into it, as a
`.map` file or as an inline `sourceMappingURL=data:` comment. Today neither exists; this keeps it so.

Two things are allowed on purpose. A dangling relative reference (`//# sourceMappingURL=chunk.js.map`
with no map in the zip) is what Next's server chunks end with while OpenNext copies none of the maps,
so refusing it would fail every release build. And third-party code under node_modules is out of
scope: its maps and comments are its authors' to ship.

The inline pattern matches a comment line only. The same words inside a code string are not a source
map, and the check must not trip on them.

Two limits, stated rather than hidden. Only `.js`, `.mjs`, `.cjs` and `.css` members (in any letter
case) are read for an inline map, so one in any other kind of file is not seen, although G spec A13 says
"any file". And the comment anchor is the start of a line, so an inline map that follows code on the
same line (`x();//# sourceMappingURL=data:...`) is missed; the bundlers in the build write it on a line
of its own.

A `.map` member (in any letter case) is refused by name, whatever it holds, wherever it sits except
under a directory named exactly `node_modules`, which is exempt as above.
"""

from __future__ import annotations

import re
import zipfile

SCANNED = (".js", ".mjs", ".cjs", ".css")
INLINE = re.compile(rb"(?m)^[ \t]*(?://|/\*)[#@][ \t]*sourceMappingURL=data:")


def _first_party(name: str) -> bool:
    return "node_modules" not in name.split("/")


def problems(zf: zipfile.ZipFile, label: str) -> list[str]:
    """Every first-party source map in `zf`, one problem each, in name order."""
    out: list[str] = []
    for name in sorted(zf.namelist()):
        if name.endswith("/") or not _first_party(name):
            continue
        lower = name.lower()
        if lower.endswith(".map"):
            out.append(f"{label}: {name} is a source map")
        elif lower.endswith(SCANNED) and INLINE.search(zf.read(name)):
            out.append(f"{label}: {name} carries an inline source map")
    return out
