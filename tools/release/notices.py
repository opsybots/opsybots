# SPDX-License-Identifier: BUSL-1.1
"""THIRD-PARTY-NOTICES: the license texts of the third-party packages in the dashboard's zips, one file
that web.zip, web-assets.zip and jobs.zip each carry at their root, byte for byte (the Dashboard
License's section 7 says each bundle includes them; counsel's answer C10.6).

    notices.py write --pnpm-list <pnpm list --prod output> --pnpm-list-all <pnpm list output> --metafiles <dir>
                     --dashboard <dir> --out <file>
    notices.py check <out-dir>

`write` reads the two package sets the dashboard's SBOMs read, through sbom.py's own readers: the web
set (web.zip.cdx.json, for web.zip and web-assets.zip), which is pnpm's production closure with each
build tool sbom.BUNDLED_BUILD_TOOLS names and its dependencies, read from the unfiltered whole listing
(--pnpm-list-all), and the packages esbuild's metafiles say the jobs bundles hold (jobs.zip.cdx.json;
their paths are relative to --dashboard, the directory esbuild ran in). jobs.zip carries the static
assets as well, so one file covers the union.
For each package, sorted by name then version: a separator line, the header line
`name@version (declared license)`, and the text of every license or notice file the package ships,
each under its path relative to the package's directory and sorted by that path. They are found
anywhere in the directory (next, for one, ships the licenses of the code compiled into it under
dist/compiled/), except inside a nested node_modules, which holds other packages with entries of their
own, and behind a link, which is not followed. A license or notice file is one named, in any letter
case, LICENSE, LICENCE, COPYING or NOTICE, alone or followed by `-`, `.` or `_` and anything
(LICENSE-MIT, LICENSE.md, NOTICE.txt), and never one with a code extension, so a license.js or a
notice.ts is not taken for license text. The declared license is read from package.json as the SBOMs
read it (sbom.npm_declared_license).

- a package that declares a license and ships no such file says `(no license file in the package)`;
- a package with such a file and no declared license says `(no license declared)` in its header;
- a package pnpm lists but did not install says `(not installed)`. pnpm's listings name every
  platform's optional packages and install only the build platform's, and the web SBOM lists them all,
  so the notices do too: nothing of such a package is in any zip;
- a package with neither a declared license nor such a file is refused (ValueError), naming it, and so
  is one pnpm names no directory for, and one the jobs bundles hold whose directory is missing (esbuild
  read its files, so that is a wrong --dashboard or a broken tree, never a package left uninstalled):
  a bundled package never ships without its notice.

The bytes depend on the packages alone: names, versions, licenses and texts, sorted, with line endings
and a byte order mark normalized, and no path, time or listing order. The private rebuild compares the
zips it builds with the released ones byte for byte.

`check` reads the notices web.zip and jobs.zip carry and refuses every component of web.zip.cdx.json and
jobs.zip.cdx.json that has no header line in its own zip's notices, so the SBOMs and the notices cannot
drift apart. build-inside.sh runs it once both SBOMs are written; license_check.py refuses a dashboard
zip without the file, one whose copy differs from the others', and any other zip that carries one.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import sbom  # noqa: E402

NOTICES = "THIRD-PARTY-NOTICES"  # the file's name at each dashboard zip's root
SEPARATOR = "=" * 80
NOTICE_NAME = re.compile(r"(?:licen[cs]e|copying|notice)(?:[-._].*)?", re.IGNORECASE)  # matched whole
CODE_EXTENSIONS = (".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".json", ".d.ts", ".map")
NO_FILE = "(no license file in the package)"
NOT_INSTALLED = "(not installed by this build, so in none of the dashboard's zips)"
# A header line is the line after a separator: `name@version (...)`. A name or version holds no space.
HEADER = re.compile(rf"^{SEPARATOR}\n(\S+) \(", re.MULTILINE)
PREAMBLE = [
    NOTICES,
    "",
    "The third-party packages in the dashboard's zips (web.zip, web-assets.zip and jobs.zip), as their",
    "SBOMs list them. Each entry gives a package's name and version with the license its package.json",
    "declares, then the text of each license and notice file the package ships, under its path in the",
    'package. A package marked "not installed" is listed by the SBOMs but was not installed by the',
    "build, so no zip holds it.",
]
CHECKED = (("web.zip", "web.zip.cdx.json"), ("jobs.zip", "jobs.zip.cdx.json"))  # each SBOM with its zip


def packages(
    pnpm_list: list[dict], metafiles: list[dict], dashboard: Path, *,
    pnpm_list_all: list[dict], tools: tuple[str, ...] = sbom.BUNDLED_BUILD_TOOLS,
) -> dict[tuple[str, str], tuple[list[Path], list[Path]]]:
    """The union of the web SBOM's and the jobs SBOM's package sets: each (name, version) with the
    directories pnpm's listings name for it and the directories the jobs bundles read it from (either
    list may be empty)."""
    found: dict[tuple[str, str], tuple[list[Path], list[Path]]] = {}
    for key, path in sbom.web_packages(pnpm_list, pnpm_list_all=pnpm_list_all, tools=tools).items():
        found.setdefault(key, ([], []))
        if path:
            found[key][0].append(Path(path))
    dirs, _ = sbom.jobs_packages(metafiles)
    for key, rel in dirs.items():
        found.setdefault(key, ([], []))[1].append(Path(dashboard) / rel)
    return found


def is_notice_file(name: str) -> bool:
    """A license or notice file's name (module docstring): the whole name, in any letter case, and no
    code extension."""
    return NOTICE_NAME.fullmatch(name) is not None and not name.lower().endswith(CODE_EXTENSIONS)


def _text(raw: bytes) -> str:
    """A license file's text: UTF-8 (Latin-1 when it is not), no byte order mark, LF line endings, no
    blank lines before it and no trailing whitespace after it."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = raw.decode("latin-1")
    text = text.removeprefix("\ufeff").replace("\r\n", "\n").replace("\r", "\n")
    return text.lstrip("\n").rstrip()


def _license_files(directory: Path) -> list[tuple[str, str]]:
    """Every license or notice file under `directory`, as (path relative to it, text), sorted by path:
    nested node_modules directories and links to directories are not entered."""
    found: list[str] = []

    def walk(d: Path, rel: tuple[str, ...]) -> None:
        for p in d.iterdir():
            if p.is_dir():
                if not p.is_symlink() and p.name != "node_modules":
                    walk(p, rel + (p.name,))
            elif is_notice_file(p.name) and p.is_file():
                found.append("/".join(rel + (p.name,)))

    walk(directory, ())
    return [(path, _text((directory / path).read_bytes())) for path in sorted(found)]


def build(
    pnpm_list: list[dict], metafiles: list[dict], dashboard: Path, *,
    pnpm_list_all: list[dict], tools: tuple[str, ...] = sbom.BUNDLED_BUILD_TOOLS,
) -> bytes:
    """The THIRD-PARTY-NOTICES bytes for these inputs. Raises ValueError for a package with no directory
    to read, a bundled package whose directory is missing, or a package with neither a license file nor
    a declared license, naming every such package, and for a build tool the dashboard does not depend on."""
    lines = list(PREAMBLE)
    unread: list[str] = []
    unbundled: list[str] = []
    unlicensed: list[str] = []
    found = packages(pnpm_list, metafiles, dashboard, pnpm_list_all=pnpm_list_all, tools=tools)
    for (name, version), (listed_dirs, bundled_dirs) in sorted(found.items()):
        ident = f"{name}@{version}"
        if any(not d.is_dir() for d in bundled_dirs):
            unbundled.append(ident)
            continue
        candidates = listed_dirs + bundled_dirs
        if not candidates:
            unread.append(ident)
            continue
        # Every candidate holds the same package; the first that exists, in path order, is read. Only a
        # package pnpm's listing alone names can be missing: the build did not install it.
        directory = next((d for d in sorted(candidates) if d.is_dir()), None)
        if directory is None:
            lines += ["", SEPARATOR, f"{ident} (not installed)", "", NOT_INSTALLED]
            continue
        declared = sbom.npm_declared_license(directory / "package.json")
        files = _license_files(directory)
        if declared is None and not files:
            unlicensed.append(ident)
            continue
        lines += ["", SEPARATOR, f"{ident} ({declared or 'no license declared'})", ""]
        if not files:
            lines.append(NO_FILE)
        for i, (file_name, text) in enumerate(files):
            lines += ([""] if i else []) + [f"--- {file_name} ---", text]
    problems = []
    if unread:
        problems.append(f"pnpm list names no directory to read: {', '.join(unread)}")
    if unbundled:
        problems.append(f"the jobs bundles hold it but its directory is missing (a wrong --dashboard?): {', '.join(unbundled)}")
    if unlicensed:
        problems.append(f"neither a license file nor a declared license: {', '.join(unlicensed)}")
    if problems:
        raise ValueError("; ".join(problems))
    return ("\n".join(lines) + "\n").encode()


def listed(text: str) -> set[str]:
    """Every `name@version` a header line of these notices names."""
    return set(HEADER.findall(text))


def check(out_dir: Path) -> list[str]:
    """Every component of web.zip.cdx.json and jobs.zip.cdx.json under `out_dir` with no header line in
    the notices its own zip carries, one line each; empty when all is well."""
    found = []
    for zip_name, sbom_name in CHECKED:
        z, s = Path(out_dir) / zip_name, Path(out_dir) / sbom_name
        if not z.is_file():
            found.append(f"{zip_name}: missing, so {sbom_name} cannot be checked")
            continue
        if not s.is_file():
            found.append(f"{sbom_name}: missing")
            continue
        with zipfile.ZipFile(z) as zf:
            if NOTICES not in zf.namelist():
                found.append(f"{zip_name}: no {NOTICES} at its root to check {sbom_name} against")
                continue
            have = listed(zf.read(NOTICES).decode())
        components = json.loads(s.read_text()).get("components") or []
        idents = {f"{c.get('name')}@{c.get('version')}" for c in components}
        found += [f"{sbom_name}: {i} has no header line in {zip_name}'s {NOTICES}" for i in sorted(idents - have)]
    return found


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write or check the dashboard zips' THIRD-PARTY-NOTICES.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    w = sub.add_parser("write")
    w.add_argument("--pnpm-list", required=True, type=Path, help="pnpm list --prod --depth Infinity --json")
    w.add_argument(
        "--pnpm-list-all", required=True, type=Path,
        help="pnpm list --depth Infinity --json, unfiltered: the build tools' subtrees are read from it, as sbom.py web reads them",
    )
    w.add_argument("--metafiles", required=True, type=Path)
    w.add_argument("--dashboard", required=True, type=Path)
    w.add_argument("--out", required=True, type=Path)
    c = sub.add_parser("check")
    c.add_argument("out_dir", type=Path)
    a = ap.parse_args(argv)
    if a.cmd == "write":
        try:
            data = build(
                json.loads(a.pnpm_list.read_text()), sbom.load_metafiles(a.metafiles), a.dashboard,
                pnpm_list_all=json.loads(a.pnpm_list_all.read_text()),
            )
        except ValueError as e:
            print(f"::error::notices: {e}")
            return 1
        a.out.write_bytes(data)
        print(f"{a.out}: {len(listed(data.decode()))} packages, {len(data)} bytes")
        return 0
    found = check(a.out_dir)
    for p in found:
        print(f"::error::notices: {p}")
    if not found:
        print(f"web.zip and jobs.zip: every SBOM component has its {NOTICES} entry")
    return 1 if found else 0


if __name__ == "__main__":
    raise SystemExit(main())
