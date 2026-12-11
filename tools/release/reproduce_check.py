# SPDX-License-Identifier: BUSL-1.1
"""The verdict reproduce.sh reaches (customer-edition release engineering spec 4.8).

reproduce.sh rebuilds a published release in a clone at its tag and hands this module the published
records and the rebuilt files. The script never decides anything itself, so "reproduced" cannot mean
"nothing was compared":

  * every record must be for this version and this commit;
  * every signed artifact the clone's layout names (layout.artifacts) must be present in the record
    that is supposed to hold it: the dashboard's in the private record before v1.0.0, everything
    else (and the dashboard from v1.0.0) in the public one;
  * agent, function and jobs zips must match the record's unsignedSha256 byte for byte, and the web
    zip must match the published unsigned web.zip after compare_web.py blanks its named per-build fields,
    once that published web.zip is shown to be the record's (its sha256 is the record's unsignedSha256);
  * templates and the web assets are not rebuilt here and are listed as skipped, any other kind is a
    failure, an artifact the layout does not know is a failure, and a run that compared nothing fails.

    reproduce_check.py records --version vX.Y.Z --commit <sha> --record <file> [--record <file>]
    reproduce_check.py compare --version vX.Y.Z --commit <sha> --clone <dir> --record <file> [--record <file>]
                               --base-url <url> [--published-web <file>]
    reproduce_check.py against-build --clone <dir> --reference <dir>

`compare` reads the rebuilt files from <clone>/dist/release and the layout from <clone>; this module
itself is the one in the checkout reproduce.sh runs from, never the clone's.

`against-build` is the mirror's rebuild check (customer-edition G spec 4.8): no record is involved, it
compares the files a rebuild wrote under <clone>/dist/release with another build of the same commit
under <reference> (the release run's own builds), artifact by artifact. It fails when either side
holds a file the clone's layout does not name or lacks one it does (a build's top-level
build-manifest.json is the one file it ignores), when an artifact, or the directory it is in, is a
symlink, when a file cannot be read, when a path it was given does not exist, and when nothing was
compared.

A clone without tools/dashboard is the public tree, whose dashboard source is not published (G spec
12.5): there the rebuild holds the agents build only. `against-build` compares the artifacts whose
build directory is agents (the agents and the template functions) and checks only that directory's
files. `compare` does the same: a record's dashboard artifacts (dashboard-web, dashboard-jobs and
dashboard-assets) are listed as skipped with the reason "source not in this repository", never
compared and never counted as compared, and the layout's dashboard artifacts are not expected in the
records. With tools/dashboard present nothing changes: a missing dashboard build still fails.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
import tempfile
import urllib.request
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import compare_web  # noqa: E402
import layout  # noqa: E402
from versions import is_canonical  # noqa: E402

REBUILT_KINDS = ("agent", "function", "dashboard-jobs")  # byte for byte against unsignedSha256
WEB_KIND = "dashboard-web"  # through compare_web.py
SKIPPED_KINDS = ("dashboard-assets", "template")  # not rebuilt here
DASHBOARD_KINDS = ("dashboard-web", "dashboard-jobs", "dashboard-assets")  # built from tools/dashboard
AGENTS_BUILD_DIR = "agents"  # the build directory of the agents and the template functions
BUCKETS = ("public", "private")


@dataclass
class Report:
    lines: list[str] = field(default_factory=list)
    failed: int = 0
    compared: int = 0
    skipped: int = 0

    @property
    def ok(self) -> bool:
        return self.failed == 0 and self.compared > 0

    def fail(self, text: str) -> None:
        self.lines.append(f"FAIL {text}")
        self.failed += 1


def record_problems(records: list[dict], version: str, commit: str) -> list[str]:
    """Ways a fetched record cannot be this release's: another version, another commit, no bucket."""
    out = []
    for rec in records:
        bucket = rec.get("bucket")
        where = f"the {bucket} record"
        if bucket not in BUCKETS:
            out.append(f"a record names bucket {bucket!r}, not one of {', '.join(BUCKETS)}")
        if rec.get("version") != version:
            out.append(f"{where} is for version {rec.get('version')!r}, not {version!r}")
        if rec.get("commit") != commit:
            out.append(f"{where} was built from commit {rec.get('commit')!r}, but {version} is commit {commit}")
    return out


def expected_bucket(art: layout.Artifact, version: str) -> str:
    """Which record holds this signed artifact: the dashboard's files are private before v1.0.0."""
    return "private" if art.key_dir == "dashboard" and not layout.dashboard_is_public(version) else "public"


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compare_records(
    records: list[dict],
    artifacts: list[layout.Artifact],
    version: str,
    built_root: Path,
    fetch_web: Callable[[dict, dict], Path],
    web_diffs: Callable[[Path, Path], list[str]],
    *,
    dashboard_source: bool = True,
) -> Report:
    """Compare every artifact in `records` with the rebuilt file under `built_root` (the clone's
    dist/release), then check every artifact in `artifacts` was found where it belongs.

    Without the dashboard's source (`dashboard_source` False: the public tree, G spec 12.5) the
    dashboard was not rebuilt, so a record's dashboard artifact is skipped with that reason instead
    of compared, and only the other artifacts are expected in the records."""
    report = Report()
    by_name = {a.name: a for a in artifacts}
    found: dict[str, set[str]] = {b: set() for b in BUCKETS}
    for rec in records:
        bucket = rec.get("bucket")
        for art in rec.get("artifacts", []):
            name, kind = art.get("name"), art.get("kind")
            # Before the SKIPPED_KINDS test: dashboard-assets is in both, and is reported once, here.
            if not dashboard_source and kind in DASHBOARD_KINDS:
                report.lines.append(f"skip {name} ({kind}: source not in this repository)")
                report.skipped += 1
                continue
            if kind in SKIPPED_KINDS:
                report.lines.append(f"skip {name} ({kind}: not rebuilt here)")
                report.skipped += 1
                continue
            if kind not in REBUILT_KINDS + (WEB_KIND,):
                report.fail(f"{name}: unknown kind {kind!r}")
                continue
            wanted = by_name.get(name)
            if wanted is None or wanted.kind != kind:
                report.fail(f"{name}: not an artifact of this commit's layout")
                continue
            if bucket in found:
                found[bucket].add(name)
            if bucket != expected_bucket(wanted, version):
                report.fail(f"{name}: found in the {bucket} record, expected in the {expected_bucket(wanted, version)} record")
            built = built_root / wanted.build_dir / wanted.build_file
            if not built.is_file():
                report.fail(f"{name}: no rebuilt file at {built}")
                continue
            if kind == WEB_KIND:
                try:
                    published = fetch_web(rec, art)
                    # The fetched zip must be the one the record names before it means anything to
                    # compare the rebuild with it.
                    published_sha = sha256_file(published)
                    if published_sha != art.get("unsignedSha256"):
                        report.fail(
                            f"{name}: the published web.zip is {published_sha}, but the record's unsignedSha256 is "
                            f"{art.get('unsignedSha256')}"
                        )
                        continue
                    diffs = web_diffs(built, published)
                except (OSError, KeyError, ValueError, zipfile.BadZipFile) as e:
                    report.fail(f"{name}: the web zip could not be compared: {e}")
                    continue
                if diffs:
                    report.fail(f"{name}: differs from the published web.zip: {'; '.join(diffs[:3])}")
                    continue
                report.lines.append(f"OK   {name} (after the named per-build fields)")
                report.compared += 1
                continue
            got = sha256_file(built)
            if got != art.get("unsignedSha256"):
                report.fail(f"{name}: rebuilt {got}, the record says {art.get('unsignedSha256')}")
                continue
            report.lines.append(f"OK   {name}: {got}")
            report.compared += 1
    for wanted in artifacts:
        if not dashboard_source and wanted.kind in DASHBOARD_KINDS:
            continue
        bucket = expected_bucket(wanted, version)
        if wanted.name not in found[bucket]:
            report.fail(f"{wanted.name}: expected in the {bucket} record, and it is not there")
    if report.compared == 0:
        report.fail("no artifact was compared")
    return report


def compare_builds(
    artifacts: list[layout.Artifact],
    built_root: Path,
    reference_root: Path,
    web_diffs: Callable[[Path, Path], list[str]],
) -> Report:
    """Compare a rebuild with another build of the same commit, file by file (the mirror's rebuild
    gate, customer-edition G spec 4.8): agent, function and jobs zips byte for byte, the web zip
    after its named per-build fields."""
    report = Report()
    for a in artifacts:
        built = built_root / a.build_dir / a.build_file
        ref = reference_root / a.build_dir / a.build_file
        # A symlink compares equal to whatever it points at, so one is never a build output.
        link = _symlink_on_path(built_root, a) or _symlink_on_path(reference_root, a)
        if link is not None:
            report.fail(f"{a.name}: {link} is a symlink, and a build output is a regular file in a regular directory")
            continue
        if not built.is_file():
            report.fail(f"{a.name}: no rebuilt file at {built}")
            continue
        if not ref.is_file():
            report.fail(f"{a.name}: no reference build at {ref}")
            continue
        if a.kind == WEB_KIND:
            try:
                diffs = web_diffs(built, ref)
            except (OSError, KeyError, ValueError, zipfile.BadZipFile) as e:
                report.fail(f"{a.name}: the web zip could not be compared: {e}")
                continue
            if diffs:
                report.fail(f"{a.name}: differs from the release's build: {'; '.join(diffs[:3])}")
                continue
            report.lines.append(f"OK   {a.name} (after the named per-build fields)")
            report.compared += 1
            continue
        try:
            got, want = sha256_file(built), sha256_file(ref)
        except OSError as e:
            report.fail(f"{a.name}: a build file could not be read: {e}")
            continue
        if got != want:
            report.fail(f"{a.name}: rebuilt {got}, the release built {want}")
            continue
        report.lines.append(f"OK   {a.name}: {got}")
        report.compared += 1
    if report.compared == 0:
        report.fail("no artifact was compared")
    return report


def _symlink_on_path(root: Path, a: layout.Artifact) -> Path | None:
    """The first symlink between `root` (itself not examined) and the artifact's file, if any: the
    artifact, or a directory it is in."""
    path = root
    for part in Path(a.build_dir, a.build_file).parts:
        path = path / part
        if path.is_symlink():
            return path
    return None


def tree_problems(expected: dict[str, list[str]], root: Path, label: str) -> list[str]:
    """Ways what `root` holds differs from what the layout says each build holds (the same list
    publish checks a downloaded build against): a file the layout does not name, a file it names that
    is not there, or a symlink. The one file ignored is a build's top-level build-manifest.json."""
    out = []
    for build_dir, names in sorted(expected.items()):
        top = root / build_dir
        if top.is_symlink():
            out.append(f"{label}: {top} is a symlink")
            continue
        if not top.is_dir():
            out.append(f"{label}: {top} is not a directory")
            continue
        found = set()
        for dirpath, dirnames, filenames in os.walk(top):
            here = Path(dirpath)
            for d in list(dirnames):
                if (here / d).is_symlink():
                    out.append(f"{label}: {here / d} is a symlink")
                    dirnames.remove(d)
            for f in filenames:
                if (here / f).is_symlink():
                    out.append(f"{label}: {here / f} is a symlink")
                found.add((here / f).relative_to(top).as_posix())
        found.discard("build-manifest.json")
        extra, missing = sorted(found - set(names)), sorted(set(names) - found)
        if extra:
            out.append(f"{label}: {top} holds {extra}, which the layout does not name")
        if missing:
            out.append(f"{label}: {top} lacks {missing}, which the layout names")
    return out


def has_dashboard_source(clone: Path) -> bool:
    """Whether the clone holds the dashboard's source: the private repository does, the public tree does not."""
    return (clone / "tools" / "dashboard").is_dir()


def _against_build(clone: Path, reference: Path, *, dashboard_source: bool) -> int:
    """The against-build subcommand: refuse on a path that is not there before comparing anything.
    Without the dashboard's source the rebuild has no dashboard build, so only the agents build (the
    agents and the template functions) is compared and checked; `main` derives the argument from the clone."""
    built_root = clone / "dist" / "release"
    problems = [
        f"{label} {path} is not a directory"
        for label, path in (("--clone", clone), ("the clone's dist/release", built_root), ("--reference", reference))
        if not path.is_dir()
    ]
    if not problems and built_root.resolve() == reference.resolve():
        problems.append("--reference is the clone's own dist/release, so the comparison would prove nothing")
    if problems:
        _print([f"FAIL {p}" for p in problems])
        print(f"NOT the same: {len(problems)} problem(s)")
        return 2
    try:
        artifacts = layout.artifacts(clone)
        expected = layout.expected_build_files(clone)
    except (OSError, KeyError, ValueError) as e:
        print(f"FAIL the clone's layout could not be read: {e}")
        print("NOT the same: 1 problem(s)")
        return 2
    if not dashboard_source:
        print("note: the clone holds no tools/dashboard, so only the agents build (the agents and the template functions) is compared")
        artifacts = [a for a in artifacts if a.build_dir == AGENTS_BUILD_DIR]
        expected = {AGENTS_BUILD_DIR: expected[AGENTS_BUILD_DIR]}
    report = compare_builds(
        artifacts,
        built_root,
        reference,
        lambda built, ref: compare_web.compare(built, ref, compare_web.load_rules()),
    )
    for problem in tree_problems(expected, built_root, "rebuild") + tree_problems(expected, reference, "reference"):
        report.fail(problem)
    _print(report.lines)
    print(f"rebuilt {report.compared} artifacts the same" if report.ok else f"NOT the same: {report.failed} problem(s)")
    return 0 if report.ok else 1


def _load(paths: list[Path]) -> list[dict]:
    return [json.loads(Path(p).read_text()) for p in paths]


def _print(lines: list[str]) -> None:
    for line in lines:
        print(line)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    ab = sub.add_parser("against-build")
    ab.add_argument("--clone", required=True, type=Path)
    ab.add_argument("--reference", required=True, type=Path)
    for name in ("records", "compare"):
        p = sub.add_parser(name)
        p.add_argument("--version", required=True)
        p.add_argument("--commit", required=True)
        p.add_argument("--record", action="append", required=True, type=Path)
        if name == "compare":
            p.add_argument("--clone", required=True, type=Path)
            p.add_argument("--base-url", required=True)
            p.add_argument("--published-web", type=Path)
    args = ap.parse_args(argv)
    if args.cmd == "against-build":
        return _against_build(args.clone, args.reference, dashboard_source=has_dashboard_source(args.clone))
    if not is_canonical(args.version):
        print(f"FAIL {args.version} is not a canonical version (vX.Y.Z)")
        return 2
    records = _load(args.record)
    problems = record_problems(records, args.version, args.commit)
    if problems:
        _print([f"FAIL {p}" for p in problems])
        return 1
    if args.cmd == "records":
        print(f"{len(records)} record(s) for {args.version} at commit {args.commit}")
        return 0

    dashboard_source = has_dashboard_source(args.clone)
    if not dashboard_source:
        print("note: the clone holds no tools/dashboard, so the dashboard is not rebuilt here: only the agents and the template functions are compared")
    with tempfile.TemporaryDirectory() as tmp:

        def fetch_web(rec: dict, art: dict) -> Path:
            if rec.get("bucket") == "private":
                if args.published_web is None or not args.published_web.is_file():
                    raise OSError("the private bucket's unsigned web.zip was not fetched (--published-web)")
                return args.published_web
            dest = Path(tmp) / "published-web.zip"
            urllib.request.urlretrieve(f"{args.base_url}/{art['unsignedKey']}", dest)
            return dest

        rules = compare_web.load_rules()
        report = compare_records(
            records,
            layout.artifacts(args.clone),
            args.version,
            args.clone / "dist" / "release",
            fetch_web,
            lambda built, published: compare_web.compare(built, published, rules),
            dashboard_source=dashboard_source,
        )
    _print(report.lines)
    if report.ok:
        print(f"reproduced {report.compared} artifacts ({report.skipped} skipped)")
        return 0
    print(f"NOT reproduced: {report.failed} problem(s), {report.compared} artifact(s) compared")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
