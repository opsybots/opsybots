# SPDX-License-Identifier: BUSL-1.1
"""Preflight: refuse a release that disagrees with its branch, line, dates, support period, content
rules or the published history, before anything is built or signed (customer-edition release
engineering spec 4.2).

Two halves, so every rule is testable on fixtures: `gather` reads the facts (git, the GitHub API,
the six public indexes over HTTPS, check-agents, the notes and their leak scan), and `evaluate` is a
pure function from those facts to refusals. Each refusal names its lettered rule:

  R1 ref and shape   a canonical version; .0 from main, a patch from release/X.Y; the releaser dispatched
  R2 history         the six indexes are readable, each an object with a releases list and a lines
                     list (any other shape is an error, never "nothing published"), they agree and
                     none lists this version; no such tag; a .0's line is newer than every
                     published line and tag; no release/X.Y yet for a .0; a patch's Z is its
                     line's latest plus one
  R3 line            RELEASE_LINE.line is X.Y, there is a published template, and every template's
                     version is vX.Y.Z (the onboarding template's ArtifactVersion default, the
                     dashboard template's Mappings.Release.Opsybots.Version)
  R4 dates           a .0's firstReleasedOn is preflight's own date; a patch's is its .0's
  R5 support         a patch on an X >= 1 line has its line's entry in the indexes and ships on or
                     before its supportEndsOn
  R6 patch content   one release commit, last, touching only the version, generated files,
                     the templates' version lines and notes; every other commit a cherry-pick or
                     backport of a commit on main
  R7 checks          the merged PR's check and checks were green; check-agents passes; the notes
                     exist, fit the kind and pass the leak scan; for a .0, the canary passed on the
                     newest commit that touched a canary path, or on a later commit (up to 50 of
                     them) whose canary-path content is identical
  R8 licence         R8a: LICENSE reads; a release at or above v1.0.0 (whose dashboard artifacts go to
                     the public buckets) is BUSL-1.1 (customer-edition G spec 4.6).
                     R8b: a release at or above v1.0.0 needs tools/dashboard/LICENSE to exist and read
                     as the dashboard's own license (spec 12.7), since a BSL bundle in the public
                     buckets would let anyone redistribute it

A dry run (`--dry-run`) reports R2, R4, R5, R7d and R7c's missing-notes arm instead of refusing on
them, so it can rehearse the build at an already-published version; everything else still refuses.

    python3 tools/release/preflight.py [--dry-run]          (in release.yml's preflight job)
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import urllib.request
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
import license as license_terms  # noqa: E402
import notes as notes_mod  # noqa: E402
import repo_identity  # noqa: E402
from ghapi import GitHub, GitHubError  # noqa: E402
from record import released_on  # noqa: E402
from versions import Line, Version, is_canonical  # noqa: E402

CADENCE_DAYS = 300
DRY_RUN_REPORTED = {"R2a", "R2b", "R2c", "R2d", "R2e", "R4a", "R4b", "R5", "R7d"}
CHERRY_PICK = re.compile(r"^\(cherry picked from commit ([0-9a-f]{40})\)$", re.M)
BACKPORT_OF = re.compile(r"^Backport-of: ([0-9a-f]{40})$", re.M)
GENERATED = {
    "tools/dashboard/lib/agents.generated.ts",
    "tools/dashboard/lib/footprint/template.generated.ts",
    "tools/dashboard/lib/practices.generated.ts",
    "tools/dashboard/lib/fixes.generated.ts",
}
VERSION_LINE_MANIFEST = re.compile(r'^\s*"artifactVersion":\s*"v\d+\.\d+\.\d+",?\s*$')
# The lines a release commit may change in a published template, and no others: the onboarding
# template's ArtifactVersion default, and the dashboard template's four per-release lines
# (customer-edition install package spec 4.4; tools/manifest/gen_template_version.py writes them).
VERSION_LINES_TEMPLATE = (
    re.compile(r"^\s*Default:\s*v\d+\.\d+\.\d+\s*$"),
    re.compile(r"^\s*Version:\s*v\d+\.\d+\.\d+\s*$"),
    re.compile(r"^\s*ApiDeploymentV\d+x\d+x\d+(Closed)?:\s*$"),
    re.compile(r"^\s*DeploymentId: !If \[DisableEndpoint, !Ref ApiDeploymentV\d+x\d+x\d+Closed, !Ref ApiDeploymentV\d+x\d+x\d+\]\s*$"),
)
RELEASE_LINE_TS = re.compile(r'RELEASE_LINE: ReleaseLine = \{ line: "([^"]+)", firstReleasedOn: "([^"]+)" \}')


@dataclass
class Outcome:
    refusals: list[tuple[str, str]] = field(default_factory=list)
    reported: list[tuple[str, str]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    outputs: dict = field(default_factory=dict)


def checked_indexes(indexes: dict) -> dict:
    """Each region's index as read, or {"error": ...} when it is neither an error already nor an object
    with a releases list and a lines list: a wrong shape is never "nothing published"."""
    out = {}
    for region, idx in indexes.items():
        if isinstance(idx, dict) and "error" in idx:
            out[region] = idx
        elif isinstance(idx, dict) and isinstance(idx.get("releases"), list) and isinstance(idx.get("lines"), list):
            out[region] = idx
        else:
            out[region] = {"error": "it is not an object with a releases list and a lines list"}
    return out


def _published(indexes: dict) -> list[dict]:
    seen = {}
    for idx in indexes.values():
        for r in idx.get("releases", []) if "error" not in idx else []:
            seen[r["version"]] = r
    return list(seen.values())


def license_refusals(v: Version, lic: dict, dashboard_lic: dict) -> list[tuple[str, str]]:
    """R8a (customer-edition G spec 4.6): never anything but BSL for a version whose dashboard
    artifacts go public. R8b (spec 12.7): and never before the dashboard has its own license, since a
    BSL bundle in the public buckets would let anyone redistribute it."""
    out = []
    if "error" in lic:
        out.append(("R8a", f"LICENSE: {lic['error']}"))
    elif not v < layout.PUBLIC_DASHBOARD_FROM and lic["spdx"] != license_terms.BSL:
        out.append(("R8a", f"{v} is published under the Business Source License, and LICENSE is {lic['spdx']}"))
    if not v < layout.PUBLIC_DASHBOARD_FROM and dashboard_lic.get("spdx") != license_terms.DASHBOARD_SPDX:
        reason = dashboard_lic["error"] if "error" in dashboard_lic else f"it is {dashboard_lic['spdx']}"
        out.append(("R8b", f"{v} puts the dashboard's bundle in the public buckets, so it needs the dashboard's own licence in tools/dashboard/LICENSE ({reason})"))
    return out


def evaluate(f: dict, dry_run: bool) -> Outcome:
    out = Outcome()

    def fail(rule: str, msg: str, *, reportable: bool | None = None) -> None:
        reportable = rule in DRY_RUN_REPORTED if reportable is None else reportable
        (out.reported if dry_run and reportable else out.refusals).append((rule, msg))

    raw = f["manifestVersion"]
    if not is_canonical(raw):
        fail("R1a", f"agents.manifest.json artifactVersion {raw!r} is not a canonical vX.Y.Z")
        return out
    v = Version.parse(raw)
    line = v.line
    released = released_on(f["releasedAt"])

    # R1, ref and shape
    want_ref = "refs/heads/main" if v.starts_line else f"refs/heads/release/{line}"
    if f["ref"] != want_ref:
        what = "an X.Y.0 is released from main" if v.starts_line else f"a patch on {line} is released from release/{line}"
        fail("R1b", f"{raw} dispatched from {f['ref']}: {what}")
    if str(f["actorId"]) != f["releaserId"]:
        fail("R1c", f"dispatched by actor {f['actorId']}: only GitHub user {f['releaserId']} (the releaser in .github/release/identity.json) releases (the release role's trust refuses anyone else too)")

    # R2, history
    indexes = checked_indexes(f["indexes"])
    errors = {r: i["error"] for r, i in indexes.items() if "error" in i}
    for region, err in sorted(errors.items()):
        fail("R2a", f"cannot read releases/index.json in {region}: {err}")
    listed = {
        r: sorted(x["version"] for x in i.get("releases", [])) for r, i in indexes.items() if "error" not in i
    }
    if len({json.dumps(x) for x in listed.values()}) > 1:
        fail("R2a", f"the regions' indexes disagree: {listed}")
    if any(raw in x for x in listed.values()):
        fail("R2a", f"{raw} is already in a releases/index.json")
    if raw in f["tags"]:
        fail("R2b", f"tag {raw} already exists")
    published = _published(indexes)
    if v.starts_line:
        newer = sorted(
            {str(Version.parse(r["version"]).line) for r in published}
            | {str(Version.parse(t).line) for t in f["tags"] if is_canonical(t)},
            key=Line.parse,
        )
        if newer and Line.parse(newer[-1]) >= line:
            fail("R2c", f"line {line} is not newer than every published line and tag line (newest {newer[-1]})")
        branches = f["releaseBranches"]
        if isinstance(branches, dict):
            fail("R2d", f"cannot read release branches: {branches['error']}")
        elif f"release/{line}" in branches:
            fail("R2d", f"release/{line} already exists, so {line} has shipped")
    else:
        on_line = [Version.parse(r["version"]) for r in published if r["line"] == str(line)]
        if not on_line:
            fail("R2e", f"no published release on line {line}: a line released before release.yml has no records, so it takes no patch")
        elif v.patch != max(on_line).patch + 1:
            fail("R2e", f"{raw} must be {max(on_line)}'s next patch, v{line}.{max(on_line).patch + 1}")

    # R3, line
    rl = f["releaseLine"]
    line_readable = "error" not in rl  # an unreadable RELEASE_LINE is refused here, so R4 skips it
    if not line_readable:
        fail("R3", rl["error"])
    elif rl["line"] != str(line):
        fail("R3", f"RELEASE_LINE.line is {rl['line']}, not {line}")
    if not f["templateDefaults"]:
        fail("R3", "no published template was found at the release commit (cloudformation/*.yaml), so no ArtifactVersion default was checked")
    for path, default in sorted(f["templateDefaults"].items()):
        if default is None:
            fail("R3", f"{path} has no recognizable version (an ArtifactVersion default or Mappings.Release.Opsybots.Version)")
        elif default != raw:
            fail("R3", f"{path}'s version is {default}, not {raw}")

    # R4, dates
    if v.starts_line:
        if line_readable and rl["firstReleasedOn"] != released:
            fail("R4a", f"RELEASE_LINE.firstReleasedOn is {rl['firstReleasedOn']}, but {raw} ships today, {released} (UTC): a slipped date needs a new commit")
    else:
        start = f.get("lineStartRecord")
        if not start or "error" in start:
            fail("R4b", f"cannot read the published v{line}.0 record: {(start or {}).get('error', 'missing')}")
        elif line_readable and rl["firstReleasedOn"] != start["releasedOn"]:
            fail("R4b", f"RELEASE_LINE.firstReleasedOn is {rl['firstReleasedOn']}, but v{line}.0 shipped on {start['releasedOn']}")

    # R5, support
    if not v.starts_line and line.major >= 1:
        entry = next((l for i in indexes.values() if "error" not in i for l in i["lines"] if l["line"] == str(line)), None)
        ends = entry.get("supportEndsOn") if entry else None
        if entry is None:
            fail("R5", f"no releases/index.json lists line {line}, so its support end is unknown")
        elif ends and released > ends:
            fail("R5", f"line {line}'s support ended on {ends}; {raw} would ship on {released}")

    # R6, patch content
    if not v.starts_line:
        commits = f.get("patchCommits", [])
        changers = [c for c in commits if c["changesVersion"]]
        earlier = [t for t in f["tags"] if is_canonical(t) and Version.parse(t).line == line and Version.parse(t) < v]
        if not earlier:
            fail("R6a", f"no earlier v{line}.N tag in this checkout (were tags fetched?): the commits this patch adds cannot be told")
        elif len(changers) != 1:
            fail("R6a", f"exactly one commit since the previous tag must change artifactVersion; found {len(changers)}")
        elif commits[-1]["sha"] != changers[0]["sha"]:
            fail("R6a", f"the release commit {changers[0]['sha'][:12]} must be the last commit")
        elif changers[0]["disallowed"]:
            fail("R6a", f"the release commit changes more than the version, generated files, the templates' version lines and notes: {changers[0]['disallowed']}")
        missing_main = " (origin/main is missing from this checkout: fetch main)" if f.get("originMain") is False else ""
        for c in commits:
            if c["changesVersion"]:
                continue
            cited = CHERRY_PICK.findall(c["message"]) + BACKPORT_OF.findall(c["message"])
            if not cited:
                fail("R6b", f"{c['sha'][:12]} is neither a cherry-pick (-x) nor carries Backport-of: a patch carries only backports")
            for sha in cited:
                if not f["citedReachable"].get(sha, False):
                    fail("R6c", f"{c['sha'][:12]} cites {sha[:12]}, which is not on main{missing_main}")

    # R7, checks
    pr = f.get("mergedPr")
    if not pr or "error" in pr:
        fail("R7a", f"no merged pull request found for {f['sha'][:12]}: {(pr or {}).get('error', 'none')}")
    else:
        bad = {k: pr["checks"].get(k) for k in ("check", "checks") if pr["checks"].get(k) != "success"}
        if bad:
            fail("R7a", f"PR #{pr['number']}'s required checks were not green: {bad}")
    if not f["checkAgents"]["ok"]:
        fail("R7b", "check-agents (offline) failed:\n" + f["checkAgents"]["output"][-2000:])
    n = f["notes"]
    kind, advisories = "feature" if v.starts_line else "unknown", []
    if not n["exists"]:
        fail("R7c", f"docs/releases/{raw}.md is missing", reportable=True)
    else:
        try:
            parsed = notes_mod.parse(n["text"])
            kind, advisories = parsed.kind, list(parsed.advisories)
            problem = notes_mod.kind_problem(parsed, v.starts_line)
            if problem:
                fail("R7c", f"docs/releases/{raw}.md: {problem}", reportable=False)
        except notes_mod.NotesError as e:
            fail("R7c", f"docs/releases/{raw}.md: {e}", reportable=False)
        if not n["leakScanOk"]:
            fail("R7c", f"docs/releases/{raw}.md fails the leak scan:\n{n['leakScanOutput']}", reportable=False)
    if v.starts_line:
        canary = f.get("canary")
        if not canary or not canary.get("passed"):
            where = ((canary or {}).get("commit") or "")[:12] or "any canary-path commit"
            why = (canary or {}).get("error")
            later = " or a later commit with the same canary-path content" if (canary or {}).get("commit") else ""
            fail("R7d", f"the canary has not passed on {where}{later}" + (f" ({why})" if why else ""))

    # R8, licence
    for rule, msg in license_refusals(
        v,
        f.get("license") or {"error": "the licence was not read"},
        f.get("dashboardLicense") or {"error": "the dashboard's licence was not read"},
    ):
        fail(rule, msg)

    # Cadence: one X.0 a year, as policy (spec 4.1). Warns, never refuses.
    if v.starts_line and line.lts:
        lts_dates = [date.fromisoformat(l["firstReleasedOn"]) for i in indexes.values() if "error" not in i for l in i["lines"] if l.get("lts")]
        if lts_dates and (date.fromisoformat(released) - max(lts_dates)).days < CADENCE_DAYS:
            out.warnings.append(f"{raw} comes {(date.fromisoformat(released) - max(lts_dates)).days} days after the previous LTS line: the policy is one a year")

    newest = all(v > Version.parse(r["version"]) for r in published)
    out.outputs = {
        "version": raw,
        "line": str(line),
        "kind": kind,
        "advisories": advisories,
        "released_at": f["releasedAt"],
        "released_on": released,
        "line_first_released_on": rl.get("firstReleasedOn"),
        "regions": f["homeRegions"],
        "starts_line": v.starts_line,
        "carry_forward": (not v.starts_line) and newest,
        "dry_run": dry_run,
    }
    return out


# ---- gather -----------------------------------------------------------------------------------

def _git(repo: Path, *args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=check)


def _https_json(url: str):
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            return json.loads(resp.read().decode())
    except Exception as e:  # a 403 (missing key on a public-read bucket) is an error, never "none"
        return {"error": f"{url}: {e}"}


def public_url(prefix: str, region: str, key: str) -> str:
    return f"https://{prefix}-{region}.s3.{region}.amazonaws.com/{key}"


def canary_paths(repo: Path) -> list[str]:
    """The push paths agents-canary.yml runs on, read from the workflow."""
    lines = (Path(repo) / ".github" / "workflows" / "agents-canary.yml").read_text().splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip() == "paths:")
    indent = len(lines[start]) - len(lines[start].lstrip())
    out = []
    for l in lines[start + 1 :]:
        if not l.strip() or l.strip().startswith("#"):
            continue
        if len(l) - len(l.lstrip()) <= indent:
            break
        out.append(l.split(" #")[0].strip().lstrip("- ").strip('"').strip("'"))
    return [p.removesuffix("/**") for p in out]


def template_line_allowed(line: str) -> bool:
    """Whether a release commit may change this template line: a version line, nothing else."""
    return any(p.match(line) for p in VERSION_LINES_TEMPLATE)


def _changed_lines(repo: Path, sha: str, path: str) -> list[str]:
    """The lines `sha` added or removed in `path`, read by hunk: whatever precedes a file's first @@
    is the header, and a changed line whose own text starts with -- or ++ is still a changed line."""
    diff = _git(repo, "show", "--format=", "--unified=0", sha, "--", path).stdout
    out, in_hunk = [], False
    for l in diff.splitlines():
        if l.startswith("diff --git "):
            in_hunk = False
        elif l.startswith("@@"):
            in_hunk = True
        elif in_hunk and l[:1] in ("+", "-"):
            out.append(l[1:])
    return out


def classify_commit(repo: Path, sha: str, version: str, templates: list[str]) -> dict:
    message = _git(repo, "log", "-1", "--format=%B", sha).stdout
    files = _git(repo, "diff-tree", "--no-commit-id", "--name-only", "-r", sha).stdout.split()
    changes_version = any(VERSION_LINE_MANIFEST.match(l) for l in _changed_lines(repo, sha, "agents.manifest.json"))
    disallowed = []
    if changes_version:
        allowed = {"agents.manifest.json", f"docs/releases/{version}.md", *GENERATED, *templates}
        disallowed += [p for p in files if p not in allowed]
        disallowed += [f"agents.manifest.json: {l!r}" for l in _changed_lines(repo, sha, "agents.manifest.json") if not VERSION_LINE_MANIFEST.match(l)]
        for t in templates:
            disallowed += [f"{t}: {l!r}" for l in _changed_lines(repo, sha, t) if not template_line_allowed(l)]
    return {"sha": sha, "message": message, "files": files, "changesVersion": changes_version, "disallowed": disallowed}


RELEASE_LINE_PATH = "tools/dashboard/lib/license/release-line.ts"
BAD_JOB_CONCLUSIONS = {"failure", "cancelled", "timed_out", "action_required"}


def read_release_line(repo: Path) -> dict:
    """RELEASE_LINE from release-line.ts, or {"error": ...} when the file is gone or changed shape."""
    try:
        text = (Path(repo) / RELEASE_LINE_PATH).read_text()
    except OSError as e:
        return {"error": f"{RELEASE_LINE_PATH}: {e}"}
    m = RELEASE_LINE_TS.search(text)
    if not m:
        return {"error": f"{RELEASE_LINE_PATH}: RELEASE_LINE not found"}
    return {"line": m.group(1), "firstReleasedOn": m.group(2)}


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _under(lines: list[str], i: int) -> list[str]:
    """The lines nested under lines[i]: everything after it indented deeper (blank and comment lines
    ride along), up to the first line that is not."""
    out = []
    for l in lines[i + 1 :]:
        if l.strip() and not l.lstrip().startswith("#") and _indent(l) <= _indent(lines[i]):
            break
        out.append(l)
    return out


def _first_indent(lines: list[str]) -> int | None:
    return next((_indent(l) for l in lines if l.strip() and not l.lstrip().startswith("#")), None)


def _scalar(text: str) -> str | None:
    text = text.strip()
    if text[:1] in ("\"", "'"):
        end = text.find(text[0], 1)
        return text[1:end] if end > 0 else None
    return text.split(" #")[0].strip() or None


def template_default(text: str) -> str | None:
    """The Default of the Parameters section's ArtifactVersion parameter, read from that
    parameter's own indented block (other keys may sit before or after it), or None when the
    template has no such parameter or it has no Default of its own."""
    lines = text.splitlines()
    top = next((i for i, l in enumerate(lines) if re.fullmatch(r"Parameters:\s*(#.*)?", l)), None)
    if top is None:
        return None
    params = _under(lines, top)
    child = _first_indent(params)
    key = next((i for i, l in enumerate(params) if _indent(l) == child and re.fullmatch(r"\s*ArtifactVersion:\s*(#.*)?", l)), None)
    if key is None:
        return None
    body = _under(params, key)
    inner = _first_indent(body)
    for l in body:
        m = re.fullmatch(r"\s*Default:(.*)", l)
        if m and _indent(l) == inner:
            return _scalar(m.group(1))
    return None


def _child(lines: list[str], at: int, key: str) -> tuple[list[str], int] | None:
    """The block nested under lines[at], and the index in it of its direct child `key:`, or None."""
    block = _under(lines, at)
    inner = _first_indent(block)
    i = next((j for j, l in enumerate(block) if _indent(l) == inner and re.fullmatch(rf"\s*{key}:\s*(#.*)?", l)), None)
    return None if i is None else (block, i)


def template_version(text: str) -> str | None:
    """A template's version: the onboarding template's ArtifactVersion default, or the dashboard
    template's Mappings.Release.Opsybots.Version (it has no version parameter, install package spec 4.4).
    Walked key by key, so a Version: anywhere else in the template never counts."""
    default = template_default(text)
    if default is not None:
        return default
    lines = text.splitlines()
    top = next((i for i, l in enumerate(lines) if re.fullmatch(r"Mappings:\s*(#.*)?", l)), None)
    if top is None:
        return None
    at: tuple[list[str], int] | None = (lines, top)
    for key in ("Release", "Opsybots"):
        at = _child(*at, key)
        if at is None:
            return None
    body = _under(*at)
    inner = _first_indent(body)
    for l in body:
        m = re.fullmatch(r"\s*Version:(.*)", l)
        if m and _indent(l) == inner:
            return _scalar(m.group(1))
    return None


def check_conclusions(gh: GitHub, head_sha: str) -> dict:
    """Each check run's latest conclusion by name, across every page of the commit's check runs."""
    runs = gh.paged(f"/repos/{{repo}}/commits/{head_sha}/check-runs", key="check_runs")
    latest: dict = {}
    for run in sorted(runs, key=lambda r: r.get("completed_at") or ""):
        latest[run["name"]] = run.get("conclusion")
    return latest


def run_passed(jobs: list[dict]) -> bool:
    """A canary run passes on its jobs, not its own conclusion: one succeeded, none failed, was
    cancelled, timed out or awaits action, and none is unfinished. A run whose jobs were all skipped
    (the canary disabled) is not a pass."""
    conclusions = [j.get("conclusion") for j in jobs]
    return "success" in conclusions and not any(c is None or c in BAD_JOB_CONCLUSIONS for c in conclusions)


CANARY_WALK_LIMIT = 50


def _same_canary_content(repo: Path, a: str, b: str, paths: list[str]) -> bool:
    """Whether `a` and `b` hold byte-identical content under the canary paths. Only a clean
    `git diff --quiet` (exit 0) says so: a difference (1) or any git error is not identical."""
    return _git(repo, "diff", "--quiet", a, b, "--", *paths, check=False).returncode == 0


def canary_status(repo: Path, sha: str, gh: GitHub) -> dict:
    """Whether the canary passed on the newest commit at `sha` that touched a canary path, or on a
    later commit with the same canary-path content (R7d).

    A push of several commits (a rebase merge) runs the canary on its head alone, so the newest
    canary-path commit can be one that never had a run of its own. A passing run on a commit after
    it proves the same code, but only if that commit's canary-path content is identical: each
    candidate is checked against it with `git diff`, never assumed from the history's shape (a merge
    can bring in a side-branch commit that differs). The candidates are that commit, then the
    commits in `<commit>..<sha>` newest first, at most CANARY_WALK_LIMIT of those; a deeper walk
    would only refuse a release the operator can re-run the canary for. Any GitHub error is a refusal.

    On a pass the result names the commit the passing run was on, as "ranOn"."""
    paths = canary_paths(repo)
    commit = _git(repo, "log", "-1", "--format=%H", sha, "--", *paths).stdout.strip()
    if not commit:
        return {"commit": None, "passed": False, "error": "no commit touches a canary path"}
    later = _git(repo, "rev-list", f"--max-count={CANARY_WALK_LIMIT}", f"{commit}..{sha}").stdout.split()
    candidates = [commit] + [c for c in later if _same_canary_content(repo, commit, c, paths)]
    try:
        for candidate in candidates:
            runs = gh.get("/repos/{repo}/actions/workflows/agents-canary.yml/runs", {"head_sha": candidate, "per_page": 50})["workflow_runs"]
            for run in runs:
                if run_passed(gh.paged(f"/repos/{{repo}}/actions/runs/{run['id']}/jobs", key="jobs")):
                    return {"commit": commit, "passed": True, "ranOn": candidate}
        return {"commit": commit, "passed": False}
    except GitHubError as e:
        return {"commit": commit, "passed": False, "error": str(e)}


def release_branches(gh: GitHub) -> list[str] | dict:
    """Every release/* branch name, across every page (a missed release/X.Y would let R2d pass), or
    {"error": ...} when GitHub cannot be read."""
    try:
        refs = gh.paged("/repos/{repo}/git/matching-refs/heads/release/")
        return [r["ref"].removeprefix("refs/heads/") for r in refs]
    except GitHubError as e:
        return {"error": str(e)}


def merged_pull_request(gh: GitHub, sha: str, branch: str) -> dict | None:
    """The merged pull request whose merge put `sha` on `branch` (R7a), or None.

    commits/{sha}/pulls finds it only for a commit on the default branch: for any other branch GitHub
    returns open pull requests alone. So a release/X.Y commit is matched against that branch's closed
    pull requests by merge_commit_sha, which for a rebase merge is the commit the branch was moved
    to, the release commit itself. Probe 0 checks both paths live."""
    if branch == "main":
        pulls = gh.get(f"/repos/{{repo}}/commits/{sha}/pulls")
        return next((p for p in pulls if p.get("merged_at") and p["base"]["ref"] == branch), None)
    params = {"state": "closed", "base": branch, "sort": "updated", "direction": "desc"}
    pulls = gh.paged("/repos/{repo}/pulls", params=params, limit=5)
    return next((p for p in pulls if p.get("merged_at") and p.get("merge_commit_sha") == sha), None)


def gather(repo: Path, env: dict, gh: GitHub, artifacts_prefix: str = "opsybots-artifacts") -> dict:
    repo = Path(repo)
    manifest = json.loads((repo / "agents.manifest.json").read_text())
    version, regions = manifest["artifactVersion"], manifest["homeRegions"]
    sha = env["GITHUB_SHA"]
    templates = layout.published_templates(repo, sha)
    defaults = {t: template_version((repo / t).read_text()) for t in templates}
    facts: dict = {
        "ref": env["GITHUB_REF"],
        "sha": sha,
        "actorId": env.get("GITHUB_ACTOR_ID", ""),
        "releaserId": str(repo_identity.load().releaser_id),
        "license": license_terms.read(repo),
        "dashboardLicense": license_terms.read_dashboard(repo),
        "releasedAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "manifestVersion": version,
        "homeRegions": regions,
        "releaseLine": read_release_line(repo),
        "templateDefaults": defaults,
        "indexes": {r: _https_json(public_url(artifacts_prefix, r, "releases/index.json")) for r in regions},
        "tags": _git(repo, "tag", "-l", "v*").stdout.split(),
        "releaseBranches": [],
        "patchCommits": [],
        "citedReachable": {},
    }
    facts["releaseBranches"] = release_branches(gh)
    if not is_canonical(version):
        return facts
    v = Version.parse(version)
    if not v.starts_line:
        facts["lineStartRecord"] = _https_json(public_url(artifacts_prefix, "us-east-1", layout.record_key(f"v{v.line}.0")))
        line_tags = sorted((Version.parse(t) for t in facts["tags"] if is_canonical(t) and Version.parse(t).line == v.line and Version.parse(t) < v))
        if line_tags:
            shas = _git(repo, "rev-list", "--reverse", f"{line_tags[-1]}..{sha}").stdout.split()
            facts["patchCommits"] = [classify_commit(repo, s, version, templates) for s in shas]
            facts["originMain"] = _git(repo, "rev-parse", "--verify", "--quiet", "origin/main", check=False).returncode == 0
            for c in facts["patchCommits"]:
                for cited in CHERRY_PICK.findall(c["message"]) + BACKPORT_OF.findall(c["message"]):
                    rc = _git(repo, "merge-base", "--is-ancestor", cited, "origin/main", check=False).returncode
                    facts["citedReachable"][cited] = rc == 0
    try:
        pr = merged_pull_request(gh, sha, env["GITHUB_REF"].removeprefix("refs/heads/"))
        if pr:
            facts["mergedPr"] = {"number": pr["number"], "checks": check_conclusions(gh, pr["head"]["sha"])}
        else:
            facts["mergedPr"] = None
    except GitHubError as e:
        facts["mergedPr"] = {"error": str(e)}
    ca = subprocess.run([sys.executable, "tools/manifest/check_agents.py"], cwd=repo, capture_output=True, text=True)
    facts["checkAgents"] = {"ok": ca.returncode == 0, "output": ca.stdout + ca.stderr}
    notes_path = notes_mod.path_for(repo, version)
    if notes_path.is_file():
        scan = subprocess.run(["bash", "tools/export-public/leak-scan.sh", str(notes_path)], cwd=repo, capture_output=True, text=True)
        facts["notes"] = {"exists": True, "text": notes_path.read_text(), "leakScanOk": scan.returncode == 0, "leakScanOutput": scan.stdout + scan.stderr}
    else:
        facts["notes"] = {"exists": False}
    if v.starts_line:
        facts["canary"] = canary_status(repo, sha, gh)
    return facts


def write_outputs(out: Outcome) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as fh:
            # Each value on its own for the workflow's conditions, and all of them as one JSON
            # document for publish.py and the audit.
            for k, val in out.outputs.items():
                fh.write(f"{k}={json.dumps(val) if not isinstance(val, str) else val}\n")
            fh.write(f"outputs_json={json.dumps(out.outputs, separators=(',', ':'))}\n")
    summary = os.environ.get("GITHUB_STEP_SUMMARY")
    lines = [f"### preflight {out.outputs.get('version', '?')}"]
    lines += [f"- REFUSED {r}: {m}" for r, m in out.refusals]
    lines += [f"- reported (dry run) {r}: {m}" for r, m in out.reported]
    lines += [f"- warning: {w}" for w in out.warnings]
    if summary:
        with open(summary, "a") as fh:
            fh.write("\n".join(lines) + "\n")
    print("\n".join(lines))


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Refuse a release that disagrees with its branch, line, dates or history.")
    ap.add_argument("--dry-run", action="store_true")
    ap.add_argument("--facts-out", type=Path)
    ap.add_argument("--facts-in", type=Path, help="evaluate saved facts instead of gathering (tests, review)")
    args = ap.parse_args(argv)
    if args.facts_in:
        facts = json.loads(args.facts_in.read_text())
    else:
        repo = Path(subprocess.run(["git", "rev-parse", "--show-toplevel"], capture_output=True, text=True, check=True).stdout.strip())
        gh = GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
        facts = gather(repo, dict(os.environ), gh)
    if args.facts_out:
        args.facts_out.write_text(json.dumps(facts, indent=2) + "\n")
    out = evaluate(facts, args.dry_run)
    write_outputs(out)
    return 1 if out.refusals else 0


if __name__ == "__main__":
    raise SystemExit(main())
