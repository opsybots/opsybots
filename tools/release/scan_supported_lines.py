# SPDX-License-Identifier: BUSL-1.1
"""The weekly supported-lines scan (customer-edition release engineering spec 4.11).

Dependabot watches main only, so a vulnerability in a package main has already moved past would
never surface for a release branch. This reads releases/index.json, takes each supported line's
newest release (and the newest release overall while no line is supported), reads its public SBOMs
from the release record, asks the OSV database about every component (api.osv.dev/v1/querybatch,
by purl), and opens or updates one GitHub issue per advisory, naming the releases it affects. No AWS
credentials: everything it reads is public.

OSV answers a PyPI vulnerability under both a GHSA and a PYSEC id, so the scan reads each id's own
record (api.osv.dev/v1/vulns/<id>) for its aliases and joins the ids that name each other, or name the
same CVE, into one advisory: titled by its GHSA id where OSV answered with one, every other id listed in
the body. An issue is found again by the marker in its body (or, failing that, its "OSV <id>" title),
open or closed, under any id of the advisory. A closed issue is a ruling and stays closed until the
advisory reaches a release its body does not name.

    python3 tools/release/scan_supported_lines.py     (GH_TOKEN and GITHUB_REPOSITORY set)
"""

from __future__ import annotations

import json
import os
import re
import sys
import urllib.request
from datetime import date, datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ghapi import GitHub, GitHubError  # noqa: E402
from versions import Version  # noqa: E402

BASE = "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com"
OSV = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/{}"
OSV_BATCH = 1000  # the most queries OSV takes in one querybatch call
OSV_MAX_PAGES = 10  # the most pages followed for one purl before the answer is called broken
LABEL = "supported-lines-scan"
MARKER = "<!-- supported-lines-scan: {} -->"
MARKER_RE = re.compile(r"<!-- supported-lines-scan: (\S+) -->")
RELEASE_RE = re.compile(r"`(v\d+\.\d+\.\d+)`")


def releases_to_scan(index: dict, today: date) -> list[str]:
    """The newest release of every line supported today; the newest release overall if none is. An
    index without both its lines and its releases lists is malformed and raises: read as "nothing
    published yet", a broken public index would turn the scan green without asking OSV anything."""
    if not isinstance(index, dict) or not isinstance(index.get("lines"), list) or not isinstance(index.get("releases"), list):
        shape = sorted(index) if isinstance(index, dict) else type(index).__name__
        raise ValueError(f"releases/index.json must hold a lines list and a releases list, got {shape}")
    out = []
    for line in index["lines"]:
        ends = line.get("supportEndsOn", "absent")
        supported = ends != "absent" and (ends is None or date.fromisoformat(ends) >= today)
        if supported:
            out.append(line["latest"])
    if not out and index["releases"]:
        out.append(str(max(Version.parse(r["version"]) for r in index["releases"])))
    return sorted(set(out), key=Version.parse)


def purls(sbom: dict) -> list[str]:
    return sorted({c["purl"] for c in sbom.get("components", []) if c.get("purl")})


def query_osv(packages: list[str], post) -> dict[str, list[str]]:
    """{purl: [advisory ids]} for every purl OSV knows a vulnerability in.

    An answer that does not fit the question raises: a missing or short `results` read as "no
    vulnerabilities" would turn an OSV fault into a green scan. So does a result that is not an object
    (OSV answers a purl it knows no vulnerability in with {}, so a null says nothing about it) and one
    whose vulns is there but not a list. A result carrying next_page_token is asked again, that purl
    alone, with the token as page_token, up to OSV_MAX_PAGES pages."""
    found: dict[str, list[str]] = {}
    for start in range(0, len(packages), OSV_BATCH):
        chunk = packages[start : start + OSV_BATCH]
        ids: dict[str, set[str]] = {}
        pending: list[tuple[str, str | None]] = [(purl, None) for purl in chunk]
        for _page in range(OSV_MAX_PAGES):
            if not pending:
                break
            queries = [{"package": {"purl": purl}, **({"page_token": token} if token else {})} for purl, token in pending]
            answer = post(OSV, {"queries": queries})
            results = answer.get("results") if isinstance(answer, dict) else None
            if not isinstance(results, list) or len(results) != len(pending):
                got = len(results) if isinstance(results, list) else results
                raise ValueError(f"OSV answered {len(pending)} queries with results {got!r}: an incomplete answer is not an empty one")
            following = []
            for (purl, _token), result in zip(pending, results):
                if not isinstance(result, dict) or not isinstance(result.get("vulns", []), list):
                    raise ValueError(f"OSV answered {purl} with {str(result)[:200]}: an incomplete answer is not an empty one")
                ids.setdefault(purl, set()).update(v["id"] for v in result.get("vulns", []))
                if result.get("next_page_token"):
                    following.append((purl, result["next_page_token"]))
            pending = following
        if pending:
            raise ValueError(f"OSV was still paginating {len(pending)} purls after {OSV_MAX_PAGES} pages, e.g. {pending[0][0]}")
        found.update({purl: sorted(found_ids) for purl, found_ids in ids.items() if found_ids})
    return found


def scan(index: dict, get_json, post, today: date) -> dict[str, dict]:
    """{advisory id: {"versions": [...], "packages": [...]}}."""
    out: dict[str, dict] = {}
    for version in releases_to_scan(index, today):
        record = get_json(f"{BASE}/releases/{version}.json")
        packages = set()
        for art in record["artifacts"]:
            if "sbom" in art:
                packages |= set(purls(get_json(f"{BASE}/{art['sbom']['key']}")))
        if not packages:
            # record.py requires an SBOM on every signed artifact, so a release with nothing to ask OSV
            # about is a broken record or a broken SBOM, and an empty answer from it would read as clean.
            raise ValueError(f"{version}: its record and SBOMs yield no purl to scan")
        for purl, ids in query_osv(sorted(packages), post).items():
            for vuln in ids:
                entry = out.setdefault(vuln, {"versions": set(), "packages": set()})
                entry["versions"].add(version)
                entry["packages"].add(purl)
    return {k: {"versions": sorted(v["versions"], key=Version.parse), "packages": sorted(v["packages"])} for k, v in sorted(out.items())}


def read_aliases(ids, get_json) -> dict[str, list[str]]:
    """{id: [the other ids its OSV record names]}, one record read per id. A record that is not the one
    asked for, or whose aliases are not a list of ids, raises: read as "no aliases", it would open an issue
    per id again. OSV leaves an empty field out, so a record without aliases names none."""
    out: dict[str, list[str]] = {}
    for vuln in ids:
        record = get_json(OSV_VULN.format(vuln))
        aliases = record.get("aliases", []) if isinstance(record, dict) else None
        if not isinstance(record, dict) or record.get("id") != vuln or not isinstance(aliases, list) or not all(isinstance(a, str) and a for a in aliases):
            raise ValueError(f"OSV answered the record of {vuln} with {str(record)[:200]}: an incomplete answer is not an empty one")
        out[vuln] = sorted(set(aliases) - {vuln})
    return out


def group(found: dict[str, dict], aliases: dict[str, list[str]]) -> dict[str, dict]:
    """One entry per advisory: the ids scan() found, joined wherever one's record names the other or both
    name the same id (a GHSA and a PYSEC record name each other and their CVE). Keyed by the first GHSA id
    OSV answered with, else its first id: the title says OSV's advisory affects the release, so it is never
    an id only an alias names. {key: {"aliases": [every other id], "versions": [...], "packages": [...]}}."""
    links: dict[str, set[str]] = {}
    for vuln in found:
        for other in [vuln, *aliases[vuln]]:
            links.setdefault(vuln, set()).add(other)
            links.setdefault(other, set()).add(vuln)
    out: dict[str, dict] = {}
    seen: set[str] = set()
    for start in sorted(found):
        if start in seen:
            continue
        ids, todo = set(), [start]
        while todo:
            vuln = todo.pop()
            if vuln not in ids:
                ids.add(vuln)
                todo.extend(links[vuln])
        seen |= ids
        answered = sorted(ids & found.keys())
        key = next((v for v in answered if v.startswith("GHSA-")), answered[0])
        out[key] = {
            "aliases": sorted(ids - {key}),
            "versions": sorted({v for vuln in answered for v in found[vuln]["versions"]}, key=Version.parse),
            "packages": sorted({p for vuln in answered for p in found[vuln]["packages"]}),
        }
    return dict(sorted(out.items()))


def issue_body(vuln: str, found: dict) -> str:
    return (
        MARKER.format(vuln) + "\n"
        f"OSV advisory **{vuln}** (https://osv.dev/vulnerability/{vuln}) affects a release the supported-lines scan covers "
        "(each supported line's newest release, or the newest release while no line is supported).\n\n"
        + ("Also known as: " + ", ".join(f"`{a}`" for a in found["aliases"]) + "\n\n" if found["aliases"] else "")
        + "Releases: " + ", ".join(f"`{v}`" for v in found["versions"]) + "\n\n"
        "Packages:\n" + "".join(f"- `{p}`\n" for p in found["packages"]) +
        "\nAssess it (SECURITY.md: 14 days), and if it applies, ship the fix: in the next release while no "
        "line is supported, and as a patch on each supported line once lines carry support "
        "(the release runbook, 'A security patch on several lines'). Close this issue when it does not "
        "apply: it then stays closed until a later scan finds the advisory in a release this description "
        "does not name, when the scan reopens it with the new list. "
        "Put triage notes in comments, not in this description: the scan rewrites the description when the "
        "affected releases change. Written by supported-lines-scan.yml.\n"
    )


def advisory_of(issue: dict) -> str | None:
    """The advisory an issue is about: the marker in its body, else the 'OSV <id> ...' title the scan gave it,
    so a human retitling the issue (or editing the marker out of it) does not open a second one."""
    marker = MARKER_RE.search(issue.get("body") or "")
    if marker:
        return marker.group(1)
    title = issue.get("title") or ""
    return title.split(" ", 2)[1] if title.startswith("OSV ") else None


def releases_in(body: str | None) -> set[str]:
    """The releases a scan-written body names, from its 'Releases:' line."""
    for line in (body or "").splitlines():
        if line.startswith("Releases: "):
            return set(RELEASE_RE.findall(line))
    return set()


def sync_issues(gh, found: dict[str, dict]) -> tuple[int, int]:
    """Open an issue per new advisory; rewrite an open one whose body changed; reopen a closed one only
    when the advisory reached a release its body does not name. Returns (opened, updated)."""
    existing: dict[str, list[dict]] = {}
    for issue in gh.paged("/repos/{repo}/issues", params={"labels": LABEL, "state": "all"}):
        if "pull_request" in issue:  # the issues API lists pull requests too
            continue
        vuln = advisory_of(issue)
        if vuln is not None:
            existing.setdefault(vuln, []).append(issue)
    opened = updated = 0
    for vuln, data in found.items():
        body = issue_body(vuln, data)
        # An issue under any id of the advisory is its issue. Of several (the first scan opened one per id),
        # the one kept current is open before closed, under the key before under an alias, oldest first.
        mine = [issue for other in [vuln, *data["aliases"]] for issue in existing.get(other, [])]
        issue = min(mine, key=lambda i: (i.get("state") == "closed", advisory_of(i) != vuln, i["number"]), default=None)
        if issue is None:
            created = gh.write("POST", "/repos/{repo}/issues", {"title": f"OSV {vuln} affects a scanned Opsybots release", "body": body, "labels": [LABEL]})
            labels = [label["name"] if isinstance(label, dict) else label for label in (created or {}).get("labels", [])]
            if LABEL not in labels:
                # GitHub drops labels it will not apply. An issue without the label is invisible to the
                # next run's listing, which would open it again: stop and say which one to fix.
                raise GitHubError(f"issue for {vuln} was created without the {LABEL!r} label ({(created or {}).get('html_url', 'no url returned')}): add it by hand")
            opened += 1
        elif issue.get("state") == "closed":
            if set(data["versions"]) - releases_in(issue.get("body")):
                gh.write("PATCH", f"/repos/{{repo}}/issues/{issue['number']}", {"state": "open", "body": body})
                updated += 1
        elif issue.get("body") != body:
            gh.write("PATCH", f"/repos/{{repo}}/issues/{issue['number']}", {"body": body})
            updated += 1
    return opened, updated


def _get_json(url: str):
    with urllib.request.urlopen(url, timeout=60) as resp:
        return json.loads(resp.read().decode())


def _post_json(url: str, body: dict):
    req = urllib.request.Request(url, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=60) as resp:
        return json.loads(resp.read().decode())


def main(get_json=_get_json, post=_post_json, github=None, today: date | None = None) -> int:
    today = today or datetime.now(timezone.utc).date()  # once: the scan and the log line must agree
    index = get_json(f"{BASE}/releases/index.json")
    versions = releases_to_scan(index, today)
    if not versions:
        print("no release is published yet: nothing to scan")
        return 0
    found = scan(index, get_json, post, today)
    advisories = group(found, read_aliases(found, get_json))
    gh = github or GitHub(os.environ["GITHUB_REPOSITORY"], os.environ["GH_TOKEN"])
    opened, updated = sync_issues(gh, advisories)
    print(f"scanned {versions}: {len(advisories)} advisories under {len(found)} OSV ids, {opened} issues opened, {updated} updated")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
