# SPDX-License-Identifier: BUSL-1.1
from datetime import date, datetime, timezone

import pytest
import scan_supported_lines as scan
from ghapi import GitHubError

INDEX = {
    "lines": [
        {"line": "1.1", "lts": False, "firstReleasedOn": "2027-04-01", "supportEndsOn": None, "latest": "v1.1.2"},
        {"line": "1.0", "lts": True, "firstReleasedOn": "2027-01-15", "supportEndsOn": "2030-01-15", "latest": "v1.0.4"},
        {"line": "0.36", "lts": False, "firstReleasedOn": "2026-10-08", "latest": "v0.36.3"},
    ],
    "releases": [{"version": v} for v in ("v1.1.2", "v1.1.0", "v1.0.4", "v1.0.0", "v0.36.3", "v0.36.0")],
}


def test_every_supported_lines_newest_release():
    assert scan.releases_to_scan(INDEX, date(2028, 1, 1)) == ["v1.0.4", "v1.1.2"]
    assert scan.releases_to_scan(INDEX, date(2031, 1, 1)) == ["v1.1.2"]


def test_the_newest_release_while_no_line_is_supported():
    only_zero = {"lines": [INDEX["lines"][2]], "releases": [{"version": "v0.36.0"}, {"version": "v0.36.3"}]}
    assert scan.releases_to_scan(only_zero, date(2026, 12, 1)) == ["v0.36.3"]


def test_scan_reads_each_records_sboms_and_asks_osv_by_purl():
    records = {
        "v1.0.4": {"artifacts": [{"sbom": {"key": "agents/v1.0.4/a.zip.cdx.json"}}, {"kind": "template"}]},
        "v1.1.2": {"artifacts": [{"sbom": {"key": "agents/v1.1.2/a.zip.cdx.json"}}]},
    }
    sboms = {
        "agents/v1.0.4/a.zip.cdx.json": {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}, {"purl": "pkg:pypi/boto3@1.43.64"}]},
        "agents/v1.1.2/a.zip.cdx.json": {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]},
    }

    def get_json(url):
        key = url.removeprefix(scan.BASE + "/")
        if key.startswith("releases/"):
            return records[key.removeprefix("releases/").removesuffix(".json")]
        return sboms[key]

    def post(url, body):
        assert url == scan.OSV
        return {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} if q["package"]["purl"] == "pkg:pypi/urllib3@2.0.0" else {} for q in body["queries"]]}

    found = scan.scan(INDEX, get_json, post, date(2028, 1, 1))
    assert found == {"GHSA-aaaa-bbbb-cccc": {"versions": ["v1.0.4", "v1.1.2"], "packages": ["pkg:pypi/urllib3@2.0.0"]}}


def test_scan_reads_a_record_whose_artifacts_name_their_licences():
    """Each artifact entry carries a `license` string, which the scan neither reads nor trips on."""
    records = {
        "v1.0.4": {"artifacts": [{"license": "BUSL-1.1", "sbom": {"key": "agents/v1.0.4/a.zip.cdx.json"}}, {"kind": "template", "license": "BUSL-1.1"}]},
        "v1.1.2": {"artifacts": [{"license": "LicenseRef-Opsybots-Commercial", "sbom": {"key": "agents/v1.1.2/a.zip.cdx.json"}}]},
    }
    sbom = {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]}

    def get_json(url):
        key = url.removeprefix(scan.BASE + "/")
        return records[key.removeprefix("releases/").removesuffix(".json")] if key.startswith("releases/") else sbom

    post = lambda url, body: {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} for _ in body["queries"]]}
    found = scan.scan(INDEX, get_json, post, date(2028, 1, 1))
    assert found == {"GHSA-aaaa-bbbb-cccc": {"versions": ["v1.0.4", "v1.1.2"], "packages": ["pkg:pypi/urllib3@2.0.0"]}}


OSV_VULNS = "https://api.osv.dev/v1/vulns/"


def osv_records(*records):
    """get_json over OSV's vulns endpoint, one record per id; `asked` keeps the URLs read, in order."""
    by_url = {OSV_VULNS + r["id"]: r for r in records}

    def get_json(url):
        get_json.asked.append(url)
        return by_url[url]

    get_json.asked = []
    return get_json


class FakeGitHub:
    def __init__(self, issues, drop_labels=False):
        self.issues = issues
        self.drop_labels = drop_labels  # GitHub silently dropping the labels of a new issue
        self.calls = []
        self.listed = []

    def paged(self, path, key=None, params=None, limit=20):
        self.listed.append((path, params))
        return self.issues

    def write(self, method, path, body):
        self.calls.append((method, path, body))
        labels = [] if self.drop_labels else body.get("labels", [])
        n = len(self.calls)
        return {"number": n, "html_url": f"https://github.com/o/r/issues/{n}", "labels": [{"name": name} for name in labels]}


def test_one_issue_per_advisory_opened_once_and_updated_when_the_lines_change():
    found = {"GHSA-aaaa-bbbb-cccc": {"versions": ["v1.0.4"], "packages": ["pkg:pypi/urllib3@2.0.0"], "aliases": []}}
    gh = FakeGitHub([])
    assert scan.sync_issues(gh, found) == (1, 0)
    assert gh.calls[0][0] == "POST" and gh.calls[0][2]["labels"] == ["supported-lines-scan"]
    title, body = gh.calls[0][2]["title"], gh.calls[0][2]["body"]
    same = FakeGitHub([{"title": title, "number": 7, "body": body}])
    assert scan.sync_issues(same, found) == (0, 0)
    moved = {"GHSA-aaaa-bbbb-cccc": {"versions": ["v1.0.4", "v1.1.2"], "packages": ["pkg:pypi/urllib3@2.0.0"], "aliases": []}}
    stale = FakeGitHub([{"title": title, "number": 7, "body": body}])
    assert scan.sync_issues(stale, moved) == (0, 1)
    assert stale.calls[0][:2] == ("PATCH", "/repos/{repo}/issues/7")


# ---- which releases are scanned ----


def test_the_last_support_day_is_still_supported():
    # supportEndsOn is the last supported day, inclusive (record.py).
    assert scan.releases_to_scan(INDEX, date(2030, 1, 15)) == ["v1.0.4", "v1.1.2"]
    assert scan.releases_to_scan(INDEX, date(2030, 1, 16)) == ["v1.1.2"]


def lines_with(*latest):
    return {"lines": [{"line": "x", "supportEndsOn": None, "latest": v} for v in latest], "releases": [{"version": v} for v in latest]}


def test_releases_are_ordered_as_versions_not_as_text():
    assert scan.releases_to_scan(lines_with("v1.10.0", "v1.9.0"), date(2028, 1, 1)) == ["v1.9.0", "v1.10.0"]


def test_the_newest_release_overall_is_the_highest_version_not_the_last_text():
    index = {"lines": [], "releases": [{"version": v} for v in ("v0.9.5", "v0.10.0", "v0.9.0")]}
    assert scan.releases_to_scan(index, date(2028, 1, 1)) == ["v0.10.0"]


# ---- the SBOM and the OSV question ----


def test_a_component_without_a_purl_is_not_asked_about():
    sbom = {"components": [{"purl": "pkg:pypi/b@1"}, {"name": "no-purl"}, {"purl": ""}, {"purl": None}, {"purl": "pkg:pypi/a@1"}, {"purl": "pkg:pypi/b@1"}]}
    assert scan.purls(sbom) == ["pkg:pypi/a@1", "pkg:pypi/b@1"]
    assert scan.purls({}) == []


def world(sboms_by_version):
    """get_json over a fake bucket: a record per version naming one SBOM, and the SBOMs."""

    def get_json(url):
        key = url.removeprefix(scan.BASE + "/")
        if key.startswith("releases/"):
            return {"artifacts": [{"sbom": {"key": f"agents/{key.removeprefix('releases/').removesuffix('.json')}/a.zip.cdx.json"}}]}
        return sboms_by_version[key.split("/")[1]]

    return get_json


def test_the_versions_of_an_advisory_are_sorted_as_versions():
    sbom = {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]}
    post = lambda url, body: {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} for _ in body["queries"]]}
    found = scan.scan(lines_with("v1.10.0", "v1.9.0"), world({"v1.10.0": sbom, "v1.9.0": sbom}), post, date(2028, 1, 1))
    assert found["GHSA-aaaa-bbbb-cccc"]["versions"] == ["v1.9.0", "v1.10.0"]


def test_osv_is_asked_a_thousand_purls_at_a_time():
    asked = []

    def post(url, body):
        asked.append(len(body["queries"]))
        return {"results": [{"vulns": [{"id": "PYSEC-1"}]} if q["package"]["purl"] == "pkg:pypi/z@1" else {} for q in body["queries"]]}

    packages = [f"pkg:pypi/p{n:04d}@1" for n in range(1000)]
    assert scan.query_osv(packages, post) == {}
    assert asked == [1000]
    asked.clear()
    assert scan.query_osv(packages + ["pkg:pypi/z@1"], post) == {"pkg:pypi/z@1": ["PYSEC-1"]}
    assert asked == [1000, 1]


@pytest.mark.parametrize(
    "answer",
    [
        None,  # a response with no body
        {},  # no results key at all
        {"results": None},
        {"results": []},  # shorter than the question
        {"results": [{}]},  # shorter than the question
        {"results": [{}, {}, {}]},  # longer than the question
    ],
)
def test_an_answer_that_does_not_fit_the_question_is_an_error_not_a_clean_scan(answer):
    with pytest.raises(ValueError, match="incomplete answer"):
        scan.query_osv(["pkg:pypi/a@1", "pkg:pypi/b@1"], lambda url, body: answer)


@pytest.mark.parametrize("result", [None, [], 0, "", "clean"], ids=["null", "a-list", "zero", "empty-string", "a-string"])
def test_a_result_that_is_not_an_object_is_an_incomplete_answer_not_a_clean_one(result):
    """OSV answers a purl it knows no vulnerability in with an empty object, {}. A null (or anything else
    that is not an object) in its place says nothing about the purl, so it must not read as clean."""
    answer = {"results": [result, {"vulns": [{"id": "GHSA-1"}]}]}
    with pytest.raises(ValueError, match="incomplete answer"):
        scan.query_osv(["pkg:pypi/a@1", "pkg:pypi/b@1"], lambda url, body: answer)


@pytest.mark.parametrize("vulns", [None, {}, "GHSA-1", 0], ids=["null", "an-object", "a-string", "zero"])
def test_vulns_that_are_not_a_list_are_an_incomplete_answer_not_a_clean_one(vulns):
    answer = {"results": [{"vulns": vulns}, {"vulns": [{"id": "GHSA-1"}]}]}
    with pytest.raises(ValueError, match="incomplete answer"):
        scan.query_osv(["pkg:pypi/a@1", "pkg:pypi/b@1"], lambda url, body: answer)


def test_an_empty_result_and_an_empty_vulns_list_are_a_purl_osv_knows_no_vulnerability_in():
    answer = {"results": [{}, {"vulns": []}, {"vulns": [{"id": "GHSA-1"}]}]}
    assert scan.query_osv(["pkg:pypi/a@1", "pkg:pypi/b@1", "pkg:pypi/c@1"], lambda url, body: answer) == {"pkg:pypi/c@1": ["GHSA-1"]}


def test_a_result_with_a_next_page_token_is_followed_for_that_purl_alone():
    asked = []

    def post(url, body):
        asked.append(body["queries"])
        if len(asked) == 1:
            return {"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": "t1"}, {"vulns": [{"id": "GHSA-9"}]}]}
        return {"results": [{"vulns": [{"id": "GHSA-2"}]}]}

    assert scan.query_osv(["pkg:pypi/a@1", "pkg:pypi/b@1"], post) == {"pkg:pypi/a@1": ["GHSA-1", "GHSA-2"], "pkg:pypi/b@1": ["GHSA-9"]}
    assert asked[1] == [{"package": {"purl": "pkg:pypi/a@1"}, "page_token": "t1"}]
    assert len(asked) == 2


def test_pagination_is_bounded_and_the_bound_is_inclusive():
    asked = []

    def endless(url, body):
        asked.append(body)
        if len(asked) > scan.OSV_MAX_PAGES + 2:
            raise AssertionError("followed past the bound")
        return {"results": [{"vulns": [{"id": "GHSA-1"}], "next_page_token": f"t{len(asked)}"}]}

    with pytest.raises(ValueError, match="still paginating"):
        scan.query_osv(["pkg:pypi/a@1"], endless)
    assert len(asked) == scan.OSV_MAX_PAGES

    last = []

    def ends_on_the_last_page(url, body):
        last.append(body)
        return {"results": [{"vulns": [{"id": "GHSA-1"}], **({"next_page_token": "more"} if len(last) < scan.OSV_MAX_PAGES else {})}]}

    assert scan.query_osv(["pkg:pypi/a@1"], ends_on_the_last_page) == {"pkg:pypi/a@1": ["GHSA-1"]}
    assert len(last) == scan.OSV_MAX_PAGES


def test_a_release_with_nothing_to_scan_is_an_error_not_a_clean_scan():
    def never_asked(url, body):
        raise AssertionError("OSV must not be asked an empty question")

    index = lines_with("v1.0.0")
    for sbom in ({"components": []}, {"components": [{"name": "no-purl"}]}):
        with pytest.raises(ValueError, match=r"v1\.0\.0: .*no purl"):
            scan.scan(index, world({"v1.0.0": sbom}), never_asked, date(2028, 1, 1))
    template_only = {"artifacts": [{"kind": "template"}]}
    with pytest.raises(ValueError, match="no purl"):
        scan.scan(index, lambda url: template_only, never_asked, date(2028, 1, 1))


# ---- main ----


def test_main_scans_and_reports(capsys):
    sbom = {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]}
    post = lambda url, body: {"results": [{"vulns": [{"id": "GHSA-aaaa-bbbb-cccc"}]} for _ in body["queries"]]}
    get_json = world({"v1.0.4": sbom, "v1.1.2": sbom})
    gh = FakeGitHub([])
    osv = osv_records({"id": "GHSA-aaaa-bbbb-cccc"})
    index_aware = lambda url: INDEX if url.endswith("/releases/index.json") else osv(url) if url.startswith(OSV_VULNS) else get_json(url)
    assert scan.main(index_aware, post, gh, date(2028, 1, 1)) == 0
    assert "scanned ['v1.0.4', 'v1.1.2']: 1 advisories under 1 OSV ids, 1 issues opened, 0 updated" in capsys.readouterr().out
    assert [c[0] for c in gh.calls] == ["POST"]


def test_main_with_no_release_published_yet_says_so_and_exits_green(capsys, monkeypatch):
    monkeypatch.delenv("GITHUB_REPOSITORY", raising=False)
    monkeypatch.delenv("GH_TOKEN", raising=False)

    def never_asked(url, body):
        raise AssertionError("OSV must not be asked")

    assert scan.main(lambda url: {"lines": [], "releases": []}, never_asked, None, date(2028, 1, 1)) == 0
    assert "nothing to scan" in capsys.readouterr().out


@pytest.mark.parametrize(
    "index",
    [{}, {"lines": []}, {"releases": []}, {"lines": None, "releases": []}, {"lines": [], "releases": {}}, [], None],
    ids=["empty", "no-releases", "no-lines", "lines-null", "releases-not-a-list", "a-list", "null"],
)
def test_a_malformed_index_fails_the_run_instead_of_reading_as_nothing_to_scan(index, capsys):
    def never_asked(url, body):
        raise AssertionError("OSV must not be asked")

    with pytest.raises(ValueError, match="must hold a lines list and a releases list"):
        scan.main(lambda url: index, never_asked, FakeGitHub([]), date(2028, 1, 1))
    assert "nothing to scan" not in capsys.readouterr().out


def test_main_reads_the_clock_once(monkeypatch, capsys):
    reads = []

    class Clock:
        @staticmethod
        def now(tz=None):
            reads.append(tz)
            return datetime(2028, 1, 1, tzinfo=timezone.utc)

    monkeypatch.setattr(scan, "datetime", Clock)
    sbom = {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]}
    post = lambda url, body: {"results": [{} for _ in body["queries"]]}
    get_json = world({"v1.0.4": sbom, "v1.1.2": sbom})
    assert scan.main(lambda url: INDEX if url.endswith("/index.json") else get_json(url), post, FakeGitHub([]), None) == 0
    assert len(reads) == 1


def test_main_lets_an_empty_sbom_fail_the_run():
    get_json = world({"v1.0.4": {"components": []}, "v1.1.2": {"components": []}})
    with pytest.raises(ValueError, match="no purl"):
        scan.main(lambda url: INDEX if url.endswith("/index.json") else get_json(url), lambda url, body: {"results": []}, FakeGitHub([]), date(2028, 1, 1))


# ---- the issues ----

ADVISORY = "GHSA-aaaa-bbbb-cccc"
PACKAGES = ["pkg:pypi/urllib3@2.0.0"]


def found_for(*versions, aliases=()):
    return {ADVISORY: {"versions": list(versions), "packages": PACKAGES, "aliases": list(aliases)}}


def issue(*versions, number=7, state="open", vuln=ADVISORY, **over):
    body = scan.issue_body(vuln, {"versions": list(versions), "packages": PACKAGES, "aliases": []})
    return {"title": f"OSV {vuln} affects a scanned Opsybots release", "number": number, "body": body, "state": state, **over}


def test_the_listing_asks_for_the_label_and_every_state():
    gh = FakeGitHub([])
    scan.sync_issues(gh, found_for("v1.0.4"))
    assert gh.listed == [("/repos/{repo}/issues", {"labels": "supported-lines-scan", "state": "all"})]


def test_a_closed_issue_for_the_same_advisory_is_a_ruling_and_stays_closed():
    gh = FakeGitHub([issue("v1.0.4", state="closed")])
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (0, 0)
    assert gh.calls == []


def test_a_closed_issue_stays_closed_when_the_advisory_reaches_fewer_releases():
    gh = FakeGitHub([issue("v1.0.4", "v1.1.2", state="closed")])
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (0, 0)
    assert gh.calls == []


def test_a_closed_issue_is_reopened_with_the_new_body_when_a_new_release_is_reached():
    gh = FakeGitHub([issue("v1.0.4", state="closed")])
    assert scan.sync_issues(gh, found_for("v1.0.4", "v1.1.2")) == (0, 1)
    new_body = scan.issue_body(ADVISORY, found_for("v1.0.4", "v1.1.2")[ADVISORY])
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/7", {"state": "open", "body": new_body})]


@pytest.mark.parametrize("closed_first", [True, False])
def test_an_open_issue_outranks_a_closed_one_for_the_same_advisory(closed_first):
    closed, opened = issue("v1.0.4", number=9, state="closed"), issue("v1.0.4", number=7)
    gh = FakeGitHub([closed, opened] if closed_first else [opened, closed])
    assert scan.sync_issues(gh, found_for("v1.0.4", "v1.1.2")) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/7", {"body": scan.issue_body(ADVISORY, found_for("v1.0.4", "v1.1.2")[ADVISORY])})]


def test_a_pull_request_titled_like_an_issue_is_not_the_issue():
    pr = issue("v1.0.4", pull_request={"url": "https://api.github.com/repos/o/r/pulls/3"})
    gh = FakeGitHub([pr])
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (1, 0)
    assert [c[0] for c in gh.calls] == ["POST"]


def test_a_retitled_issue_is_found_by_the_marker_in_its_body():
    gh = FakeGitHub([issue("v1.0.4", title="urllib3 again")])
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (0, 0)
    assert gh.calls == []


def test_an_issue_whose_marker_was_edited_out_is_found_by_its_title_and_gets_the_marker_back():
    gh = FakeGitHub([issue("v1.0.4", body="my own notes, no marker")])
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (0, 1)
    assert gh.calls[0][0] == "PATCH" and scan.MARKER.format(ADVISORY) in gh.calls[0][2]["body"]


def test_a_labelled_issue_that_is_not_about_an_advisory_is_ignored():
    # "Triage GHSA-... notes" would give GHSA-... as its second word; "Notes" has no second word at all.
    others = [{"title": f"Triage {ADVISORY} notes", "number": 3, "body": "", "state": "open"}, {"title": "Notes", "number": 4, "body": None, "state": "open"}]
    gh = FakeGitHub(others)
    assert scan.sync_issues(gh, found_for("v1.0.4")) == (1, 0)
    assert [c[0] for c in gh.calls] == ["POST"]


def test_an_issue_post_github_answered_with_no_body_is_an_error():
    """ghapi returns None for an empty response body: no labels to check, so the scan stops rather than
    opening the same issue again next week."""

    class NoBody(FakeGitHub):
        def write(self, method, path, body):
            self.calls.append((method, path, body))

    gh = NoBody([])
    with pytest.raises(GitHubError, match=r"created without the 'supported-lines-scan' label \(no url returned\)"):
        scan.sync_issues(gh, found_for("v1.0.4"))
    assert [c[0] for c in gh.calls] == ["POST"]


def test_an_issue_the_scan_just_opened_without_its_label_is_an_error_naming_it():
    gh = FakeGitHub([], drop_labels=True)
    with pytest.raises(GitHubError, match=r"supported-lines-scan.*https://github.com/o/r/issues/1"):
        scan.sync_issues(gh, found_for("v1.0.4"))


def test_the_body_says_what_it_covers_asks_for_comments_and_names_the_runbook_heading():
    body = scan.issue_body(ADVISORY, found_for("v1.0.4")[ADVISORY])
    assert scan.MARKER.format(ADVISORY) in body
    assert "the release runbook, 'A security patch on several lines'" in body
    # True while no line is supported (0.x) as well as once lines carry support.
    assert "ship the fix: in the next release while no line is supported, and as a patch on each supported line once lines carry support" in body
    # The rule sync_issues applies to a closed issue, stated as it applies it.
    assert "stays closed until a later scan finds the advisory in a release this description does not name, when the scan reopens it" in body
    assert "listed above that it did not name" not in body
    assert "triage notes in comments, not in this description" in body
    assert "each supported line's newest release, or the newest release while no line is supported" in body
    assert "affects a supported release" not in body
    title = FakeGitHub([])
    scan.sync_issues(title, found_for("v1.0.4"))
    assert "supported" not in title.calls[0][2]["title"]  # a 0.x scan covers no supported line


# ---- one issue per vulnerability, under every id OSV gives it ----

PYSEC = "PYSEC-2026-1"
CVE = "CVE-2026-1"


def test_each_advisorys_own_record_is_read_once_for_its_aliases():
    get_json = osv_records({"id": ADVISORY, "aliases": [PYSEC, CVE]}, {"id": PYSEC, "aliases": [CVE, ADVISORY, PYSEC]})
    assert scan.read_aliases([PYSEC, ADVISORY], get_json) == {ADVISORY: [CVE, PYSEC], PYSEC: [CVE, ADVISORY]}
    assert get_json.asked == [f"https://api.osv.dev/v1/vulns/{PYSEC}", f"https://api.osv.dev/v1/vulns/{ADVISORY}"]


def test_a_record_with_no_aliases_names_none():
    # OSV leaves an empty field out of the record rather than sending an empty list.
    assert scan.read_aliases([ADVISORY], osv_records({"id": ADVISORY})) == {ADVISORY: []}


@pytest.mark.parametrize(
    "record",
    [None, [], "GHSA-1", {}, {"id": "GHSA-other"}, {"id": ADVISORY, "aliases": None}, {"id": ADVISORY, "aliases": PYSEC}, {"id": ADVISORY, "aliases": [None]}, {"id": ADVISORY, "aliases": [""]}],
    ids=["null", "a-list", "a-string", "no-id", "another-id", "aliases-null", "aliases-a-string", "an-alias-null", "an-alias-empty"],
)
def test_a_record_that_is_not_the_advisorys_own_is_an_incomplete_answer(record):
    """A record that does not say which advisory it is, or whose aliases are not a list of ids, says nothing
    about which ids are one vulnerability. Read as "no aliases", it would open an issue per id again."""
    with pytest.raises(ValueError, match="incomplete answer"):
        scan.read_aliases([ADVISORY], lambda url: record)


def test_a_failed_record_read_fails_the_run():
    def unreachable(url):
        raise OSError("api.osv.dev: connection reset")

    with pytest.raises(OSError, match="connection reset"):
        scan.read_aliases([ADVISORY], unreachable)


def test_ids_that_name_each_other_are_one_advisory_keyed_by_its_ghsa_id():
    found = {ADVISORY: {"versions": ["v1.10.0"], "packages": ["pkg:pypi/urllib3@2.0.0"]}, PYSEC: {"versions": ["v1.9.0", "v1.10.0"], "packages": ["pkg:pypi/aaa@1"]}}
    grouped = scan.group(found, {ADVISORY: [CVE, PYSEC], PYSEC: [ADVISORY, CVE]})
    assert grouped == {ADVISORY: {"aliases": [CVE, PYSEC], "versions": ["v1.9.0", "v1.10.0"], "packages": ["pkg:pypi/aaa@1", "pkg:pypi/urllib3@2.0.0"]}}


@pytest.mark.parametrize("named_by", ["ghsa", "pysec"])
def test_one_record_naming_the_other_is_enough(named_by):
    aliases = {ADVISORY: [PYSEC], PYSEC: []} if named_by == "ghsa" else {ADVISORY: [], PYSEC: [ADVISORY]}
    found = {ADVISORY: {"versions": ["v1.0.4"], "packages": PACKAGES}, PYSEC: {"versions": ["v1.0.4"], "packages": PACKAGES}}
    assert list(scan.group(found, aliases)) == [ADVISORY]


def test_ids_that_name_the_same_cve_are_one_advisory():
    found = {ADVISORY: {"versions": ["v1.0.4"], "packages": PACKAGES}, PYSEC: {"versions": ["v1.0.4"], "packages": PACKAGES}}
    assert scan.group(found, {ADVISORY: [CVE], PYSEC: [CVE]}) == {ADVISORY: {"aliases": [CVE, PYSEC], "versions": ["v1.0.4"], "packages": PACKAGES}}


def test_ids_that_share_no_alias_stay_apart():
    found = {ADVISORY: {"versions": ["v1.0.4"], "packages": PACKAGES}, PYSEC: {"versions": ["v1.1.2"], "packages": ["pkg:pypi/aaa@1"]}}
    grouped = scan.group(found, {ADVISORY: ["CVE-2026-2"], PYSEC: [CVE]})
    assert grouped == {
        ADVISORY: {"aliases": ["CVE-2026-2"], "versions": ["v1.0.4"], "packages": PACKAGES},
        PYSEC: {"aliases": [CVE], "versions": ["v1.1.2"], "packages": ["pkg:pypi/aaa@1"]},
    }


def test_without_a_ghsa_id_osv_answered_with_the_advisory_is_keyed_by_its_first_id():
    """The title says OSV's advisory affects the release, so it names an id OSV answered the query with: a GHSA
    id only an alias names (its own record may not list the version) does not become the title."""
    found = {"PYSEC-2026-2": {"versions": ["v1.0.4"], "packages": PACKAGES}, PYSEC: {"versions": ["v1.0.4"], "packages": PACKAGES}}
    grouped = scan.group(found, {"PYSEC-2026-2": [PYSEC, ADVISORY], PYSEC: ["PYSEC-2026-2"]})
    assert list(grouped) == [PYSEC] and grouped[PYSEC]["aliases"] == [ADVISORY, "PYSEC-2026-2"]


def test_of_two_ghsa_ids_the_first_is_the_key():
    found = {"GHSA-zzzz-zzzz-zzzz": {"versions": ["v1.0.4"], "packages": PACKAGES}, PYSEC: {"versions": ["v1.0.4"], "packages": PACKAGES}, ADVISORY: {"versions": ["v1.0.4"], "packages": PACKAGES}}
    grouped = scan.group(found, {"GHSA-zzzz-zzzz-zzzz": [CVE], PYSEC: [CVE], ADVISORY: [CVE]})
    assert list(grouped) == [ADVISORY] and grouped[ADVISORY]["aliases"] == [CVE, "GHSA-zzzz-zzzz-zzzz", PYSEC]


def test_the_issue_is_titled_by_the_key_and_its_body_names_every_alias():
    gh = FakeGitHub([])
    assert scan.sync_issues(gh, found_for("v1.0.4", aliases=[CVE, PYSEC])) == (1, 0)
    title, body = gh.calls[0][2]["title"], gh.calls[0][2]["body"]
    assert title == f"OSV {ADVISORY} affects a scanned Opsybots release"
    assert body.startswith(scan.MARKER.format(ADVISORY) + "\n") and body.count("<!-- supported-lines-scan:") == 1
    assert f"Also known as: `{CVE}`, `{PYSEC}`\n" in body
    assert "Also known as" not in scan.issue_body(ADVISORY, found_for("v1.0.4")[ADVISORY])


@pytest.mark.parametrize("vuln", [PYSEC, CVE])
def test_an_issue_under_any_id_of_the_advisory_is_its_issue(vuln):
    gh = FakeGitHub([issue("v1.0.4", vuln=vuln)])
    found = found_for("v1.0.4", aliases=[CVE, PYSEC])
    assert scan.sync_issues(gh, found) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/7", {"body": scan.issue_body(ADVISORY, found[ADVISORY])})]


@pytest.mark.parametrize("vuln", [PYSEC, CVE])
def test_a_retitled_issue_under_an_alias_is_found_by_its_marker(vuln):
    gh = FakeGitHub([issue("v1.0.4", vuln=vuln, state="closed", title="pyjwt, not applicable")])
    assert scan.sync_issues(gh, found_for("v1.0.4", aliases=[CVE, PYSEC])) == (0, 0)
    assert gh.calls == []


@pytest.mark.parametrize("ghsa_first", [True, False])
def test_closed_issues_under_two_ids_stay_closed_and_the_ghsa_one_is_reopened_when_a_release_is_added(ghsa_first):
    # The state the first scan left: a GHSA issue and its PYSEC duplicate, both closed as rulings. The GHSA
    # one is numbered the newer here, so it is reopened for its id and not for its age.
    ghsa, dup = issue("v1.0.4", number=700, state="closed"), issue("v1.0.4", number=683, state="closed", vuln=PYSEC)
    listing = [ghsa, dup] if ghsa_first else [dup, ghsa]
    gh = FakeGitHub(listing)
    assert scan.sync_issues(gh, found_for("v1.0.4", aliases=[CVE, PYSEC])) == (0, 0)
    assert gh.calls == []
    grown = found_for("v1.0.4", "v1.1.2", aliases=[CVE, PYSEC])
    gh = FakeGitHub(listing)
    assert scan.sync_issues(gh, grown) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/700", {"state": "open", "body": scan.issue_body(ADVISORY, grown[ADVISORY])})]


@pytest.mark.parametrize("closed_first", [True, False])
def test_an_open_issue_under_an_alias_outranks_the_closed_one_under_the_key(closed_first):
    closed, opened = issue("v1.0.4", number=683, state="closed"), issue("v1.0.4", number=700, vuln=PYSEC)
    gh = FakeGitHub([closed, opened] if closed_first else [opened, closed])
    found = found_for("v1.0.4", aliases=[CVE, PYSEC])
    assert scan.sync_issues(gh, found) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/700", {"body": scan.issue_body(ADVISORY, found[ADVISORY])})]


@pytest.mark.parametrize("ghsa_first", [True, False])
def test_of_two_open_issues_the_one_under_the_key_is_kept_current(ghsa_first):
    ghsa, dup = issue("v1.0.4", number=700), issue("v1.0.4", number=683, vuln=PYSEC)
    gh = FakeGitHub([ghsa, dup] if ghsa_first else [dup, ghsa])
    found = found_for("v1.0.4", aliases=[CVE, PYSEC])
    assert scan.sync_issues(gh, found) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/700", {"body": scan.issue_body(ADVISORY, found[ADVISORY])})]


@pytest.mark.parametrize("older_first", [True, False])
def test_of_two_open_issues_under_the_same_id_the_older_is_kept_current(older_first):
    older, newer = issue("v1.0.4", number=683, vuln=PYSEC), issue("v1.0.4", number=700, vuln=PYSEC)
    gh = FakeGitHub([older, newer] if older_first else [newer, older])
    found = found_for("v1.0.4", aliases=[CVE, PYSEC])
    assert scan.sync_issues(gh, found) == (0, 1)
    assert gh.calls == [("PATCH", "/repos/{repo}/issues/683", {"body": scan.issue_body(ADVISORY, found[ADVISORY])})]


def a_release_osv_answers_twice():
    """main's inputs for v1.0.4 shipping one package OSV answers with a GHSA and a PYSEC id naming each other."""
    sbom = {"components": [{"purl": "pkg:pypi/urllib3@2.0.0"}]}
    post = lambda url, body: {"results": [{"vulns": [{"id": PYSEC}, {"id": ADVISORY}]} for _ in body["queries"]]}
    records = osv_records({"id": ADVISORY, "aliases": [CVE, PYSEC]}, {"id": PYSEC, "aliases": [ADVISORY, CVE]})
    bucket = world({"v1.0.4": sbom})
    index = lines_with("v1.0.4")
    return (lambda url: index if url.endswith("/releases/index.json") else records(url) if url.startswith(OSV_VULNS) else bucket(url)), post


def test_main_opens_one_issue_for_an_advisory_osv_answers_under_two_ids_and_the_next_run_touches_nothing(capsys):
    get_json, post = a_release_osv_answers_twice()
    first = FakeGitHub([])
    assert scan.main(get_json, post, first, date(2028, 1, 1)) == 0
    assert "1 advisories under 2 OSV ids, 1 issues opened, 0 updated" in capsys.readouterr().out
    [(method, _path, created)] = first.calls
    assert method == "POST" and created["title"] == f"OSV {ADVISORY} affects a scanned Opsybots release"
    second = FakeGitHub([{"title": created["title"], "number": 1, "body": created["body"], "state": "open"}])
    assert scan.main(get_json, post, second, date(2028, 1, 1)) == 0
    assert "0 issues opened, 0 updated" in capsys.readouterr().out
    assert second.calls == []


def test_main_over_the_first_scans_closed_issues_opens_and_updates_nothing(capsys):
    """The first scan (v0.36.0, before aliases were read) wrote one issue per id, each body naming that id
    alone and no aliases; both were then closed. Reading them now changes nothing."""
    get_json, post = a_release_osv_answers_twice()
    closed = [issue("v1.0.4", number=683, state="closed"), issue("v1.0.4", number=700, state="closed", vuln=PYSEC)]
    for run in range(2):
        gh = FakeGitHub(closed)
        assert scan.main(get_json, post, gh, date(2028, 1, 1)) == 0
        assert "1 advisories under 2 OSV ids, 0 issues opened, 0 updated" in capsys.readouterr().out
        assert gh.calls == []
