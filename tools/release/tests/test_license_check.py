# SPDX-License-Identifier: BUSL-1.1
"""license_check.py: every zip a build wrote carries a LICENSE at its root (the dashboard's own in
web.zip, web-assets.zip and jobs.zip, the repository's in every other zip); the dashboard's zips, and no
other, carry one THIRD-PARTY-NOTICES, the same in each; and every SBOM's root names its own artifact's
SPDX id (the dashboard's for web.zip.cdx.json and jobs.zip.cdx.json, the repository LICENSE's for the rest)."""

import json
import zipfile
from pathlib import Path

import pytest

import license as license_terms
import license_check

REPO = Path(__file__).resolve().parents[3]


def make_zip(path: Path, members: dict[str, bytes]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in members.items():
            zf.writestr(name, data)


def test_zips_with_the_licence_pass(tmp_path):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic, "x.py": b""})
    make_zip(tmp_path / "functions" / "f.zip", {"LICENSE": lic})
    assert license_check.problems(tmp_path, lic) == []


def test_a_zip_without_it_fails(tmp_path):
    make_zip(tmp_path / "a.zip", {"x.py": b""})
    assert license_check.problems(tmp_path, b"L") == ["a.zip: no LICENSE at its root"]


def test_a_different_licence_fails(tmp_path):
    make_zip(tmp_path / "a.zip", {"LICENSE": b"other"})
    assert license_check.problems(tmp_path, b"L") == ["a.zip: its LICENSE is not the repository's"]


def test_no_zip_at_all_fails(tmp_path):
    assert license_check.problems(tmp_path, b"L") == [f"{tmp_path}: no zip to check"]


def make_sbom(path: Path, component: object) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps({"metadata": {"component": component}}))


def test_sboms_whose_roots_name_the_licence_pass(tmp_path):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic})
    make_zip(tmp_path / "functions" / "f.zip", {"LICENSE": lic})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "BUSL-1.1"}]})
    make_sbom(tmp_path / "functions" / "f.zip.cdx.json", {"licenses": [{"expression": "BUSL-1.1"}]})
    assert license_check.problems(tmp_path, lic) == []


def test_an_sbom_root_with_another_licence_fails(tmp_path):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "Apache-2.0"}]})
    assert license_check.problems(tmp_path, lic) == ["a.zip.cdx.json: its root licence is Apache-2.0, not BUSL-1.1"]


NO_LICENCE = "a.zip.cdx.json: its root states no licence"
NOT_AN_EXPRESSION = "a.zip.cdx.json: its root licence is not stated as an SPDX expression"


@pytest.mark.parametrize(
    "document, message",
    [
        ({}, NO_LICENCE),
        ({"metadata": {}}, NO_LICENCE),
        ({"metadata": {"component": {}}}, NO_LICENCE),
        ({"metadata": {"component": {"licenses": []}}}, NO_LICENCE),
        ({"metadata": {"component": {"licenses": [{"license": {"id": "BUSL-1.1"}}]}}}, NOT_AN_EXPRESSION),
        ({"metadata": {"component": {"licenses": [{}]}}}, NOT_AN_EXPRESSION),
        ({"metadata": {"component": {"licenses": ["BUSL-1.1"]}}}, NOT_AN_EXPRESSION),
    ],
)
def test_an_sbom_root_without_an_spdx_expression_is_named_not_raised(tmp_path, document, message):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic})
    (tmp_path / "a.zip.cdx.json").write_text(json.dumps(document))
    assert license_check.problems(tmp_path, lic) == [message]


def test_every_failure_is_reported_in_one_pass(tmp_path):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"x.py": b""})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "MIT"}]})
    assert license_check.problems(tmp_path, lic) == [
        "a.zip: no LICENSE at its root",
        "a.zip.cdx.json: its root licence is MIT, not BUSL-1.1",
    ]


def test_the_command_line_needs_exactly_one_directory(tmp_path, capsys):
    assert license_check.main([]) == 2
    assert license_check.main([str(tmp_path), "extra"]) == 2
    captured = capsys.readouterr()
    assert captured.err.count("usage: license_check.py <out-dir>") == 2
    assert captured.out == ""


def test_the_command_line_exits_0_and_says_nothing_when_all_is_well(tmp_path, capsys):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "BUSL-1.1"}]})
    assert license_check.main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_the_command_line_exits_1_with_one_error_annotation_per_problem(tmp_path, capsys):
    make_zip(tmp_path / "a.zip", {"LICENSE": b"other"})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "Apache-2.0"}]})
    assert license_check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "::error::licence: a.zip: its LICENSE is not the repository's",
        "::error::licence: a.zip.cdx.json: its root licence is Apache-2.0, not BUSL-1.1",
    ]


def test_the_command_line_exits_1_for_a_directory_with_no_zip(tmp_path, capsys):
    assert license_check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out == f"::error::licence: {tmp_path}: no zip to check\n"


# ---- the dashboard's zips carry the dashboard's own LICENSE (a fixture file here: the dashboard's
# source is not in a public tree) ----

DASHBOARD = b"OpsyBots Dashboard License\n\nthe dashboard's terms\n"
ROOT = b"Business Source License 1.1\n\nthe repository's terms\n"
NOTICES = b"THIRD-PARTY-NOTICES\n\nthe bundled packages' terms\n"
DASHBOARD_ZIPS = ("web.zip", "web-assets.zip", "jobs.zip")


def dashboard_zip(licence: bytes = DASHBOARD, notices: bytes | None = NOTICES, **more: bytes) -> dict[str, bytes]:
    """A dashboard zip's members: its LICENSE and, unless `notices` is None, its THIRD-PARTY-NOTICES."""
    return {"LICENSE": licence, **({"THIRD-PARTY-NOTICES": notices} if notices is not None else {}), **more}


def test_each_dashboard_zip_is_compared_with_the_dashboards_licence_and_the_rest_with_the_root_one(tmp_path):
    for name in DASHBOARD_ZIPS:
        make_zip(tmp_path / name, dashboard_zip(x=b""))
    make_zip(tmp_path / "cost-watchdog.zip", {"LICENSE": ROOT})
    make_zip(tmp_path / "functions" / "f.zip", {"LICENSE": ROOT})
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == []


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_carrying_the_root_licence_is_refused(tmp_path, name):
    make_zip(tmp_path / name, dashboard_zip(ROOT))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its LICENSE is not the dashboard's"]


@pytest.mark.parametrize("name", ["cost-watchdog.zip", "functions/f.zip"])
def test_an_agent_or_function_zip_carrying_the_dashboards_licence_is_refused(tmp_path, name):
    make_zip(tmp_path / name, {"LICENSE": DASHBOARD})
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its LICENSE is not the repository's"]


def test_a_dashboard_zip_without_a_licence_is_refused(tmp_path):
    make_zip(tmp_path / "jobs.zip", {"x": b"", "THIRD-PARTY-NOTICES": NOTICES})
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == ["jobs.zip: no LICENSE at its root"]


def test_a_dashboard_zip_is_refused_when_there_is_no_dashboard_licence_to_compare_it_with(tmp_path):
    """The dashboard's LICENSE not being on disk must never read as a match."""
    make_zip(tmp_path / "web.zip", dashboard_zip(ROOT))
    assert license_check.problems(tmp_path, ROOT) == ["web.zip: there is no dashboard LICENSE to compare it with"]
    assert license_check.problems(tmp_path, ROOT, None) == ["web.zip: there is no dashboard LICENSE to compare it with"]


def test_an_agents_build_needs_no_dashboard_licence(tmp_path):
    """A tree without the dashboard (the public one) builds the agents only: no dashboard zip, so no dashboard LICENSE is read."""
    make_zip(tmp_path / "cost-watchdog.zip", {"LICENSE": ROOT})
    assert license_check.problems(tmp_path, ROOT) == []


def test_every_dashboard_failure_is_reported_in_one_pass(tmp_path):
    make_zip(tmp_path / "web.zip", dashboard_zip(ROOT, b"other notices"))
    make_zip(tmp_path / "web-assets.zip", {"x": b""})
    make_zip(tmp_path / "jobs.zip", dashboard_zip())
    make_zip(tmp_path / "a.zip", dashboard_zip())
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [
        "a.zip: its LICENSE is not the repository's",
        "a.zip: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do",
        "web-assets.zip: no LICENSE at its root",
        "web-assets.zip: no THIRD-PARTY-NOTICES at its root",
        "web.zip: its LICENSE is not the dashboard's",
        "jobs.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
        "web.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
    ]


@pytest.fixture
def repo_with_dashboard(tmp_path, monkeypatch):
    """A repository root holding a root LICENSE and a dashboard LICENSE, so the command line reads both from it."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "LICENSE").write_bytes(ROOT)
    (repo / "dashboard-LICENSE").write_bytes(DASHBOARD)
    monkeypatch.setattr(license_check, "REPO", repo)
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", repo / "dashboard-LICENSE")
    return repo


def test_the_command_line_compares_the_dashboard_zips_with_the_dashboards_file(tmp_path, capsys, repo_with_dashboard):
    out = tmp_path / "out"
    for name in DASHBOARD_ZIPS:
        make_zip(out / name, dashboard_zip())
    assert license_check.main([str(out)]) == 0
    assert capsys.readouterr().out == ""


def test_the_command_line_names_a_dashboard_zip_with_the_root_licence(tmp_path, capsys, repo_with_dashboard):
    out = tmp_path / "out"
    make_zip(out / "web.zip", dashboard_zip())
    make_zip(out / "jobs.zip", dashboard_zip(ROOT))
    assert license_check.main([str(out)]) == 1
    assert capsys.readouterr().out.splitlines() == ["::error::licence: jobs.zip: its LICENSE is not the dashboard's"]


def test_the_command_line_checks_an_agents_build_in_a_tree_with_no_dashboard_file(tmp_path, capsys, repo_with_dashboard, monkeypatch):
    """The public tree has no dashboard LICENSE and builds the agents only: that must not crash or fail."""
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", repo_with_dashboard / "absent-LICENSE")
    out = tmp_path / "out"
    make_zip(out / "cost-watchdog.zip", {"LICENSE": ROOT})
    assert license_check.main([str(out)]) == 0
    assert capsys.readouterr().out == ""


def test_the_command_line_refuses_a_dashboard_zip_in_a_tree_with_no_dashboard_file(tmp_path, capsys, repo_with_dashboard, monkeypatch):
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", repo_with_dashboard / "absent-LICENSE")
    out = tmp_path / "out"
    make_zip(out / "web.zip", dashboard_zip(ROOT))
    assert license_check.main([str(out)]) == 1
    assert capsys.readouterr().out == "::error::licence: web.zip: there is no dashboard LICENSE to compare it with\n"


# ---- THIRD-PARTY-NOTICES: in every dashboard zip, the same bytes in each, and in no other zip ----


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_without_third_party_notices_is_refused(tmp_path, name):
    for other in DASHBOARD_ZIPS:
        make_zip(tmp_path / other, dashboard_zip(notices=None if other == name else NOTICES))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: no THIRD-PARTY-NOTICES at its root"]


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_whose_notices_differ_from_the_others_is_refused(tmp_path, name):
    for other in DASHBOARD_ZIPS:
        make_zip(tmp_path / other, dashboard_zip(notices=NOTICES + b"one more line\n" if other == name else NOTICES))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its THIRD-PARTY-NOTICES differs from the other dashboard zips'"]


def test_when_no_copy_of_the_notices_is_carried_by_most_dashboard_zips_each_is_named(tmp_path):
    """With no majority there is no telling which copy is the right one, so none is taken as it."""
    for i, name in enumerate(DASHBOARD_ZIPS):
        make_zip(tmp_path / name, dashboard_zip(notices=NOTICES + bytes([65 + i])))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [
        f"{name}: its THIRD-PARTY-NOTICES differs from the other dashboard zips'" for name in ("jobs.zip", "web-assets.zip", "web.zip")
    ]
    for name in DASHBOARD_ZIPS:
        (tmp_path / name).unlink()
    make_zip(tmp_path / "web.zip", dashboard_zip(notices=b"one"))
    make_zip(tmp_path / "jobs.zip", dashboard_zip(notices=b"two"))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [
        "jobs.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
        "web.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
    ]


@pytest.mark.parametrize("name", ["cost-watchdog.zip", "functions/f.zip"])
def test_an_agent_or_function_zip_carrying_third_party_notices_is_refused(tmp_path, name):
    make_zip(tmp_path / name, {"LICENSE": ROOT, "THIRD-PARTY-NOTICES": NOTICES})
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do"]


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_zip_named_like_a_dashboard_zip_below_the_out_dirs_root_is_not_one(tmp_path, name):
    """The dashboard target writes its three zips at the out dir's root, so a template function that
    happens to share a name (functions/jobs.zip) is held to the repository's terms, not the dashboard's."""
    make_zip(tmp_path / "functions" / name, {"LICENSE": ROOT})
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == []
    make_zip(tmp_path / "functions" / name, dashboard_zip())
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [
        f"functions/{name}: its LICENSE is not the repository's",
        f"functions/{name}: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do",
    ]


def test_the_command_line_names_a_dashboard_zip_whose_notices_differ(tmp_path, capsys, repo_with_dashboard):
    out = tmp_path / "out"
    make_zip(out / "web.zip", dashboard_zip())
    make_zip(out / "web-assets.zip", dashboard_zip(notices=b"stale"))
    make_zip(out / "jobs.zip", dashboard_zip())
    assert license_check.main([str(out)]) == 1
    assert capsys.readouterr().out == "::error::licence: web-assets.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'\n"


# ---- each SBOM's root names its own artifact's licence: the dashboard's SBOMs the dashboard's id, every
# other the repository LICENSE's (the real root LICENSE is BUSL-1.1 here; the dashboard's is a fixture) ----

DASHBOARD_SBOMS = ("web.zip.cdx.json", "jobs.zip.cdx.json")
DASHBOARD_ID = "LicenseRef-Opsybots-Commercial"


def expression(spdx: str) -> dict:
    return {"licenses": [{"expression": spdx}]}


def an_agent_zip(out: Path) -> None:
    """problems() needs a zip to check at all; this one is right, so only the SBOMs under test can fail."""
    make_zip(out / "keep.zip", {"LICENSE": ROOT})


def test_each_sbom_root_is_compared_with_its_own_artifacts_licence(tmp_path):
    an_agent_zip(tmp_path)
    for name in DASHBOARD_SBOMS:
        make_sbom(tmp_path / name, expression(DASHBOARD_ID))
    make_sbom(tmp_path / "cost-watchdog.zip.cdx.json", expression("BUSL-1.1"))
    make_sbom(tmp_path / "functions" / "f.zip.cdx.json", expression("BUSL-1.1"))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == []


@pytest.mark.parametrize("name", DASHBOARD_SBOMS)
def test_a_dashboard_sbom_root_carrying_the_repository_licence_is_refused(tmp_path, name):
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / name, expression("BUSL-1.1"))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its root licence is BUSL-1.1, not {DASHBOARD_ID}"]


@pytest.mark.parametrize("name", ["cost-watchdog.zip.cdx.json", "functions/f.zip.cdx.json"])
def test_an_agent_or_function_sbom_root_carrying_the_dashboards_licence_is_refused(tmp_path, name):
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / name, expression(DASHBOARD_ID))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its root licence is {DASHBOARD_ID}, not BUSL-1.1"]


@pytest.mark.parametrize("name", DASHBOARD_SBOMS)
def test_a_dashboard_sbom_is_refused_when_there_is_no_dashboard_licence_to_compare_it_with(tmp_path, name):
    """Even one that names the commercial id: with no dashboard LICENSE on disk nothing says that id is right."""
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / name, expression(DASHBOARD_ID))
    expected = [f"{name}: there is no dashboard LICENSE to compare it with"]
    assert license_check.problems(tmp_path, ROOT) == expected
    assert license_check.problems(tmp_path, ROOT, None) == expected


def test_an_agents_build_needs_no_dashboard_licence_for_its_sboms(tmp_path):
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / "cost-watchdog.zip.cdx.json", expression("BUSL-1.1"))
    make_sbom(tmp_path / "functions" / "f.zip.cdx.json", expression("BUSL-1.1"))
    assert license_check.problems(tmp_path, ROOT) == []


def test_a_dashboard_sbom_is_refused_when_the_dashboard_licence_has_no_known_title(tmp_path):
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / "web.zip.cdx.json", expression(DASHBOARD_ID))
    (problem,) = license_check.problems(tmp_path, ROOT, b"Some Other License\n\nterms\n")
    assert problem.startswith("web.zip.cdx.json: the dashboard LICENSE cannot be compared with it: ")
    assert "not the dashboard's own license title" in problem
    (problem,) = license_check.problems(tmp_path, ROOT, b"\xff\xfe")
    assert problem.startswith("web.zip.cdx.json: the dashboard LICENSE cannot be compared with it: ")


@pytest.mark.parametrize("name", DASHBOARD_SBOMS)
def test_a_dashboard_sbom_without_a_licence_is_named_whatever_the_dashboard_file(tmp_path, name):
    an_agent_zip(tmp_path)
    (tmp_path / name).write_text(json.dumps({"metadata": {"component": {}}}))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"{name}: its root states no licence"]
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: its root states no licence"]


@pytest.mark.parametrize("name", DASHBOARD_SBOMS)
def test_an_sbom_named_like_a_dashboard_one_below_the_out_dirs_root_is_not_one(tmp_path, name):
    """The dashboard target writes its SBOMs at the out dir's root, as it writes its zips: a function's
    SBOM that shares a name is held to the repository's licence."""
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / "functions" / name, expression("BUSL-1.1"))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == []
    make_sbom(tmp_path / "functions" / name, expression(DASHBOARD_ID))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [f"functions/{name}: its root licence is {DASHBOARD_ID}, not BUSL-1.1"]


def test_every_sbom_failure_is_reported_in_one_pass(tmp_path):
    an_agent_zip(tmp_path)
    make_sbom(tmp_path / "web.zip.cdx.json", expression("BUSL-1.1"))
    make_sbom(tmp_path / "jobs.zip.cdx.json", expression(DASHBOARD_ID))
    make_sbom(tmp_path / "a.zip.cdx.json", expression(DASHBOARD_ID))
    assert license_check.problems(tmp_path, ROOT, DASHBOARD) == [
        f"a.zip.cdx.json: its root licence is {DASHBOARD_ID}, not BUSL-1.1",
        f"web.zip.cdx.json: its root licence is BUSL-1.1, not {DASHBOARD_ID}",
    ]


def test_the_command_line_compares_the_dashboards_sboms_with_the_dashboards_file(tmp_path, capsys, repo_with_dashboard):
    out = tmp_path / "out"
    for name in DASHBOARD_ZIPS:
        make_zip(out / name, dashboard_zip())
    make_sbom(out / "web.zip.cdx.json", expression(DASHBOARD_ID))
    make_sbom(out / "jobs.zip.cdx.json", expression("BUSL-1.1"))
    make_zip(out / "cost-watchdog.zip", {"LICENSE": ROOT})
    make_sbom(out / "cost-watchdog.zip.cdx.json", expression("BUSL-1.1"))
    assert license_check.main([str(out)]) == 1
    assert capsys.readouterr().out.splitlines() == [f"::error::licence: jobs.zip.cdx.json: its root licence is BUSL-1.1, not {DASHBOARD_ID}"]


def test_the_command_line_refuses_a_dashboard_sbom_in_a_tree_with_no_dashboard_file(tmp_path, capsys, repo_with_dashboard, monkeypatch):
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", repo_with_dashboard / "absent-LICENSE")
    out = tmp_path / "out"
    make_zip(out / "cost-watchdog.zip", {"LICENSE": ROOT})
    make_sbom(out / "web.zip.cdx.json", expression(DASHBOARD_ID))
    assert license_check.main([str(out)]) == 1
    assert capsys.readouterr().out == "::error::licence: web.zip.cdx.json: there is no dashboard LICENSE to compare it with\n"
