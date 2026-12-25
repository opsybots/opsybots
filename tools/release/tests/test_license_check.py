# SPDX-License-Identifier: Apache-2.0
"""license_check.py: every zip a build wrote carries the repository's LICENSE at its root; the dashboard's
zips, and no other, carry one THIRD-PARTY-NOTICES, the same in each; and every SBOM's root names the
LICENSE's SPDX id."""

import json
import zipfile
from pathlib import Path

import pytest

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
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "Apache-2.0"}]})
    make_sbom(tmp_path / "functions" / "f.zip.cdx.json", {"licenses": [{"expression": "Apache-2.0"}]})
    assert license_check.problems(tmp_path, lic) == []


def test_an_sbom_root_with_another_licence_fails(tmp_path):
    lic = (REPO / "LICENSE").read_bytes()
    make_zip(tmp_path / "a.zip", {"LICENSE": lic})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "BUSL-1.1"}]})
    assert license_check.problems(tmp_path, lic) == ["a.zip.cdx.json: its root licence is BUSL-1.1, not Apache-2.0"]


NO_LICENCE = "a.zip.cdx.json: its root states no licence"
NOT_AN_EXPRESSION = "a.zip.cdx.json: its root licence is not stated as an SPDX expression"


@pytest.mark.parametrize(
    "document, message",
    [
        ({}, NO_LICENCE),
        ({"metadata": {}}, NO_LICENCE),
        ({"metadata": {"component": {}}}, NO_LICENCE),
        ({"metadata": {"component": {"licenses": []}}}, NO_LICENCE),
        ({"metadata": {"component": {"licenses": [{"license": {"id": "Apache-2.0"}}]}}}, NOT_AN_EXPRESSION),
        ({"metadata": {"component": {"licenses": [{}]}}}, NOT_AN_EXPRESSION),
        ({"metadata": {"component": {"licenses": ["Apache-2.0"]}}}, NOT_AN_EXPRESSION),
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
        "a.zip.cdx.json: its root licence is MIT, not Apache-2.0",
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
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "Apache-2.0"}]})
    assert license_check.main([str(tmp_path)]) == 0
    captured = capsys.readouterr()
    assert captured.out == "" and captured.err == ""


def test_the_command_line_exits_1_with_one_error_annotation_per_problem(tmp_path, capsys):
    make_zip(tmp_path / "a.zip", {"LICENSE": b"other"})
    make_sbom(tmp_path / "a.zip.cdx.json", {"licenses": [{"expression": "BUSL-1.1"}]})
    assert license_check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out.splitlines() == [
        "::error::licence: a.zip: its LICENSE is not the repository's",
        "::error::licence: a.zip.cdx.json: its root licence is BUSL-1.1, not Apache-2.0",
    ]


def test_the_command_line_exits_1_for_a_directory_with_no_zip(tmp_path, capsys):
    assert license_check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out == f"::error::licence: {tmp_path}: no zip to check\n"


# ---- the dashboard's zips: the same LICENSE as every other, and THIRD-PARTY-NOTICES ----

ROOT = (REPO / "LICENSE").read_bytes()
OLD_DASHBOARD = b"OpsyBots Dashboard License\n\nthe terms the dashboard had before v2.0.0\n"
NOTICES = b"THIRD-PARTY-NOTICES\n\nthe bundled packages' terms\n"
DASHBOARD_ZIPS = ("web.zip", "web-assets.zip", "jobs.zip")


def dashboard_zip(licence: bytes = ROOT, notices: bytes | None = NOTICES, **more: bytes) -> dict[str, bytes]:
    """A dashboard zip's members: its LICENSE and, unless `notices` is None, its THIRD-PARTY-NOTICES."""
    return {"LICENSE": licence, **({"THIRD-PARTY-NOTICES": notices} if notices is not None else {}), **more}


def test_every_zip_is_compared_with_the_one_license(tmp_path):
    for name in DASHBOARD_ZIPS:
        make_zip(tmp_path / name, dashboard_zip(x=b""))
    make_zip(tmp_path / "cost-watchdog.zip", {"LICENSE": ROOT})
    make_zip(tmp_path / "functions" / "f.zip", {"LICENSE": ROOT})
    for name in ("web.zip.cdx.json", "jobs.zip.cdx.json", "cost-watchdog.zip.cdx.json", "functions/f.zip.cdx.json"):
        make_sbom(tmp_path / name, {"licenses": [{"expression": "Apache-2.0"}]})
    assert license_check.problems(tmp_path, ROOT) == []


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_still_carrying_its_old_license_is_refused(tmp_path, name):
    make_zip(tmp_path / name, dashboard_zip(OLD_DASHBOARD))
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: its LICENSE is not the repository's"]


@pytest.mark.parametrize("name", ["web.zip.cdx.json", "jobs.zip.cdx.json"])
def test_a_dashboard_sbom_still_naming_its_old_license_is_refused(tmp_path, name):
    make_zip(tmp_path / "keep.zip", {"LICENSE": ROOT})
    make_sbom(tmp_path / name, {"licenses": [{"expression": "LicenseRef-Opsybots-Commercial"}]})
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: its root licence is LicenseRef-Opsybots-Commercial, not Apache-2.0"]


def test_every_dashboard_failure_is_reported_in_one_pass(tmp_path):
    make_zip(tmp_path / "web.zip", dashboard_zip(OLD_DASHBOARD, b"other notices"))
    make_zip(tmp_path / "web-assets.zip", {"x": b""})
    make_zip(tmp_path / "jobs.zip", dashboard_zip())
    make_zip(tmp_path / "a.zip", dashboard_zip())
    assert license_check.problems(tmp_path, ROOT) == [
        "a.zip: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do",
        "web-assets.zip: no LICENSE at its root",
        "web-assets.zip: no THIRD-PARTY-NOTICES at its root",
        "web.zip: its LICENSE is not the repository's",
        "jobs.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
        "web.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
    ]


# ---- THIRD-PARTY-NOTICES: in every dashboard zip, the same bytes in each, and in no other zip ----


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_without_third_party_notices_is_refused(tmp_path, name):
    for other in DASHBOARD_ZIPS:
        make_zip(tmp_path / other, dashboard_zip(notices=None if other == name else NOTICES))
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: no THIRD-PARTY-NOTICES at its root"]


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_dashboard_zip_whose_notices_differ_from_the_others_is_refused(tmp_path, name):
    for other in DASHBOARD_ZIPS:
        make_zip(tmp_path / other, dashboard_zip(notices=NOTICES + b"one more line\n" if other == name else NOTICES))
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: its THIRD-PARTY-NOTICES differs from the other dashboard zips'"]


def test_when_no_copy_of_the_notices_is_carried_by_most_dashboard_zips_each_is_named(tmp_path):
    """With no majority there is no telling which copy is the right one, so none is taken as it."""
    for i, name in enumerate(DASHBOARD_ZIPS):
        make_zip(tmp_path / name, dashboard_zip(notices=NOTICES + bytes([65 + i])))
    assert license_check.problems(tmp_path, ROOT) == [
        f"{name}: its THIRD-PARTY-NOTICES differs from the other dashboard zips'" for name in ("jobs.zip", "web-assets.zip", "web.zip")
    ]
    for name in DASHBOARD_ZIPS:
        (tmp_path / name).unlink()
    make_zip(tmp_path / "web.zip", dashboard_zip(notices=b"one"))
    make_zip(tmp_path / "jobs.zip", dashboard_zip(notices=b"two"))
    assert license_check.problems(tmp_path, ROOT) == [
        "jobs.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
        "web.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'",
    ]


@pytest.mark.parametrize("name", ["cost-watchdog.zip", "functions/f.zip"])
def test_an_agent_or_function_zip_carrying_third_party_notices_is_refused(tmp_path, name):
    make_zip(tmp_path / name, {"LICENSE": ROOT, "THIRD-PARTY-NOTICES": NOTICES})
    assert license_check.problems(tmp_path, ROOT) == [f"{name}: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do"]


@pytest.mark.parametrize("name", DASHBOARD_ZIPS)
def test_a_zip_named_like_a_dashboard_zip_below_the_out_dirs_root_is_not_one(tmp_path, name):
    """The dashboard target writes its three zips at the out dir's root, so a template function that
    happens to share a name (functions/jobs.zip) carries no notices."""
    make_zip(tmp_path / "functions" / name, {"LICENSE": ROOT})
    assert license_check.problems(tmp_path, ROOT) == []
    make_zip(tmp_path / "functions" / name, dashboard_zip())
    assert license_check.problems(tmp_path, ROOT) == [
        f"functions/{name}: carries a THIRD-PARTY-NOTICES, which only the dashboard's zips do",
    ]


def test_the_command_line_names_a_dashboard_zip_whose_notices_differ(tmp_path, capsys):
    make_zip(tmp_path / "web.zip", dashboard_zip())
    make_zip(tmp_path / "web-assets.zip", dashboard_zip(notices=b"stale"))
    make_zip(tmp_path / "jobs.zip", dashboard_zip())
    assert license_check.main([str(tmp_path)]) == 1
    assert capsys.readouterr().out == "::error::licence: web-assets.zip: its THIRD-PARTY-NOTICES differs from the other dashboard zips'\n"
