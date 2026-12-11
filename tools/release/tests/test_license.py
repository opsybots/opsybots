# SPDX-License-Identifier: BUSL-1.1
"""license.py: one reading of LICENSE and NOTICE for preflight, the SBOMs and the records."""

import json
import re
import tomllib
from pathlib import Path

import pytest

import license as license_terms
import record
import reproduce_check

FIXTURES = Path(__file__).resolve().parent / "fixtures"
BSL = "Business Source License 1.1\n\nParameters\n\nLicensor: Example\n"
APACHE = "\n                                 Apache License\n                           Version 2.0, January 2004\n"


def test_the_bsl_title_reads_as_busl():
    assert license_terms.spdx_id(BSL) == "BUSL-1.1"


def test_leading_blank_lines_and_indentation_are_ignored():
    assert license_terms.spdx_id(APACHE) == "Apache-2.0"


@pytest.mark.parametrize("text", ["MIT License\n\nCopyright...", "", "\n\n", "Business Source License 1.0\n"])
def test_anything_else_refuses(text):
    with pytest.raises(license_terms.LicenseError):
        license_terms.spdx_id(text)


@pytest.mark.parametrize(
    "released_on,changes_on",
    [("2027-01-15", "2029-01-15"), ("2028-02-29", "2030-02-28"), ("2026-12-31", "2028-12-31")],
)
def test_the_change_date_is_two_years_on(released_on, changes_on):
    assert license_terms.change_date(released_on) == changes_on


def test_the_change_date_follows_the_support_dates_february_rule():
    """One 29 February rule for support end dates and Change Dates (support-dates.json)."""
    cases = json.loads((FIXTURES / "support-dates.json").read_text())["cases"]
    leap = [c for c in cases if c["firstReleasedOn"].endswith("-02-29")]
    assert leap, "the shared fixture lost its 29 February line"
    for case in leap:
        assert license_terms.change_date(case["firstReleasedOn"]).endswith("-02-28")


def test_a_bsl_record_carries_its_change_date():
    assert license_terms.record_license(BSL, "2027-01-15") == {
        "spdx": "BUSL-1.1",
        "changeDate": "2029-01-15",
        "changeLicense": "Apache-2.0",
    }


def test_an_apache_record_states_nothing():
    assert license_terms.record_license(APACHE, "2027-01-15") is None


def test_read_reports_a_missing_license_as_an_error(tmp_path):
    assert "error" in license_terms.read(tmp_path)


def test_read_finds_the_spdx_id(tmp_path):
    (tmp_path / "LICENSE").write_text(BSL)
    assert license_terms.read(tmp_path) == {"spdx": "BUSL-1.1"}


DASHBOARD_TITLE = "OpsyBots Dashboard License"  # the registered title, which the next test pins


def test_the_dashboards_license_has_one_registered_title_counsels():
    assert license_terms.DASHBOARD_TITLES == {"OpsyBots Dashboard License": license_terms.DASHBOARD_SPDX}


def test_the_title_matches_exactly_not_ignoring_letter_case():
    with pytest.raises(license_terms.LicenseError, match="not the dashboard's own license title"):
        license_terms.dashboard_spdx_id("Opsybots Dashboard License\n\nTerms\n")


def test_the_dashboard_license_kinds_are_every_dashboard_kind_the_records_and_the_rebuild_know():
    """artifact_spdx gives any kind not in DASHBOARD_LICENSE_KINDS the root LICENSE's id, so a new dashboard
    kind left out of it would ship under the BSL id silently."""
    kinds = set(license_terms.DASHBOARD_LICENSE_KINDS)
    assert kinds == set(reproduce_check.DASHBOARD_KINDS)
    assert kinds == {k for k in record.SIGNED_KINDS + record.UNSIGNED_KINDS if k.startswith("dashboard-")}


@pytest.mark.parametrize("text", [BSL, APACHE, "", "\n\n"])
def test_the_dashboards_license_is_neither_bsl_nor_apache_nor_empty(text):
    with pytest.raises(license_terms.LicenseError):
        license_terms.dashboard_spdx_id(text)


def test_the_dashboards_license_is_read_by_its_registered_title():
    assert license_terms.dashboard_spdx_id(f"\n{DASHBOARD_TITLE}\n\nTerms\n") == "LicenseRef-Opsybots-Commercial"


def test_the_dashboards_spdx_id_is_the_one_the_plan_fixes():
    assert license_terms.DASHBOARD_SPDX == "LicenseRef-Opsybots-Commercial"
    assert license_terms.DASHBOARD_LICENSE_PATH == license_terms.REPO / "tools" / "dashboard" / "LICENSE"


def test_read_dashboard_reports_an_absent_file(tmp_path):
    assert license_terms.read_dashboard(tmp_path) == {"error": "tools/dashboard/LICENSE does not exist"}


def test_read_dashboard_reports_an_unknown_title(tmp_path):
    (tmp_path / "tools" / "dashboard").mkdir(parents=True)
    (tmp_path / "tools" / "dashboard" / "LICENSE").write_text(BSL)
    assert "error" in license_terms.read_dashboard(tmp_path)


def test_read_dashboard_reports_an_unreadable_file(tmp_path):
    (tmp_path / "tools" / "dashboard" / "LICENSE").mkdir(parents=True)
    assert "error" in license_terms.read_dashboard(tmp_path)


def test_read_dashboard_finds_the_spdx_id(tmp_path):
    (tmp_path / "tools" / "dashboard").mkdir(parents=True)
    (tmp_path / "tools" / "dashboard" / "LICENSE").write_text(f"{DASHBOARD_TITLE}\n\nTerms\n")
    assert license_terms.read_dashboard(tmp_path) == {"spdx": "LicenseRef-Opsybots-Commercial"}


DASHBOARD_TEXT = f"{DASHBOARD_TITLE}\n\nthe dashboard's own terms\n"


@pytest.fixture
def both_licenses(tmp_path, monkeypatch):
    """A root LICENSE and a dashboard LICENSE of the right titles, so the test reads neither real file."""
    root, dashboard = tmp_path / "LICENSE", tmp_path / "dashboard-LICENSE"
    root.write_text(BSL)
    dashboard.write_text(DASHBOARD_TEXT)
    monkeypatch.setattr(license_terms, "LICENSE_PATH", root)
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", dashboard)
    return root, dashboard


@pytest.mark.parametrize("kind", ["agent", "function", "template"])
def test_an_agent_function_or_template_is_under_the_root_license(both_licenses, kind):
    assert license_terms.artifact_spdx(kind) == "BUSL-1.1"


@pytest.mark.parametrize("kind", ["dashboard-web", "dashboard-jobs", "dashboard-assets"])
def test_a_dashboard_artifact_is_under_the_dashboards_license(both_licenses, kind):
    assert license_terms.artifact_spdx(kind) == "LicenseRef-Opsybots-Commercial"


def test_each_kind_reads_its_own_file_and_not_the_others(both_licenses):
    root, dashboard = both_licenses
    root.write_text(APACHE)
    assert license_terms.artifact_spdx("agent") == "Apache-2.0"
    assert license_terms.artifact_spdx("dashboard-jobs") == "LicenseRef-Opsybots-Commercial"
    root.write_text(BSL)
    dashboard.write_text(BSL)
    with pytest.raises(license_terms.LicenseError, match="not the dashboard's own license title"):
        license_terms.artifact_spdx("dashboard-web")
    assert license_terms.artifact_spdx("agent") == "BUSL-1.1"


@pytest.mark.parametrize("kind", ["dashboard-web", "dashboard-jobs", "dashboard-assets"])
def test_a_dashboard_artifact_without_a_dashboard_license_is_refused_not_given_the_root_one(both_licenses, kind):
    _, dashboard = both_licenses
    dashboard.unlink()
    with pytest.raises(license_terms.LicenseError, match="tools/dashboard/LICENSE does not exist"):
        license_terms.artifact_spdx(kind)
    assert license_terms.artifact_spdx("agent") == "BUSL-1.1"


REPO = Path(__file__).resolve().parents[3]
FIELDS = ("Licensor", "Licensed Work", "Additional Use Grant", "Change Date", "Change License")


def parameters(text: str) -> dict[str, str]:
    """The BSL Parameters block as {field: value}, continuation lines joined."""
    out, current = {}, None
    field = re.compile(r"^(%s):\s*(.*)$" % "|".join(map(re.escape, FIELDS)))
    for line in text.splitlines():
        m = field.match(line)
        if m:
            current = m.group(1)
            out[current] = m.group(2).strip()
        elif current and line.startswith(" ") and line.strip():
            out[current] += " " + line.strip()
        else:
            current = None
    return out


def test_the_committed_license_is_bsl_with_our_parameters():
    text = (REPO / "LICENSE").read_text()
    assert license_terms.spdx_id(text) == "BUSL-1.1"
    params = parameters(text)
    assert set(params) == set(FIELDS)
    assert params["Licensed Work"] == (
        "The OpsyBots agents and the other software in the OpsyBots public source repository, "
        "not including the OpsyBots dashboard, which is licensed separately. "
        "The Licensed Work is (c) 2026 Castawaze LLC."
    )
    assert params["Additional Use Grant"] == "None"
    assert params["Change License"] == "Apache License, Version 2.0"
    assert params["Change Date"].startswith("Two years after the date on which the version of the Licensed Work")


def test_the_tools_constants_say_what_the_license_says():
    params = parameters((REPO / "LICENSE").read_text())
    assert license_terms.CHANGE_AFTER_YEARS == 2 and params["Change Date"].startswith("Two years")
    assert license_terms.CHANGE_LICENSE == "Apache-2.0" and params["Change License"] == "Apache License, Version 2.0"


def test_package_metadata_names_the_licence():
    spdx = license_terms.spdx_id((REPO / "LICENSE").read_text())
    manifest = json.loads((REPO / "agents.manifest.json").read_text())
    projects = [REPO / "agents" / a["id"] / "pyproject.toml" for a in manifest["agents"]]
    projects.append(REPO / "shared" / "opsybots_agents" / "pyproject.toml")
    for p in projects:
        assert tomllib.loads(p.read_text())["project"].get("license") == spdx, p
