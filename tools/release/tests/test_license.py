# SPDX-License-Identifier: Apache-2.0
"""license.py: one reading of LICENSE for preflight, the SBOMs and the records. One license, Apache 2.0,
covers everything (open source v2 design, section 5)."""

import hashlib
import json
import os
import re
import shutil
import subprocess
import tomllib
import zipfile
from pathlib import Path

import pytest

import license as license_terms
import license_check
import pack_web
from test_build_scripts import JOBS_ZIP_LINE
from test_pack_web import make_build

REPO = Path(__file__).resolve().parents[3]
NOTICES = b"THIRD-PARTY-NOTICES\n\nthe bundled packages' terms\n"
needs_node = pytest.mark.skipif(shutil.which("node") is None and not os.environ.get("CI"), reason="needs node for the load check (never skipped under CI)")
BSL = "Business Source License 1.1\n\nParameters\n\nLicensor: Example\n"
APACHE = "\n                                 Apache License\n                           Version 2.0, January 2004\n"


def test_leading_blank_lines_and_indentation_are_ignored():
    assert license_terms.spdx_id(APACHE) == license_terms.APACHE == "Apache-2.0"


@pytest.mark.parametrize(
    "text",
    [
        BSL,
        "OpsyBots Dashboard License\n\nTerms\n",
        "MIT License\n\nCopyright...",
        "Apache License\nVersion 1.1\n",
        "Apache License\n",
        "Copyright 2026 Example\n" + APACHE,
        "",
        "\n\n",
    ],
    ids=["bsl", "the-old-dashboard-license", "mit", "apache-1.1", "title-only", "a-line-before-the-title", "empty", "blank"],
)
def test_anything_else_refuses(text):
    with pytest.raises(license_terms.LicenseError):
        license_terms.spdx_id(text)


def test_read_reports_a_missing_an_unreadable_and_another_license_as_an_error(tmp_path):
    assert "error" in license_terms.read(tmp_path)
    (tmp_path / "LICENSE").write_text(BSL)
    assert "Business Source License 1.1" in license_terms.read(tmp_path)["error"]
    (tmp_path / "LICENSE").write_bytes(b"\xff\xfe")
    assert "error" in license_terms.read(tmp_path)
    (tmp_path / "LICENSE").unlink()
    (tmp_path / "LICENSE").mkdir()
    assert "error" in license_terms.read(tmp_path)


def test_read_finds_the_spdx_id(tmp_path):
    (tmp_path / "LICENSE").write_text(APACHE)
    assert license_terms.read(tmp_path) == {"spdx": "Apache-2.0"}


def test_product_spdx_reads_the_file_and_never_assumes(tmp_path, monkeypatch):
    assert license_terms.product_spdx() == "Apache-2.0"
    (tmp_path / "LICENSE").write_text(BSL)
    monkeypatch.setattr(license_terms, "LICENSE_PATH", tmp_path / "LICENSE")
    with pytest.raises(license_terms.LicenseError):
        license_terms.product_spdx()


def test_the_committed_license_is_the_standard_text_byte_for_byte():
    """The text as the Apache Software Foundation publishes it. A copyright line belongs in NOTICE: a
    changed LICENSE is no longer the license its name says, and license scanners stop recognizing it."""
    text = (REPO / "LICENSE").read_bytes()
    assert hashlib.sha256(text).hexdigest() == "cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30"


def test_the_notice_names_the_license_the_owner_and_no_older_license():
    notice = (REPO / "NOTICE").read_text()
    assert "Copyright 2026 Castawaze LLC" in notice
    assert "Licensed under the Apache License, Version 2.0 (see LICENSE)." in notice
    assert "are trademarks of Castawaze LLC" in notice
    for gone in ("Business Source", "Change Date", "Dashboard License", "Subscription Terms"):
        assert gone not in notice, gone


def test_package_metadata_names_the_licence():
    manifest = json.loads((REPO / "agents.manifest.json").read_text())
    projects = [REPO / "agents" / a["id"] / "pyproject.toml" for a in manifest["agents"]]
    projects.append(REPO / "shared" / "opsybots_agents" / "pyproject.toml")
    for p in projects:
        assert tomllib.loads(p.read_text())["project"].get("license") == "Apache-2.0", p


def test_the_dashboards_package_metadata_names_the_licence():
    assert json.loads((REPO / "tools" / "dashboard" / "package.json").read_text())["license"] == "Apache-2.0"


def test_there_is_one_license_file():
    """A second LICENSE below the root would read as terms of its own for that directory."""
    tracked = subprocess.run(["git", "ls-files"], cwd=REPO, capture_output=True, text=True, check=True).stdout.splitlines()
    named = [p for p in tracked if re.fullmatch(r"(LICEN[SC]E|COPYING)(\.(md|txt))?", p.rsplit("/", 1)[-1], re.I)]
    assert named == ["LICENSE"]


@needs_node
def test_a_release_builds_dashboard_zips_pass_the_license_check(tmp_path, capsys):
    """pack_customer reads the committed LICENSE by itself, and so does license_check."""
    pack_web.pack_customer(make_build(tmp_path / "on"), tmp_path / "out", NOTICES)
    with zipfile.ZipFile(tmp_path / "out" / "jobs.zip", "w") as zf:
        zf.write(REPO / JOBS_ZIP_LINE.split("--extra=LICENSE=", 1)[1].split()[0], "LICENSE")
        zf.writestr("THIRD-PARTY-NOTICES", NOTICES)
    assert license_check.main([str(tmp_path / "out")]) == 0
    assert capsys.readouterr().out == ""
