# SPDX-License-Identifier: Apache-2.0
import subprocess
import sys
from pathlib import Path

import pytest
from uv_lock import (
    locked_version,
    locked_versions,
    normalize,
    requirement_pins,
    requirements_without_hashes,
)

REAL_REPO = Path(__file__).resolve().parents[3]

LOCK = """\
version = 1
requires-python = ">=3.12"

[manifest]
members = ["cost-watchdog"]

[[package]]
name = "boto3"
version = "1.43.64"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "Typing_Extensions"
version = "4.16.0"
source = { registry = "https://pypi.org/simple" }

[[package]]
name = "cost-watchdog"
version = "0.1.0"
source = { editable = "agents/cost-watchdog" }
"""

REQS = """\
boto3==1.43.64 \\
    --hash=sha256:aaaa \\
    --hash=sha256:bbbb
    # via cost-watchdog
cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\
    --hash=sha256:cccc
pywin32==312;sys_platform == 'win32' \\
    --hash=sha256:dddd
typing-extensions==4.16.0
"""


def _lock_repo(tmp_path: Path) -> Path:
    (tmp_path / "uv.lock").write_text(LOCK)
    return tmp_path


def test_normalize_collapses_separators_and_case():
    assert normalize("Typing_Extensions") == "typing-extensions"
    assert normalize("zope.interface") == "zope-interface"
    assert normalize("a__b") == "a-b"


def test_locked_versions_reads_every_package_normalized(tmp_path):
    got = locked_versions(_lock_repo(tmp_path))
    assert got["boto3"] == "1.43.64"
    assert got["typing-extensions"] == "4.16.0"


def test_locked_versions_includes_workspace_members(tmp_path):
    # Workspace members are packages too. Callers filter; the parser does not decide.
    assert locked_versions(_lock_repo(tmp_path))["cost-watchdog"] == "0.1.0"


def test_locked_version_returns_one(tmp_path):
    assert locked_version(_lock_repo(tmp_path), "boto3") == "1.43.64"


def test_locked_version_raises_naming_the_package(tmp_path):
    with pytest.raises(KeyError, match="nosuchpkg"):
        locked_version(_lock_repo(tmp_path), "nosuchpkg")


def test_requirement_pins_parses_plain_and_marked_lines(tmp_path):
    p = tmp_path / "requirements.lock.txt"
    p.write_text(REQS)
    pins = requirement_pins(p)
    assert pins["boto3"] == "1.43.64"
    # A marker must not leak into the version.
    assert pins["cffi"] == "2.1.1"
    # An UNSPACED marker is valid requirements.txt syntax, and is the only case the `;`
    # exclusion in _PIN actually guards: with a space, `\s` alone already truncates.
    assert pins["pywin32"] == "312"
    assert pins["typing-extensions"] == "4.16.0"


def test_requirements_without_hashes_finds_the_unhashed_pin(tmp_path):
    p = tmp_path / "requirements.lock.txt"
    p.write_text(REQS)
    assert requirements_without_hashes(p) == ["typing-extensions"]


def test_cli_prints_a_version(tmp_path):
    _lock_repo(tmp_path)
    out = subprocess.run(
        [sys.executable, str(REAL_REPO / "tools" / "manifest" / "uv_lock.py"), "version", "boto3"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert out.returncode == 0
    assert out.stdout.strip() == "1.43.64"


def test_cli_fails_loudly_on_a_missing_package(tmp_path):
    _lock_repo(tmp_path)
    out = subprocess.run(
        [sys.executable, str(REAL_REPO / "tools" / "manifest" / "uv_lock.py"), "version", "ghost"],
        cwd=tmp_path, capture_output=True, text=True,
    )
    assert out.returncode == 1
    assert "ghost" in out.stderr


def test_parses_the_real_repo_lock():
    # The synthetic fixtures above pin the shapes; this pins that the real file matches them.
    versions = locked_versions(REAL_REPO)
    assert "botocore" in versions
    for agent in ("cost-watchdog", "drift-watcher"):
        pins = requirement_pins(REAL_REPO / "agents" / agent / "requirements.lock.txt")
        assert pins["boto3"] == versions["boto3"]
        assert requirements_without_hashes(
            REAL_REPO / "agents" / agent / "requirements.lock.txt"
        ) == []
