# SPDX-License-Identifier: Apache-2.0
"""The release identity is read from a reviewed file, never the environment."""

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import repo_identity

HERE = Path(__file__).resolve().parents[1]
GOOD = {"schema": 1, "repository": "example-owner/example-repo", "releaserId": 42, "operatorProfile": "example-profile"}


def write(tmp_path: Path, doc) -> Path:
    p = tmp_path / "identity.json"
    p.write_text(json.dumps(doc) if not isinstance(doc, str) else doc)
    return p


def test_a_good_file_loads(tmp_path):
    p = write(tmp_path, GOOD)
    assert repo_identity.load(p) == repo_identity.Identity("example-owner/example-repo", 42, "example-profile")


def test_a_missing_file_refuses_and_says_where_the_tools_run(tmp_path):
    with pytest.raises(repo_identity.IdentityError, match="only in the repository that releases"):
        repo_identity.load(tmp_path / "absent.json")


@pytest.mark.parametrize(
    "doc",
    [
        {**GOOD, "repository": "no-slash"},
        {**GOOD, "repository": "a/b/c"},
        {**GOOD, "releaserId": "42"},
        {**GOOD, "releaserId": True},
        {**GOOD, "releaserId": 0},
        {**GOOD, "schema": 2},
        "not json",
    ],
)
def test_a_bad_file_refuses(tmp_path, doc):
    with pytest.raises(repo_identity.IdentityError):
        repo_identity.load(write(tmp_path, doc))


def without(doc, key):
    return {k: v for k, v in doc.items() if k != key}


@pytest.mark.parametrize(
    "doc",
    [
        without(GOOD, "operatorProfile"),
        {**GOOD, "operatorProfile": ""},
        {**GOOD, "operatorProfile": None},
        {**GOOD, "operatorProfile": 7},
        {**GOOD, "operatorProfile": True},
        {**GOOD, "operatorProfile": ["example-profile"]},
        {**GOOD, "operatorProfile": "-leading-dash"},
        {**GOOD, "operatorProfile": ".leading-dot"},
        {**GOOD, "operatorProfile": "has space"},
        {**GOOD, "operatorProfile": "has/slash"},
        {**GOOD, "operatorProfile": "has;semicolon"},
        {**GOOD, "operatorProfile": "trailing-newline\n"},
        {**GOOD, "operatorProfile": "a" * 65},
    ],
    ids=["missing", "empty", "null", "int", "bool", "list", "leading-dash", "leading-dot", "space", "slash", "semicolon", "newline", "too-long"],
)
def test_a_file_without_a_valid_operator_profile_refuses_and_names_the_file(tmp_path, doc):
    p = write(tmp_path, doc)
    with pytest.raises(repo_identity.IdentityError, match="operatorProfile must be an AWS CLI profile name") as e:
        repo_identity.load(p)
    assert str(p) in str(e.value)


@pytest.mark.parametrize("profile", ["a", "example-profile", "Team_Admin.1", "9lives", "a" * 64])
def test_ordinary_aws_cli_profile_names_load(tmp_path, profile):
    assert repo_identity.load(write(tmp_path, {**GOOD, "operatorProfile": profile})).operator_profile == profile


def test_the_environment_is_never_read(tmp_path, monkeypatch):
    monkeypatch.setenv("GITHUB_REPOSITORY", "someone-else/fork")
    p = write(tmp_path, GOOD)
    assert repo_identity.load(p).repository == "example-owner/example-repo"


def stub_layout(tmp_path: Path, doc=None) -> Path:
    """A repository layout holding a COPY of repo_identity.py (it finds the identity file relative to itself)
    and, unless `doc` is None, its own .github/release/identity.json. Returns the copy's path."""
    tool = tmp_path / "tools" / "release"
    tool.mkdir(parents=True)
    shutil.copy(HERE / "repo_identity.py", tool / "repo_identity.py")
    if doc is not None:
        (tmp_path / ".github" / "release").mkdir(parents=True)
        (tmp_path / ".github" / "release" / "identity.json").write_text(json.dumps(doc))
    return tool / "repo_identity.py"


def run_cli(script: Path, *args: str, env=None):
    return subprocess.run([sys.executable, str(script), *args], capture_output=True, text=True, env={"PATH": os.environ["PATH"], **(env or {})})


@pytest.mark.parametrize(
    ("field", "want"),
    [("repository", "example-owner/example-repo"), ("releaser-id", "42"), ("operator-profile", "example-profile")],
)
def test_the_cli_prints_one_field(tmp_path, field, want):
    out = run_cli(stub_layout(tmp_path, GOOD), field)
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == want


def test_the_cli_reads_the_file_beside_it_and_never_the_environment(tmp_path):
    """The old OPSYBOTS_TEST_IDENTITY_FILE hook let a caller name the file the permission checks read."""
    other = tmp_path / "elsewhere.json"
    other.write_text(json.dumps({**GOOD, "repository": "someone-else/fork"}))
    script = stub_layout(tmp_path / "layout", GOOD)
    out = run_cli(script, "repository", env={"OPSYBOTS_TEST_IDENTITY_FILE": str(other), "GITHUB_REPOSITORY": "someone-else/fork"})
    assert out.returncode == 0, out.stderr
    assert out.stdout.strip() == "example-owner/example-repo"


def test_the_cli_without_an_identity_file_refuses_with_status_1(tmp_path):
    out = run_cli(stub_layout(tmp_path), "repository")
    assert out.returncode == 1 and out.stdout == ""
    assert "only in the repository that releases" in out.stderr


def test_the_cli_refuses_a_file_without_an_operator_profile_even_for_another_field(tmp_path):
    """The profile is required of the whole file, so a stale file fails every reader at once."""
    out = run_cli(stub_layout(tmp_path, without(GOOD, "operatorProfile")), "repository")
    assert out.returncode == 1 and out.stdout == ""
    assert "operatorProfile must be an AWS CLI profile name" in out.stderr


@pytest.mark.parametrize("args", [[], ["name"], ["repository", "releaser-id"]])
def test_the_cli_refuses_anything_but_one_known_field(tmp_path, args):
    out = run_cli(stub_layout(tmp_path, GOOD), *args)
    assert out.returncode == 2 and out.stdout == "" and "usage:" in out.stderr
