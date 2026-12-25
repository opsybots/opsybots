# SPDX-License-Identifier: Apache-2.0
"""canary_sign.main on fakes only (no network, no AWS, no GitHub), the way the canary workflow runs it:
the build the build job reported is checked by digest and by list, the templates are read from git at
HEAD rather than from the working tree, the version must name that commit, and nothing reaches an
AWS client before those checks have passed. sign_build itself is tested in test_canary_sign.py."""

import json
import os
import subprocess
import sys
import zipfile
from pathlib import Path
from types import SimpleNamespace

import pytest

import canary_sign
import layout
import render
from fake_aws import SIGNATURE_FILE, FakeAws
from publish import PublishError
from signing import ReleaseError, sha256
from zipwriter import write_zip

BUCKET = "opsybots-agents-prerelease-us-east-1"
HOME = ["us-east-1", "eu-west-1"]
AGENTS = ["cost-watchdog", "iam-auditor"]
PRE = {"profileVersion": "Pre123", "profileVersionArn": "arn:aws:signer:us-east-1:111122223333:/signing-profiles/opsybots_prerelease_1/Pre123"}
REL = {r: {"profileVersion": f"Rel{r}", "profileVersionArn": f"arn:aws:signer:{r}:111122223333:/signing-profiles/opsybots_release_1/Rel{r}"} for r in HOME}
PROFILES = {"schema": 1, "prerelease": {"profileName": "opsybots_prerelease_1", "regions": {"us-east-1": PRE}}, "release": {"profileName": "opsybots_release_1", "regions": REL}}
# Non-ASCII on purpose: the templates are read from git and written out as UTF-8, whatever the locale.
PLAIN = "Description: café ✓ the plain template\n"
SIGNED = "Mappings:\n  RegionToSigningProfile:\n" + "".join(f"    {r}:\n      ProfileVersionArn: {render.placeholder_arn(r)}\n" for r in HOME)
HAPPY = "test_the_happy_path_writes_every_agent_every_function_and_every_published_template"


def git(repo, *args):
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "commit.gpgsign=false", "-c", "user.name=test", "-c", "user.email=test@example.com", *args],
        check=True, capture_output=True, text=True, encoding="utf-8",
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repository the test controls, with one committed state; main reads it as it reads the real one."""
    r = tmp_path / "repo"
    (r / "cloudformation" / "functions" / "first-run").mkdir(parents=True)
    (r / ".github" / "release").mkdir(parents=True)
    (r / "agents.manifest.json").write_text(
        json.dumps({"homeRegions": HOME, "signedTemplates": ["cloudformation/signed.yaml"], "agents": [{"id": a} for a in AGENTS]}), encoding="utf-8"
    )
    (r / ".github" / "release" / "signing-profiles.json").write_text(json.dumps(PROFILES), encoding="utf-8")
    # One function of the agents template's own, so main has one to sign beside the agents.
    (r / "cloudformation" / "functions" / "first-run" / "index.py").write_text("# first-run\n", encoding="utf-8")
    (r / "cloudformation" / "plain.yaml").write_text(PLAIN, encoding="utf-8")
    (r / "cloudformation" / "signed.yaml").write_text(SIGNED, encoding="utf-8")
    git(r, "init", "-q")
    git(r, "add", "-A")
    git(r, "commit", "-q", "-m", "seed")
    monkeypatch.setattr(canary_sign, "REPO", r)
    monkeypatch.setattr(canary_sign, "PROFILES_FILE", r / ".github" / "release" / "signing-profiles.json")
    return r


def install_aws(monkeypatch, profiles):
    """A fake per region holding that region's pinned release profile, the pre-release profile and
    bucket in the canary's region, and an Aws factory that records every client main asks for."""
    release = profiles["release"]
    fakes = {r: FakeAws({release["profileName"]: {"status": "Active", **p}}) for r, p in release["regions"].items()}
    pre = profiles["prerelease"]
    fakes["us-east-1"].profiles[pre["profileName"]] = {"status": "Active", **pre["regions"]["us-east-1"]}
    fakes["us-east-1"].create_bucket(BUCKET)
    made = []

    def factory(region, profile=None):
        made.append((region, profile))
        return fakes[region]

    monkeypatch.setattr(canary_sign, "Aws", factory)
    return SimpleNamespace(fakes=fakes, made=made, main=fakes["us-east-1"])


@pytest.fixture
def aws(monkeypatch):
    return install_aws(monkeypatch, PROFILES)


def make_build(root, repo, skip=()):
    """A build output directory holding the files layout expects for the agents (the zips real ones)."""
    out = root / "build"
    for name in layout.expected_build_files(repo)["agents"]:
        if name in skip:
            continue
        path = out / name
        path.parent.mkdir(parents=True, exist_ok=True)
        if name.endswith(".zip"):
            src = root / "_src" / name
            src.mkdir(parents=True)
            (src / "handler.py").write_text(f"# {name}\n", encoding="utf-8")
            write_zip(src, path)
        else:
            path.write_text(f"{name} from the build\n", encoding="utf-8")
    return out


def manifest_by_hand(out):
    """What write_build_manifest writes, without its check that the directory is complete."""
    files = {p.relative_to(out).as_posix(): sha256(p) for p in sorted(out.rglob("*")) if p.is_file()}
    manifest = out / "build-manifest.json"
    manifest.write_text(json.dumps({"files": files}, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return sha256(manifest)


@pytest.fixture
def built(tmp_path, repo):
    out = make_build(tmp_path, repo)
    return out, layout.write_build_manifest("agents", out, repo)


@pytest.fixture
def version(repo):
    return f"v0.36.0-main.{git(repo, 'rev-parse', 'HEAD')[:7]}"


def argv(build, digest, out, version, *extra):
    return ["sign", "--build", str(build), "--digest", digest, "--out", str(out), "--bucket", BUCKET, "--version", version, *extra]


def nothing_signed(aws, out):
    assert aws.made == [] and aws.main.jobs == {} and aws.main.writes == [] and not out.exists()


def test_a_digest_other_than_the_build_jobs_stops_the_canary_before_any_signing(built, aws, version, tmp_path):
    build, _ = built
    out = tmp_path / "out"
    with pytest.raises(PublishError, match="digest"):
        canary_sign.main(argv(build, "0" * 64, out, version))
    nothing_signed(aws, out)


def test_a_build_short_of_the_expected_files_stops_the_canary_before_any_signing(tmp_path, repo, aws, version):
    build = make_build(tmp_path, repo, skip=("iam-auditor.zip.cdx.json",))
    out = tmp_path / "out"
    with pytest.raises(PublishError, match="beyond or short of"):
        canary_sign.main(argv(build, manifest_by_hand(build), out, version))
    nothing_signed(aws, out)


def test_the_happy_path_writes_every_agent_every_function_and_every_published_template(built, aws, version, tmp_path, capsys):
    build, digest = built
    out = tmp_path / "out"
    assert canary_sign.main(argv(build, digest, out, version, "--profile", "canary-profile")) == 0
    assert f"signed 2 agents and 1 functions as {version}; rendered 2 templates" in capsys.readouterr().out
    expected = {f"{a}.zip{suffix}" for a in AGENTS for suffix in ("", ".sha256", ".unsigned.sha256", ".deps.txt")} | {"plain.yaml", "signed.yaml", "functions"}
    assert {p.name for p in out.iterdir()} == expected
    assert {p.name for p in (out / "functions").iterdir()} == {f"first-run.zip{suffix}" for suffix in ("", ".sha256", ".unsigned.sha256")}
    with zipfile.ZipFile(out / "functions" / "first-run.zip") as zf:
        assert SIGNATURE_FILE in zf.namelist()
    assert (out / "functions" / "first-run.zip.sha256").read_text(encoding="utf-8") == f"{sha256(out / 'functions' / 'first-run.zip')}  first-run.zip\n"
    assert (out / "functions" / "first-run.zip.unsigned.sha256").read_text(encoding="utf-8") == f"{sha256(build / 'functions' / 'first-run.zip')}  first-run.zip\n"
    assert aws.main.head(BUCKET, f"staging/{version}/function/first-run.zip")
    for agent in AGENTS:
        with zipfile.ZipFile(out / f"{agent}.zip") as zf:
            assert SIGNATURE_FILE in zf.namelist()
        assert (out / f"{agent}.zip.sha256").read_text(encoding="utf-8") == f"{sha256(out / f'{agent}.zip')}  {agent}.zip\n"
        assert (out / f"{agent}.zip.unsigned.sha256").read_text(encoding="utf-8") == f"{sha256(build / f'{agent}.zip')}  {agent}.zip\n"
        assert (out / f"{agent}.zip.deps.txt").read_bytes() == (build / f"{agent}.zip.deps.txt").read_bytes()
        assert aws.main.head(BUCKET, f"staging/{version}/{agent}.zip")
    # The two agents and the one function.
    assert len(aws.main.jobs) == 3 and {j["profileName"] for j in aws.main.jobs.values()} == {"opsybots_prerelease_1"}
    assert (out / "plain.yaml").read_text(encoding="utf-8") == PLAIN
    signed = (out / "signed.yaml").read_text(encoding="utf-8")
    assert all(REL[r]["profileVersionArn"] in signed for r in HOME) and "000000000000" not in signed
    # The canary's own region first, then each pinned release region; every client carries --profile.
    assert aws.made[0][0] == "us-east-1" and {r for r, _ in aws.made} == set(HOME) and {p for _, p in aws.made} == {"canary-profile"}


def test_a_template_changed_in_the_working_tree_but_not_committed_is_not_what_gets_rendered(built, aws, repo, version, tmp_path):
    (repo / "cloudformation" / "plain.yaml").write_text("Description: edited, never committed\n", encoding="utf-8")
    (repo / "cloudformation" / "untracked.yaml").write_text("Description: never added\n", encoding="utf-8")
    build, digest = built
    out = tmp_path / "out"
    assert canary_sign.main(argv(build, digest, out, version)) == 0
    assert (out / "plain.yaml").read_text(encoding="utf-8") == PLAIN
    assert not (out / "untracked.yaml").exists()


@pytest.mark.parametrize("bad", [
    "v0.36.0", "0.36.0-main.abc1234", "v0.36-main.abc1234", "v0.36.0-rc.abc1234", "v0.36.0-main.ABCDEF1",
    "v0.36.0-main.abc123", "v0.36.0-main.abc12345", "v0.36.0-main.abc1234\n", "v0.36.0-main.abc1234/../x", "",
    # Digits of other scripts, which \d would match: an Arabic-Indic six and a fullwidth three.
    "v0.3\u0666.0-main.abc1234", "v\uff13.36.0-main.abc1234",
])
def test_a_version_that_is_not_a_canary_version_stops_the_canary_before_any_aws_client_is_used(built, aws, bad, tmp_path):
    build, digest = built
    out = tmp_path / "out"
    with pytest.raises(ReleaseError, match="not a canary version"):
        canary_sign.main(argv(build, digest, out, bad))
    nothing_signed(aws, out)


def test_a_version_that_names_another_commit_stops_the_canary_before_any_aws_client_is_used(built, aws, repo, tmp_path):
    head = git(repo, "rev-parse", "HEAD")
    other = ("1" if head[0] == "0" else "0") * 7
    build, digest = built
    out = tmp_path / "out"
    with pytest.raises(ReleaseError, match=f"names commit {other}, but the templates are read from {head}"):
        canary_sign.main(argv(build, digest, out, f"v0.36.0-main.{other}"))
    nothing_signed(aws, out)


def test_a_non_ascii_template_survives_a_c_locale():
    """The happy path again in a process whose locale encoding is ASCII, where a read or a write that
    leaves the encoding to the locale fails on the template's accented letter."""
    env = {**os.environ, "LC_ALL": "C", "LANG": "C", "PYTHONUTF8": "0", "PYTHONCOERCECLOCALE": "0"}
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", f"{Path(__file__)}::{HAPPY}", "-q", "-p", "no:cacheprovider"],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    assert proc.returncode == 0 and "1 passed" in proc.stdout, proc.stdout + proc.stderr
