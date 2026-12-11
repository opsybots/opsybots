# SPDX-License-Identifier: BUSL-1.1
"""reproduce.sh end to end against a stub tree: the real script and the real reproduce_check.py, a
throwaway git repository with a tag whose build.sh is a stub that writes known files, and fake `curl`
and `aws` that serve canned records. No network, no Docker. It runs under /bin/bash where there is one
(the Mac's is 3.2, the shell the script has to work in)."""

import hashlib
import json
import os
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

from zipwriter import write_zip

REPO = Path(__file__).resolve().parents[3]
RELEASE = REPO / "tools" / "release"
BASH = "/bin/bash" if Path("/bin/bash").exists() else "bash"
RELEASED_AT = "2026-10-08T15:04:11Z"
BASE = "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com"
COPIED = ["reproduce.sh", "reproduce_check.py", "layout.py", "versions.py", "compare_web.py", "web-nondeterminism.json"]

STUB_BUILD = """#!/usr/bin/env bash
set -euo pipefail
target="$1"; version="$2"; out="$3"
printf 'build %s %s %s released_at=%s cwd=%s\\n' "${target}" "${version}" "${out}" "${RELEASED_AT}" "$(pwd -P)" >> "${STUB_LOG}"
mkdir -p "${out}"
case "${target}" in
  agents)
    printf 'agent one' > "${out}/a1.zip"
    printf 'agent two' > "${out}/a2.zip"
    mkdir -p "${out}/functions"
    printf 'function one' > "${out}/functions/f1.zip"
    ;;
  dashboard)
    cp "${FIXTURES}/web-built.zip" "${out}/web.zip"
    printf 'jobs' > "${out}/jobs.zip"
    if [ -n "${TAMPER:-}" ]; then printf 'tampered' > "${out}/jobs.zip"; fi
    ;;
esac
"""

STUB_CURL = """#!/usr/bin/env bash
dest=""; url=""
while [ $# -gt 0 ]; do
  case "$1" in
    -o) dest="$2"; shift ;;
    http*) url="$1" ;;
  esac
  shift
done
printf 'curl %s\\n' "${url}" >> "${STUB_LOG}"
case "${url}" in
  */releases/${STUB_VERSION}.json) cp "${FIXTURES}/public-record.json" "${dest}" ;;
  *) exit 22 ;;
esac
"""

STUB_AWS = """#!/usr/bin/env bash
printf 'aws %s\\n' "$*" >> "${STUB_LOG}"
prev=""; last=""
for a in "$@"; do prev="${last}"; last="${a}"; done
case "${prev}" in
  */releases/${STUB_VERSION}.json) cp "${FIXTURES}/private-record.json" "${last}" ;;
  */dashboard/${STUB_VERSION}/web.unsigned.zip) cp "${FIXTURES}/web-published.zip" "${last}" ;;
  *) exit 1 ;;
esac
"""

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
}


def executable(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, env={**os.environ, **GIT_ENV}).stdout.strip()


def sha(data):
    return hashlib.sha256(data).hexdigest()


def web_stage(root, preview_id):
    (root / ".next" / "server").mkdir(parents=True)
    keys = {"previewModeId": preview_id, "previewModeSigningKey": preview_id, "previewModeEncryptionKey": preview_id}
    (root / ".next" / "prerender-manifest.json").write_text(json.dumps({"preview": keys}))
    # Next 16.4 writes the same three keys a second time, here.
    (root / ".next" / "server" / "preview-props.json").write_text(json.dumps(keys))
    (root / "index.mjs").write_text("export const handler = 1;\n")
    return root


def entry(name, kind, data=b"", **extra):
    return {"name": name, "kind": kind, "key": f"x/{name}.zip", "bytes": len(data), "unsignedSha256": sha(data), "sha256": "signed", **extra}


def make_stub(tmp_path, record_commit=None, mirror=False, trailer=None, version="v0.36.0", dashboard=True):
    """`dashboard` is whether the tree holds tools/dashboard: the private repository does, the public
    mirror's tree does not (G spec 12.5)."""
    repo = tmp_path / "repo"
    (repo / "tools" / "release").mkdir(parents=True)
    if dashboard:
        (repo / "tools" / "dashboard").mkdir(parents=True)
        (repo / "tools" / "dashboard" / "package.json").write_text("{}\n")
    for name in COPIED:
        shutil.copy(RELEASE / name, repo / "tools" / "release" / name)
    executable(repo / "tools" / "release" / "build.sh", STUB_BUILD)
    (repo / "cloudformation" / "functions" / "f1").mkdir(parents=True)
    (repo / "cloudformation" / "functions" / "f1" / "index.py").write_text("x = 1\n")
    (repo / "agents.manifest.json").write_text(json.dumps({"agents": [{"id": "a1"}, {"id": "a2"}]}))
    git(repo, "init", "-q")
    git(repo, "checkout", "-q", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "stub release")
    commit = git(repo, "rev-parse", "HEAD")
    if mirror:
        # The tag is a public mirror's: an annotated tag (as publish-tree.sh makes it) on a commit with
        # the same tree, a different sha, and a trailer that names the private commit the records
        # were written for (or `trailer`, to stand in for a malformed one).
        source = commit if trailer is None else trailer
        git(repo, "commit", "-q", "--allow-empty", "-m", f"{version}\n\nRelease: {version}\nSource-Commit: {source}")
        git(repo, "tag", "-a", "-m", version, version)
    else:
        git(repo, "tag", version)

    fx = tmp_path / "fixtures"
    fx.mkdir()
    write_zip(web_stage(tmp_path / "built-stage", "one"), fx / "web-built.zip")
    write_zip(web_stage(tmp_path / "published-stage", "two"), fx / "web-published.zip")
    cmt = record_commit or commit
    public = {"version": version, "commit": cmt, "bucket": "public", "releasedAt": RELEASED_AT, "artifacts": [
        entry("a1", "agent", b"agent one"), entry("a2", "agent", b"agent two"),
        entry("function-f1", "function", b"function one"), entry("opsybots-onboarding.yaml", "template", b"t"),
    ]}
    private = {"version": version, "commit": cmt, "bucket": "private", "releasedAt": RELEASED_AT, "artifacts": [
        # The record names the published unsigned web.zip by its hash, as publish wrote it.
        entry("dashboard-web", "dashboard-web", (fx / "web-published.zip").read_bytes(), unsignedKey=f"dashboard/{version}/web.unsigned.zip"),
        entry("dashboard-jobs", "dashboard-jobs", b"jobs"), entry("dashboard-assets", "dashboard-assets", b"assets"),
    ]}
    (fx / "public-record.json").write_text(json.dumps(public))
    (fx / "private-record.json").write_text(json.dumps(private))
    return repo, fx


def run_reproduce(tmp_path, tamper=False, record_commit=None, mirror=False, trailer=None, version="v0.36.0", dashboard=True, args=None):
    """`args` is what follows reproduce.sh: by default the version and a profile."""
    repo, fx = make_stub(tmp_path, record_commit, mirror, trailer, version, dashboard)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable(bin_dir / "curl", STUB_CURL)
    executable(bin_dir / "aws", STUB_AWS)
    tmpdir = tmp_path / "tmpdir"
    tmpdir.mkdir()
    log = tmp_path / "stub.log"
    env = {**os.environ, **GIT_ENV, "PATH": f"{bin_dir}:{os.environ['PATH']}", "TMPDIR": str(tmpdir.resolve()),
           "STUB_LOG": str(log), "FIXTURES": str(fx), "STUB_VERSION": version}
    if tamper:
        env["TAMPER"] = "1"
    argv = args if args is not None else [version, "--profile", "example-profile"]
    proc = subprocess.run([BASH, "tools/release/reproduce.sh", *argv], cwd=repo, env=env, capture_output=True, text=True)
    return proc, (log.read_text().splitlines() if log.exists() else [])


def test_a_faithful_rebuild_is_reproduced_from_both_records(tmp_path):
    proc, log = run_reproduce(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "reproduced 5 artifacts (2 skipped)" in proc.stdout
    assert "skip opsybots-onboarding.yaml (template: not rebuilt here)" in proc.stdout
    assert "OK   dashboard-web (after the named per-build fields)" in proc.stdout
    assert f"curl {BASE}/releases/v0.36.0.json" in log
    aws = [l for l in log if l.startswith("aws ")]
    assert len(aws) == 2 and all("--profile example-profile" in l for l in aws)
    builds = [l for l in log if l.startswith("build ")]
    assert [b.split()[1] for b in builds] == ["agents", "dashboard"]
    assert all(f"released_at={RELEASED_AT}" in b and b.split(" cwd=")[1].endswith("/src") for b in builds)
    assert any(l.startswith("clone: ") and l.endswith("/src") for l in proc.stdout.splitlines())


def test_a_record_for_another_commit_stops_before_any_build(tmp_path):
    proc, log = run_reproduce(tmp_path, record_commit="b" * 40)
    assert proc.returncode == 1
    assert "FAIL the public record was built from commit" in proc.stdout
    assert not [l for l in log if l.startswith("build ")]


def test_a_rebuilt_zip_that_differs_from_the_record_is_not_reproduced(tmp_path):
    proc, log = run_reproduce(tmp_path, tamper=True)
    assert proc.returncode == 1
    assert "FAIL dashboard-jobs: rebuilt " in proc.stdout
    assert "NOT reproduced" in proc.stdout


def test_a_public_mirror_commit_is_matched_through_its_source_commit_trailer():
    script = (REPO / "tools" / "release" / "reproduce.sh").read_text()
    assert "%(trailers:key=Source-Commit,valueonly)" in script
    assert script.index("Source-Commit") < script.index('"${check}" records')


def test_the_trailer_command_reads_a_mirror_commit(tmp_path):
    repo = tmp_path / "r"
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    msg = "notes\n\nRelease: v1.0.0\nSource-Commit: " + "a" * 40 + "\n"
    subprocess.run(["git", "-C", str(repo), "-c", "user.email=t@example.invalid", "-c", "user.name=t", "commit", "-q", "--allow-empty", "-m", msg], check=True)
    out = subprocess.run(["git", "-C", str(repo), "log", "-1", "--format=%(trailers:key=Source-Commit,valueonly)", "HEAD"], capture_output=True, text=True, check=True).stdout
    assert out.strip() == "a" * 40


def test_a_public_mirror_tag_is_reproduced_against_the_records_of_its_source_commit(tmp_path):
    proc, log = run_reproduce(tmp_path, mirror=True)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "reproduced 5 artifacts (2 skipped)" in proc.stdout
    assert "public mirror commit " in proc.stdout and " was exported from " in proc.stdout
    assert [b.split()[1] for b in log if b.startswith("build ")] == ["agents", "dashboard"]


def test_a_public_mirror_tag_whose_records_are_for_another_commit_is_not_reproduced(tmp_path):
    proc, log = run_reproduce(tmp_path, record_commit="b" * 40, mirror=True)
    assert proc.returncode == 1
    assert "FAIL the public record was built from commit" in proc.stdout
    assert not [l for l in log if l.startswith("build ")]


@pytest.mark.parametrize("trailer", ["not-a-sha", "A" * 40, "a" * 39, "a" * 41, "g" * 40, "-rf", "a" * 40 + "b" * 40])
def test_a_malformed_source_commit_trailer_stops_before_any_record_is_read(tmp_path, trailer):
    proc, log = run_reproduce(tmp_path, mirror=True, trailer=trailer)
    assert proc.returncode == 1
    assert "the Source-Commit trailer of " in proc.stderr and "is not a 40-hex commit sha" in proc.stderr
    assert not [l for l in log if l.startswith(("curl ", "aws ", "build "))]
    assert "reproduced" not in proc.stdout


def test_the_mirror_tag_in_these_tests_is_annotated(tmp_path):
    repo, _ = make_stub(tmp_path, mirror=True)
    assert git(repo, "cat-file", "-t", "v0.36.0") == "tag"
    assert git(repo, "cat-file", "-t", "v0.36.0^{commit}") == "commit"


# ---- a clone of the public repository holds no dashboard source (G spec 12.5) ----


def test_a_public_clone_reproduces_a_0x_version_without_a_profile(tmp_path):
    """The public tree has no tools/dashboard, so before v1.0.0 there is no private record or web.zip to
    read and nothing for a profile to do: the agents and the template functions are rebuilt and compared."""
    proc, log = run_reproduce(tmp_path, mirror=True, version="v0.43.0", dashboard=False, args=["v0.43.0"])
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "--profile" not in proc.stderr
    assert "reproduced 3 artifacts (1 skipped)" in proc.stdout
    assert "skip opsybots-onboarding.yaml (template: not rebuilt here)" in proc.stdout
    assert [b.split()[1] for b in log if b.startswith("build ")] == ["agents"]
    assert not [l for l in log if l.startswith("aws ")]
    assert f"curl {BASE}/releases/v0.43.0.json" in log
    assert "public mirror commit " in proc.stdout and " was exported from " in proc.stdout
    assert "note: " in proc.stdout and "tools/dashboard" in proc.stdout


def test_a_public_clone_says_the_dashboard_is_not_rebuilt_and_ignores_a_profile_it_was_given(tmp_path):
    proc, log = run_reproduce(tmp_path, mirror=True, version="v0.43.0", dashboard=False)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not [l for l in log if l.startswith("aws ")]
    assert [b.split()[1] for b in log if b.startswith("build ")] == ["agents"]
    assert "--profile is not used" in proc.stdout


def test_a_private_clone_of_a_0x_version_still_needs_a_profile(tmp_path):
    """The check is made after the clone, whose tree says whether there is a dashboard to read the
    private record for, and before any record is fetched or anything is built."""
    proc, log = run_reproduce(tmp_path, version="v0.43.0", args=["v0.43.0"])
    assert proc.returncode == 2
    assert "before v1.0.0 the dashboard's record and unsigned web.zip are private; pass --profile <profile>" in proc.stderr
    assert any(l.startswith("clone: ") for l in proc.stdout.splitlines())
    assert not [l for l in log if l.startswith(("curl ", "aws ", "build "))]


def test_a_private_clone_of_a_0x_version_builds_the_dashboard_with_a_profile(tmp_path):
    proc, log = run_reproduce(tmp_path, version="v0.43.0")
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert [b.split()[1] for b in log if b.startswith("build ")] == ["agents", "dashboard"]
    assert "reproduced 5 artifacts (2 skipped)" in proc.stdout
    assert "--profile is not used" not in proc.stdout
