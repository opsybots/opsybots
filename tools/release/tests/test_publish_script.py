# SPDX-License-Identifier: Apache-2.0
"""publish.sh end to end against a stub tree: the real script, a throwaway git repository that holds
stub preflight, build, publish and verify tools, and fake `aws` and `gh` on PATH. No network, no
Docker, no credentials. It runs under /bin/bash where there is one (the Mac's is 3.2, the shell the
script has to work in)."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
PUBLISH_SH = REPO / "tools" / "release" / "publish.sh"
BASH = "/bin/bash" if Path("/bin/bash").exists() else "bash"
REGIONS = ["us-east-1", "eu-central-1", "ap-southeast-2"]

STUB_BUILD = """#!/usr/bin/env bash
set -euo pipefail
printf 'build %s %s %s cwd=%s\\n' "$1" "$2" "$3" "$(pwd -P)" >> "${STUB_LOG}"
mkdir -p "$3"
printf '{"target": "%s"}\\n' "$1" > "$3/build-manifest.json"
"""

STUB_PREFLIGHT = """import json, os
doc = {"version": "v0.36.0", "released_at": "2026-10-08T15:04:11Z", "regions": @REGIONS@}
with open(os.environ["GITHUB_OUTPUT"], "w") as f:
    f.write("outputs_json=" + json.dumps(doc) + "\\n")
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("preflight cwd=" + os.getcwd() + "\\n")
"""

STUB_PUBLISH = """import os, sys
args = sys.argv[1:]
region = args[args.index("--region") + 1]
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("publish " + " ".join(args) + " cwd=" + os.getcwd() + "\\n")
sys.exit(1 if region == os.environ.get("FAIL_REGION") else 0)
"""

STUB_VERIFY = """import os, sys
with open(os.environ["STUB_LOG"], "a") as f:
    f.write("verify " + " ".join(sys.argv[1:]) + "\\n")
"""

EXAMPLE_IDENTITY = {"schema": 1, "repository": "example-owner/example-repo", "releaserId": 1034048, "operatorProfile": "example-profile"}
# publish.sh names no profile of its own: every aws call and every printed command carries the one the
# identity file names, which is what these tests expect wherever a profile appears.
PROFILE = EXAMPLE_IDENTITY["operatorProfile"]
SSO_ADMIN_ARN = "arn:aws:sts::111111111111:assumed-role/AWSReservedSSO_AdministratorAccess_abc/someone"

GIT_ENV = {
    "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.invalid",
    "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.invalid",
    "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_SYSTEM": "/dev/null",
}


def executable(path, text):
    path.write_text(text)
    path.chmod(path.stat().st_mode | stat.S_IEXEC)


def git(repo, *args):
    subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, env={**os.environ, **GIT_ENV})


def make_stub_repo(tmp_path, identity=EXAMPLE_IDENTITY):
    repo = tmp_path / "repo"
    (repo / "tools" / "release").mkdir(parents=True)
    shutil.copy(PUBLISH_SH, repo / "tools" / "release" / "publish.sh")
    executable(repo / "tools" / "release" / "build.sh", STUB_BUILD)
    (repo / "tools" / "release" / "preflight.py").write_text(STUB_PREFLIGHT.replace("@REGIONS@", json.dumps(REGIONS)))
    (repo / "tools" / "release" / "publish.py").write_text(STUB_PUBLISH)
    (repo / "tools" / "release" / "verify_public.py").write_text(STUB_VERIFY)
    shutil.copy(REPO / "tools" / "release" / "repo_identity.py", repo / "tools" / "release" / "repo_identity.py")
    (repo / ".github" / "release").mkdir(parents=True)
    (repo / ".github" / "release" / "identity.json").write_text(json.dumps(identity))
    git(repo, "init", "-q")
    git(repo, "checkout", "-q", "-b", "main")
    git(repo, "add", ".")
    git(repo, "commit", "-q", "-m", "stub tree")
    return repo


def aws_calls(tmp_path):
    """Every `aws` invocation the stub saw, one line of arguments each (none if it was never run)."""
    log = tmp_path / "aws.log"
    return log.read_text().splitlines() if log.exists() else []


def run_publish(tmp_path, fail_region=None, identity=EXAMPLE_IDENTITY, caller_arn=SSO_ADMIN_ARN):
    repo = make_stub_repo(tmp_path, identity)
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    executable(bin_dir / "aws", f'#!/usr/bin/env bash\necho "$*" >> "{tmp_path}/aws.log"\necho {caller_arn}\n')
    executable(bin_dir / "gh", "#!/usr/bin/env bash\necho fake-token\n")
    tmpdir = tmp_path / "tmpdir"
    tmpdir.mkdir()
    log = tmp_path / "stub.log"
    env = {
        **os.environ, **GIT_ENV,
        "PATH": f"{bin_dir}:{os.environ['PATH']}", "TMPDIR": str(tmpdir.resolve()), "STUB_LOG": str(log),
    }
    env.pop("FAIL_REGION", None)
    if fail_region:
        env["FAIL_REGION"] = fail_region
    proc = subprocess.run([BASH, "tools/release/publish.sh"], cwd=repo, env=env, capture_output=True, text=True)
    match = re.search(r"^work dir .*: (\S+)$", proc.stdout, re.M)
    work = Path(match.group(1)) if match else None
    return proc, repo, work, (log.read_text().splitlines() if log.exists() else [])


def digest(target):
    return hashlib.sha256(('{"target": "%s"}\n' % target).encode()).hexdigest()


def publish_command(region, work):
    return (
        f"python3 tools/release/publish.py --region {region} --preflight {work}/preflight.json "
        f"--agents-dir {work}/build-src/dist/release/agents --agents-digest {digest('agents')} "
        f"--dashboard-dir {work}/build-src/dist/release/dashboard --dashboard-digest {digest('dashboard')} --profile {PROFILE}"
    )


def test_both_builds_run_in_a_separate_clone_and_publish_reads_from_it(tmp_path):
    proc, repo, work, log = run_publish(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert work is not None and work.is_dir()
    clone = (work / "build-src").resolve()
    builds = [l for l in log if l.startswith("build ")]
    assert len(builds) == 2
    assert all(l.endswith(f"cwd={clone}") for l in builds), builds
    # the original checkout is never written: no dist/, still clean, and it is where publish runs from
    assert not (repo / "dist").exists()
    status = subprocess.run(["git", "-C", str(repo), "status", "--porcelain"], capture_output=True, text=True, env={**os.environ, **GIT_ENV})
    assert status.stdout == ""
    published = [l for l in log if l.startswith("publish ")]
    assert len(published) == 3
    for line, region in zip(published, REGIONS):
        args = line[len("publish ") : line.rindex(" cwd=")]
        assert args == publish_command(region, work).split("tools/release/publish.py ", 1)[1]
        assert line.endswith(f"cwd={repo.resolve()}")
    assert any(l.startswith("verify --version v0.36.0") for l in log)


def test_the_clone_is_at_the_release_commit(tmp_path):
    proc, repo, work, log = run_publish(tmp_path)
    assert proc.returncode == 0, proc.stderr
    head = subprocess.run(["git", "-C", str(repo), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    got = subprocess.run(["git", "-C", str(work / "build-src"), "rev-parse", "HEAD"], capture_output=True, text=True, check=True, env={**os.environ, **GIT_ENV}).stdout.strip()
    assert got == head


def test_the_work_dir_message_says_it_can_be_purged_and_should_be_copied(tmp_path):
    proc, repo, work, log = run_publish(tmp_path)
    first = next(l for l in proc.stdout.splitlines() if l.startswith("work dir"))
    assert "purged" in first and "copy" in first and first.endswith(f": {work}")


def test_a_failed_region_reports_what_finished_and_the_exact_resume_commands(tmp_path):
    proc, repo, work, log = run_publish(tmp_path, fail_region="eu-central-1")
    assert proc.returncode != 0
    err = proc.stderr
    assert re.search(r"^  finished:\s+us-east-1$", err, re.M), err
    assert re.search(r"^  failed:\s+eu-central-1$", err, re.M), err
    assert re.search(r"^  remaining:\s+ap-southeast-2$", err, re.M), err
    lines = [l.strip() for l in err.splitlines()]
    assert publish_command("eu-central-1", work) in lines
    assert publish_command("ap-southeast-2", work) in lines
    assert publish_command("us-east-1", work) not in lines
    assert f"cd {repo}" in lines
    assert not [l for l in log if l.startswith("verify")]
    assert len([l for l in log if l.startswith("publish ")]) == 2


def test_the_last_region_failing_leaves_nothing_remaining(tmp_path):
    proc, repo, work, log = run_publish(tmp_path, fail_region="ap-southeast-2")
    assert proc.returncode != 0
    assert re.search(r"^  finished:\s+us-east-1 eu-central-1$", proc.stderr, re.M), proc.stderr
    assert re.search(r"^  remaining:\s+none$", proc.stderr, re.M), proc.stderr
    lines = [l.strip() for l in proc.stderr.splitlines()]
    assert publish_command("ap-southeast-2", work) in lines
    assert publish_command("eu-central-1", work) not in lines


def test_a_dirty_checkout_is_refused_before_anything_runs(tmp_path):
    repo = make_stub_repo(tmp_path)
    (repo / "stray.txt").write_text("x")
    log = tmp_path / "stub.log"
    proc = subprocess.run([BASH, "tools/release/publish.sh"], cwd=repo, env={**os.environ, **GIT_ENV, "STUB_LOG": str(log)}, capture_output=True, text=True)
    assert proc.returncode == 1 and "not clean" in proc.stderr
    assert not log.exists()


AUDIT_COMMAND = (
    'GITHUB_REPOSITORY=example-owner/example-repo GH_TOKEN="$(gh auth token)" SSL_CERT_FILE=/etc/ssl/cert.pem '
    f"python3 tools/release/audit_signing.py --profile {PROFILE}"
)


def test_the_printed_audit_command_carries_its_environment_and_never_the_token(tmp_path):
    """The audit reads GITHUB_REPOSITORY and GH_TOKEN and calls HTTPS: the command to paste says so,
    and it prints the $(gh auth token) to run, never a token (the stub gh answers fake-token)."""
    proc, repo, work, log = run_publish(tmp_path)
    assert proc.returncode == 0, proc.stderr
    lines = [l.strip() for l in proc.stdout.splitlines()]
    assert f"2. list its jobs:     {AUDIT_COMMAND}" in lines, proc.stdout
    assert "fake-token" not in proc.stdout + proc.stderr


def test_every_aws_call_runs_under_the_profile_the_identity_file_names(tmp_path):
    """The only aws call publish.sh makes itself is the caller check; the rest go through publish.py, which
    the stub logs with the --profile it was handed. Neither may carry a name that came from anywhere else."""
    proc, repo, work, log = run_publish(tmp_path)
    assert proc.returncode == 0, proc.stderr
    assert aws_calls(tmp_path) == [f"sts get-caller-identity --profile {PROFILE} --query Arn --output text"]
    published = [l for l in log if l.startswith("publish ")]
    assert len(published) == 3 and all(f" --profile {PROFILE} cwd=" in l for l in published), published


def test_a_different_profile_in_the_identity_file_is_the_one_used(tmp_path):
    """Not a constant that happens to equal the fixture's: change the file and every use of it follows."""
    proc, repo, work, log = run_publish(tmp_path, identity={**EXAMPLE_IDENTITY, "operatorProfile": "another.profile_2"})
    assert proc.returncode == 0, proc.stderr
    assert aws_calls(tmp_path) == ["sts get-caller-identity --profile another.profile_2 --query Arn --output text"]
    assert all(" --profile another.profile_2 cwd=" in l for l in log if l.startswith("publish "))
    assert "audit_signing.py --profile another.profile_2" in proc.stdout
    assert PROFILE not in proc.stdout + proc.stderr + "".join(log)


@pytest.mark.parametrize(
    "identity",
    [
        {k: v for k, v in EXAMPLE_IDENTITY.items() if k != "operatorProfile"},
        {**EXAMPLE_IDENTITY, "operatorProfile": ""},
        {**EXAMPLE_IDENTITY, "operatorProfile": "--query"},
        {**EXAMPLE_IDENTITY, "operatorProfile": "has space"},
        {**EXAMPLE_IDENTITY, "operatorProfile": 7},
    ],
    ids=["missing", "empty", "option-like", "space", "not-a-string"],
)
def test_an_identity_file_without_a_valid_profile_is_refused_before_any_aws_call(tmp_path, identity):
    proc, repo, work, log = run_publish(tmp_path, identity=identity)
    assert proc.returncode != 0
    assert "operatorProfile must be an AWS CLI profile name" in proc.stderr, proc.stderr
    assert aws_calls(tmp_path) == []
    # nothing past the profile read ran: no work dir was made, no stub tool was called
    assert work is None and log == []


def test_a_caller_that_is_not_the_sso_admin_role_is_refused_naming_the_profile(tmp_path):
    proc, repo, work, log = run_publish(tmp_path, caller_arn="arn:aws:iam::111111111111:user/someone")
    assert proc.returncode == 1
    assert f"run as the SSO admin role (profile {PROFILE}), not arn:aws:iam::111111111111:user/someone" in proc.stderr
    assert work is None and log == []
