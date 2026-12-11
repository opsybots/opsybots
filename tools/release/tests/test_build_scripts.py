# SPDX-License-Identifier: BUSL-1.1
"""build.sh, layout.py's build manifest and jobs_zip.py, without Docker: a fake `docker` on PATH
records the command build.sh would run (the real build is the PR's rehearsal task and every
release's build job)."""

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import zipfile
from pathlib import Path

import pytest

import assets
import fake_aws
import jobs_zip
import layout
from zipwriter import write_zip

REPO = Path(__file__).resolve().parents[3]
BUILD = REPO / "tools" / "release" / "build.sh"
BUILD_INSIDE = REPO / "tools" / "release" / "build-inside.sh"
REPRODUCE = REPO / "tools" / "release" / "reproduce.sh"
PUBLISH = REPO / "tools" / "release" / "publish.sh"
# Skipped only off CI: under CI a missing node fails these (and the test that CI has node).
NEEDS_NODE = pytest.mark.skipif(shutil.which("node") is None and not os.environ.get("CI"), reason="needs node (never skipped under CI)")


def fake_docker(tmp_path):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "docker.log"
    docker = bin_dir / "docker"
    docker.write_text(f'#!/usr/bin/env bash\nprintf "%s\\n" "$@" > "{log}"\n')
    docker.chmod(docker.stat().st_mode | stat.S_IEXEC)
    return bin_dir, log


def stub_checkout(tmp_path, dashboard=True):
    """A throwaway checkout holding build.sh and the image files, so the out directory build.sh makes
    on the host lands there and never in this worktree. `dashboard` is whether it holds tools/dashboard:
    the private repository does, the public tree does not."""
    repo = tmp_path / "checkout"
    (repo / "tools" / "release" / "images").mkdir(parents=True)
    if dashboard:
        (repo / "tools" / "dashboard").mkdir(parents=True)
    shutil.copy(BUILD, repo / "tools" / "release" / "build.sh")
    for f in (REPO / "tools" / "release" / "images").glob("*.Dockerfile"):
        shutil.copy(f, repo / "tools" / "release" / "images" / f.name)
    subprocess.run(["git", "init", "-q", str(repo)], check=True, capture_output=True)
    return repo.resolve()


def run_build(tmp_path, *args, env=None, dashboard=True):
    """build.sh in a stub checkout with a fake docker: (the process, docker's argv, the checkout)."""
    bin_dir, log = fake_docker(tmp_path)
    repo = stub_checkout(tmp_path, dashboard)
    e = {k: v for k, v in os.environ.items() if k != "OPEN_NEXT_DEBUG"}
    e.update({"PATH": f"{bin_dir}:{os.environ['PATH']}", "RELEASED_AT": "2026-10-08T15:04:11Z", **(env or {})})
    proc = subprocess.run(["bash", str(repo / "tools" / "release" / "build.sh"), *args], cwd=repo, env=e, capture_output=True, text=True)
    return proc, (log.read_text().splitlines() if log.exists() else []), repo


def digest_of(dockerfile):
    line = next(l for l in (REPO / "tools/release/images" / dockerfile).read_text().splitlines() if l.startswith("FROM "))
    return line.split()[1]


def script_block(path, first, last):
    """The lines of a script from the first one starting with `first` through the next line that is
    exactly `last`, dedented: a snippet a test can run on its own."""
    lines = path.read_text().splitlines()
    start = next(i for i, l in enumerate(lines) if l.strip().startswith(first))
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == last)
    return "\n".join(l.strip() for l in lines[start : end + 1])


# The command build.sh hands the container: copy the read-only checkout to a container-local /build,
# build there, copy only the output back out (Docker Desktop for Mac's file sharing cannot take
# OpenNext's fs.cpSync, so nothing is built on a bind mount), and hand the output back to the caller:
# the container runs as root, and on a Linux host a directory the copy creates (the agents build's
# functions/) would otherwise stay root's, where the caller cannot delete its files.
CONTAINER_STEPS = [
    "set -euo pipefail",
    "cp -a /src /build",
    "cd /build",
    'bash tools/release/build-inside.sh "$1" "$2" "$3"',
    'cp -a "$3/." /out/',
    'chown -R "$OUT_OWNER" /out',
]


@pytest.mark.parametrize(("target", "dockerfile"), [("agents", "python.Dockerfile"), ("dashboard", "node.Dockerfile")])
def test_build_runs_the_pinned_image_on_a_read_only_checkout_and_builds_a_copy_at_build(tmp_path, target, dockerfile):
    out = f"dist/release/{target}"
    proc, argv, repo = run_build(tmp_path, target, "v0.36.0", out)
    assert proc.returncode == 0, proc.stderr
    image = digest_of(dockerfile)
    assert "@sha256:" in image and len(image.split("@sha256:")[1]) == 64
    assert argv[:4] == ["run", "--rm", "--platform", "linux/amd64"]
    # The checkout read-only at /src, and only the out directory, made on the host first, writable at /out.
    volumes = [argv[i + 1] for i, a in enumerate(argv) if a == "--volume"]
    assert volumes == [f"{repo}:/src:ro", f"{repo}/{out}:/out"]
    assert (repo / out).is_dir()
    assert "RELEASED_AT=2026-10-08T15:04:11Z" in argv
    assert f"OUT_OWNER={os.getuid()}:{os.getgid()}" in argv
    command = argv[argv.index(image) + 1 :]
    assert command[:2] == ["bash", "-c"]
    assert [s.strip() for s in command[2].split(";")] == CONTAINER_STEPS
    assert command[3:] == ["build-sh", target, "v0.36.0", out]


def container_paths(script: str, root: Path) -> str:
    """The container command with its /src, /build and /out moved under `root`, to run it here."""
    return re.sub(r"(?<![\w./-])/(src|build|out)(?![\w-])", lambda m: str(root / m.group(1)), script)


def test_the_container_command_builds_in_a_copy_and_hands_back_only_the_output(tmp_path):
    proc, argv, repo = run_build(tmp_path, "agents", "v0.36.0", "dist/release/agents")
    assert proc.returncode == 0, proc.stderr
    command = argv[argv.index(digest_of("python.Dockerfile")) + 1 :]
    root = tmp_path / "container"
    src, out = root / "src", root / "out"
    # The read-only checkout, whose build-inside.sh stands in for the build: it must run in the copy,
    # writes its output and a stray file there, and the copy-out takes only the output.
    (src / "tools" / "release").mkdir(parents=True)
    (src / "tools" / "release" / "build-inside.sh").write_text(
        f'set -euo pipefail\n[ "$(pwd)" = "{root / "build"}" ]\nmkdir -p "$3/functions"\necho zip > "$3/a.zip"\n'
        f'echo zip > "$3/functions/b.zip"\necho stray > stray.txt\n'
    )
    out.mkdir()
    before = sorted(p.relative_to(src).as_posix() for p in src.rglob("*"))
    owner = f"{os.getuid()}:{os.getgid()}"
    ran = subprocess.run(
        ["bash", "-c", container_paths(command[2], root), *command[3:]],
        env={**os.environ, "OUT_OWNER": owner}, capture_output=True, text=True,
    )
    assert ran.returncode == 0, ran.stderr
    assert sorted(p.relative_to(out).as_posix() for p in out.rglob("*")) == ["a.zip", "functions", "functions/b.zip"]
    # Everything copied out, a directory the copy created included, belongs to the caller.
    assert {(p.stat().st_uid, p.stat().st_gid) for p in [out, *out.rglob("*")]} == {(os.getuid(), os.getgid())}
    assert sorted(p.relative_to(src).as_posix() for p in src.rglob("*")) == before
    assert (root / "build" / "dist" / "release" / "agents" / "a.zip").is_file() and (root / "build" / "stray.txt").is_file()


@pytest.mark.parametrize("value", ["true", "false", "0"])
def test_build_refuses_opennext_debug_in_any_form(tmp_path, value):
    """OpenNext 4.1.5 turns debug on for any non-empty value, "false" included."""
    proc, argv, repo = run_build(tmp_path, "dashboard", "v0.36.0", "out", env={"OPEN_NEXT_DEBUG": value})
    assert proc.returncode == 1 and "OPEN_NEXT_DEBUG" in proc.stderr
    assert argv == [] and not (repo / "out").exists()


def test_build_needs_released_at(tmp_path):
    bin_dir, _ = fake_docker(tmp_path)
    repo = stub_checkout(tmp_path)
    e = {k: v for k, v in os.environ.items() if k != "RELEASED_AT"}
    e["PATH"] = f"{bin_dir}:{os.environ['PATH']}"
    proc = subprocess.run(["bash", str(repo / "tools" / "release" / "build.sh"), "agents", "v0.36.0", "out"], cwd=repo, env=e, capture_output=True, text=True)
    assert proc.returncode != 0 and "RELEASED_AT" in proc.stderr
    assert not (repo / "out").exists()


@pytest.mark.parametrize("version", ["0.36.0", "v0.36", "v01.0.0", "v0.36.0-rc1", "v0.36.0\nx", "latest", "v1.2.3.4"])
def test_build_refuses_a_version_that_is_not_canonical_before_docker(tmp_path, version):
    proc, argv, repo = run_build(tmp_path, "agents", version, "out")
    assert proc.returncode == 2 and "canonical" in proc.stderr
    assert argv == [] and not (repo / "out").exists()


@pytest.mark.parametrize("out", ["/abs/out", "/", "../out", "dist/../../out", "dist/..", ".."])
def test_build_refuses_an_out_dir_outside_the_checkout_before_docker(tmp_path, out):
    proc, argv, repo = run_build(tmp_path, "dashboard", "v0.36.0", out)
    assert proc.returncode == 2 and "relative" in proc.stderr
    assert argv == [] and not (tmp_path / "out").exists() and not (repo / "dist").exists()


@pytest.mark.parametrize("out", ["out", "dist/release/agents", "dist/a..b/x"])
def test_build_accepts_a_relative_out_dir(tmp_path, out):
    proc, argv, repo = run_build(tmp_path, "agents", "v0.36.0", out)
    assert proc.returncode == 0, proc.stderr
    assert argv[-1] == out and (repo / out).is_dir()


def test_an_unknown_target_is_refused_before_any_directory_is_made(tmp_path):
    proc, argv, repo = run_build(tmp_path, "web", "v0.36.0", "out")
    assert proc.returncode == 2 and "unknown target" in proc.stderr
    assert argv == [] and not (repo / "out").exists()


def test_the_dashboard_target_refuses_a_tree_without_the_dashboard(tmp_path):
    """The public tree holds no dashboard source (G spec 12.5): refused before docker and before any
    directory is made, saying so, not left to fail inside the container."""
    proc, argv, repo = run_build(tmp_path, "dashboard", "v0.36.0", "out", dashboard=False)
    assert proc.returncode == 2
    assert "build.sh: tools/dashboard is not in this tree; the dashboard's source is not published" in proc.stderr
    assert argv == [] and not (repo / "out").exists()


def test_the_agents_target_builds_in_a_tree_without_the_dashboard(tmp_path):
    proc, argv, repo = run_build(tmp_path, "agents", "v0.36.0", "dist/release/agents", dashboard=False)
    assert proc.returncode == 0, proc.stderr
    assert argv[-3:] == ["agents", "v0.36.0", "dist/release/agents"] and (repo / "dist" / "release" / "agents").is_dir()


def test_each_image_dockerfile_is_one_pinned_from_line():
    files = sorted((REPO / "tools/release/images").glob("*.Dockerfile"))
    assert [f.name for f in files] == ["node.Dockerfile", "python.Dockerfile"]
    for f in files:
        code = [l for l in f.read_text().splitlines() if l.strip() and not l.startswith("#")]
        assert len(code) == 1 and code[0].startswith("FROM ") and "@sha256:" in code[0], f.name


def agents_out(tmp_path, name, leave_out=None, extra=None):
    """A build output directory holding the agents' expected files (minus one, plus some)."""
    out = tmp_path / name
    out.mkdir()
    for f in layout.expected_build_files(REPO)["agents"]:
        if f != leave_out:
            (out / f).parent.mkdir(parents=True, exist_ok=True)
            (out / f).write_text(f)
    for f in extra or []:
        (out / f).parent.mkdir(parents=True, exist_ok=True)
        (out / f).write_text("x")
    return out


def test_the_build_manifest_requires_exactly_the_expected_files(tmp_path):
    out = agents_out(tmp_path, "agents")
    digest = layout.write_build_manifest("agents", out, REPO)
    manifest_path = out / "build-manifest.json"
    manifest = json.loads(manifest_path.read_text())
    assert sorted(manifest["files"]) == layout.expected_build_files(REPO)["agents"]
    assert len(digest) == 64
    assert digest == hashlib.sha256(manifest_path.read_bytes()).hexdigest()
    with pytest.raises(SystemExit, match="unexpected"):
        layout.write_build_manifest("agents", agents_out(tmp_path, "stray", extra=["stray.txt"]), REPO)


def test_the_build_manifest_names_a_missing_file_on_its_own(tmp_path):
    out = agents_out(tmp_path, "short", leave_out="cost-watchdog.zip.cdx.json")
    with pytest.raises(SystemExit, match=r"missing \['cost-watchdog\.zip\.cdx\.json'\]") as e:
        layout.write_build_manifest("agents", out, REPO)
    assert "unexpected []" in str(e.value)
    assert not (out / "build-manifest.json").exists()


def test_only_the_top_level_build_manifest_is_exempt(tmp_path):
    out = agents_out(tmp_path, "nested", extra=["functions/build-manifest.json"])
    with pytest.raises(SystemExit, match=r"unexpected \['functions/build-manifest\.json'\]"):
        layout.write_build_manifest("agents", out, REPO)


def test_the_expected_files_follow_the_manifest_and_the_functions_directory():
    files = layout.expected_build_files(REPO)
    functions = layout.function_names(REPO)
    assert "cost-watchdog.zip.cdx.json" in files["agents"]
    assert len(files["agents"]) == 5 * len(layout.agent_ids(REPO)) + 2 * len(functions)
    # The dashboard build holds the dashboard's code and nothing of the agents template's.
    assert set(files["dashboard"]) == {"web.zip", "web-assets.zip", "jobs.zip", "web.zip.cdx.json", "jobs.zip.cdx.json"}


def test_a_function_directory_is_expected_from_the_agents_build_and_dot_directories_are_not(tmp_path):
    repo = tmp_path / "fake"
    (repo / "cloudformation" / "functions" / "f1").mkdir(parents=True)
    (repo / "cloudformation" / "functions" / ".hidden").mkdir()
    (repo / "agents.manifest.json").write_text(json.dumps({"agents": [{"id": "a1"}, {"id": "a2"}]}))
    files = layout.expected_build_files(repo)
    assert {"functions/f1.zip", "functions/f1.zip.cdx.json"} <= set(files["agents"])
    assert not [f for f in files["dashboard"] if f.startswith("functions/")]
    assert not [f for f in files["agents"] + files["dashboard"] if "hidden" in f]
    assert len(files["agents"]) == 12
    assert layout.function_names(repo) == ["f1"]
    assert [a.name for a in layout.artifacts(repo)] == ["a1", "a2", "dashboard-web", "dashboard-jobs", "function-f1"]
    fn = [a for a in layout.artifacts(repo) if a.kind == "function"]
    assert [(a.build_dir, a.build_file, a.key("v1.0.0")) for a in fn] == [("agents", "functions/f1.zip", "functions/v1.0.0/f1.zip")]


def test_the_function_zips_are_built_by_the_agents_target():
    """The canary runs only `build.sh agents`, so a function built anywhere else never reaches it."""
    text = BUILD_INSIDE.read_text()
    agents_arm = text.split("\nagents)\n", 1)[1].split("\ndashboard)\n", 1)[0]
    dashboard_arm = text.split("\ndashboard)\n", 1)[1]
    assert "for dir in cloudformation/functions/*/; do" in agents_arm
    assert "cloudformation/functions" not in dashboard_arm


def write_assets(stage: Path, files: dict[str, bytes] | None = None) -> None:
    """A jobs stage's assets/ and the manifest beside it, as build-inside.sh writes them."""
    files = files or {"_next/static/chunks/app.js": b"console.log(1)\n", "brand/opsybot-mark.svg": b"<svg/>\n", "BUILD_ID": b"v0-36-0"}
    for rel, data in files.items():
        path = stage / "assets" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    (stage / "opsybots-assets.json").write_bytes(assets.manifest_json(stage / "assets"))


def write_migrations(stage: Path) -> None:
    """A jobs stage's drizzle/: one migration and the journal the migrator reads beside it."""
    (stage / "drizzle" / "meta").mkdir(parents=True)
    (stage / "drizzle" / "0000_baseline.sql").write_text("select 1;")
    (stage / "drizzle" / "meta" / "_journal.json").write_text('{"entries": []}')


@NEEDS_NODE
def test_the_jobs_zip_check(tmp_path):
    stage = tmp_path / "stage"
    write_migrations(stage)
    (stage / "lambda-jobs.js").write_text("exports.handler = async () => 1;\n")
    (stage / "lambda-migrate.js").write_text("exports.handler = 1;\n")
    (stage / "release-tag").write_text("v0.36.0")
    write_assets(stage)
    write_zip(stage, tmp_path / "jobs.zip")
    got = jobs_zip.problems(tmp_path / "jobs.zip", "v0.36.0", ["lambda-jobs", "lambda-migrate"])
    assert got and got[0].startswith("lambda-migrate.js does not load")
    (stage / "lambda-migrate.js").write_text("exports.handler = async () => 2;\n")
    write_zip(stage, tmp_path / "jobs.zip")
    assert jobs_zip.problems(tmp_path / "jobs.zip", "v0.36.0", ["lambda-jobs", "lambda-migrate"]) == []
    assert jobs_zip.problems(tmp_path / "jobs.zip", "v0.36.1", ["lambda-jobs"]) == ["release-tag is 'v0.36.0', not 'v0.36.1'"]


@NEEDS_NODE
def test_a_handler_that_never_lets_the_process_exit_is_a_problem_not_a_hang(tmp_path):
    stage = tmp_path / "stage"
    write_migrations(stage)
    (stage / "lambda-jobs.js").write_text("setInterval(() => {}, 1000);\nexports.handler = async () => 1;\n")
    (stage / "release-tag").write_text("v0.36.0")
    write_assets(stage)
    write_zip(stage, tmp_path / "jobs.zip")
    got = jobs_zip.problems(tmp_path / "jobs.zip", "v0.36.0", ["lambda-jobs"], timeout=1)
    assert got == ["lambda-jobs.js does not load: no exit within 1s"]


def jobs_stage(tmp_path: Path) -> Path:
    stage = tmp_path / "stage"
    write_migrations(stage)
    (stage / "release-tag").write_text("v0.36.0")
    return stage


def test_the_jobs_zip_refuses_migrations_without_the_migrators_journal(tmp_path):
    """drizzle/ with its .sql files but no meta/_journal.json is a zip whose migrate step applies
    nothing, which a check of the .sql files alone would pass."""
    stage = jobs_stage(tmp_path)
    write_assets(stage)
    write_zip(stage, tmp_path / "ok.zip")
    assert jobs_zip.problems(tmp_path / "ok.zip", "v0.36.0", []) == []

    (stage / "drizzle" / "meta" / "_journal.json").unlink()
    write_zip(stage, tmp_path / "no-journal.zip")
    assert jobs_zip.problems(tmp_path / "no-journal.zip", "v0.36.0", []) == ["drizzle/meta/_journal.json is missing"]


def test_the_jobs_zip_refuses_a_first_party_source_map(tmp_path):
    """jobs.zip is minified with names kept and becomes public from v1.0.0: a map beside it would
    carry the original TypeScript (G spec 12.3, A13)."""
    stage = jobs_stage(tmp_path)
    write_assets(stage)
    write_zip(stage, tmp_path / "ok.zip")
    assert jobs_zip.problems(tmp_path / "ok.zip", "v0.36.0", []) == []

    (stage / "app.js.map").write_text("{}")
    write_zip(stage, tmp_path / "mapped.zip")
    assert jobs_zip.problems(tmp_path / "mapped.zip", "v0.36.0", []) == ["jobs.zip: app.js.map is a source map"]


def test_the_jobs_zip_refuses_an_inline_source_map(tmp_path):
    stage = jobs_stage(tmp_path)
    write_assets(stage)
    (stage / "lambda-jobs.js").write_text("exports.handler = 1;\n//# sourceMappingURL=data:application/json;base64,e30=\n")
    write_zip(stage, tmp_path / "inline.zip")
    assert jobs_zip.problems(tmp_path / "inline.zip", "v0.36.0", []) == ["jobs.zip: lambda-jobs.js carries an inline source map"]


def test_the_jobs_zip_check_reads_the_assets_against_their_manifest(tmp_path):
    stage = jobs_stage(tmp_path)
    write_assets(stage)
    write_zip(stage, tmp_path / "ok.zip")
    assert jobs_zip.problems(tmp_path / "ok.zip", "v0.36.0", []) == []

    (stage / "assets" / "brand" / "opsybot-mark.svg").write_bytes(b"<svg>changed</svg>\n")
    (stage / "assets" / "brand" / "stray.png").write_bytes(b"png")
    write_zip(stage, tmp_path / "bad.zip")
    assert jobs_zip.problems(tmp_path / "bad.zip", "v0.36.0", []) == [
        "assets/brand/opsybot-mark.svg does not match its sha256",
        f"assets/brand/stray.png is not in {jobs_zip.MANIFEST}",
    ]


def test_the_jobs_zip_check_refuses_a_missing_manifest_a_missing_file_and_an_unsafe_path(tmp_path):
    stage = jobs_stage(tmp_path)
    write_zip(stage, tmp_path / "none.zip")
    assert jobs_zip.problems(tmp_path / "none.zip", "v0.36.0", []) == [f"{jobs_zip.MANIFEST} is missing"]

    write_assets(stage)
    doc = json.loads((stage / "opsybots-assets.json").read_text())
    doc["assets"].append({"path": "../escape.js", "sha256": "0" * 64, "contentType": "text/javascript", "cacheControl": "x"})
    doc["assets"].append({"path": "brand/gone.svg", "sha256": "0" * 64, "contentType": "image/svg+xml", "cacheControl": "x"})
    (stage / "opsybots-assets.json").write_text(json.dumps(doc))
    write_zip(stage, tmp_path / "bad.zip")
    assert jobs_zip.problems(tmp_path / "bad.zip", "v0.36.0", []) == [
        f"{jobs_zip.MANIFEST} names an unsafe path: '../escape.js'",
        "assets/brand/gone.svg is listed but missing",
    ]


def test_the_jobs_zip_check_refuses_a_manifest_that_lists_nothing(tmp_path):
    """An empty schema 1 manifest with no assets/ files is a build that lost its static assets, not a clean zip."""
    stage = jobs_stage(tmp_path)
    (stage / "opsybots-assets.json").write_text(json.dumps({"schema": 1, "assets": []}))
    write_zip(stage, tmp_path / "empty.zip")
    assert jobs_zip.problems(tmp_path / "empty.zip", "v0.36.0", []) == ["assets/_next/static holds no listed file"]


def test_the_jobs_zip_carries_the_assets_and_their_manifest():
    """build-inside.sh copies OpenNext's assets into the jobs stage and writes the manifest beside
    them, after drizzle and before the zip is written (install package spec 4.7)."""
    lines = BUILD_INSIDE.read_text().split("\n")
    drizzle = lines.index('  cp -R tools/dashboard/drizzle "${stage}/drizzle"')
    copy = lines.index('  cp -R tools/dashboard/.open-next/assets "${stage}/assets"')
    manifest = lines.index('  python3 tools/release/assets.py manifest "${stage}/assets" "${stage}/opsybots-assets.json"')
    zipped = lines.index(JOBS_ZIP_LINE)
    assert drizzle < copy < manifest < zipped


# The line that writes jobs.zip. Its LICENSE is the dashboard's own, not the repository's BSL one (the
# dashboard is proprietary, G spec 12.7); the agents arm's function zips keep the root LICENSE. It carries
# the THIRD-PARTY-NOTICES notices.py wrote, as web.zip and web-assets.zip do.
JOBS_ZIP_LINE = (
    '  python3 tools/release/zipwriter.py "${stage}" "${out}/jobs.zip" --extra=LICENSE=tools/dashboard/LICENSE'
    ' "--extra=THIRD-PARTY-NOTICES=${notices}"'
)


def test_the_jobs_zip_is_written_with_the_dashboards_licence_and_the_function_zips_with_the_root_one():
    text = BUILD_INSIDE.read_text()
    agents_arm = text.split("\nagents)\n", 1)[1].split("\ndashboard)\n", 1)[0]
    dashboard_arm = text.split("\ndashboard)\n", 1)[1]
    assert JOBS_ZIP_LINE in dashboard_arm.split("\n")
    assert "--extra=LICENSE=LICENSE" not in dashboard_arm
    assert '"${out}/functions/${name}.zip" --extra=LICENSE=LICENSE' in agents_arm
    assert "tools/dashboard/LICENSE" not in agents_arm


def test_the_jobs_zip_line_puts_the_dashboards_licence_and_the_notices_at_the_zip_root(tmp_path):
    """Runs the jobs zip line itself, at the root of a scratch checkout whose two LICENSE files differ."""
    repo = tmp_path / "repo"
    (repo / "tools" / "dashboard").mkdir(parents=True)
    os.symlink(REPO / "tools" / "release", repo / "tools" / "release")
    (repo / "LICENSE").write_bytes(b"the repository's terms\n")
    (repo / "tools" / "dashboard" / "LICENSE").write_bytes(b"the dashboard's terms\n")
    stage = tmp_path / "stage"
    stage.mkdir()
    (stage / "lambda-jobs.js").write_text("x")
    out = tmp_path / "out"
    out.mkdir()
    notices = tmp_path / "work" / "THIRD-PARTY-NOTICES"
    notices.parent.mkdir()
    notices.write_bytes(b"THIRD-PARTY-NOTICES\n\nthe packages' terms\n")
    proc = subprocess.run(
        ["bash", "-c", f"set -euo pipefail\nstage={stage}\nout={out}\nnotices={notices}\n{JOBS_ZIP_LINE.strip()}"],
        cwd=repo, capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    with zipfile.ZipFile(out / "jobs.zip") as zf:
        assert zf.read("LICENSE") == b"the dashboard's terms\n"
        assert zf.read("THIRD-PARTY-NOTICES") == b"THIRD-PARTY-NOTICES\n\nthe packages' terms\n"


def test_ci_has_node_so_the_node_checks_run_there():
    """Off CI the node checks may skip; under CI they never do, and a runner without node fails here."""
    if os.environ.get("CI"):
        assert shutil.which("node"), "CI runs the jobs zip and web load checks: node must be on PATH"


def test_the_fake_s3_mutable_keys_match_the_layouts():
    """fake_aws.py keeps its own copy of the keys S3 may overwrite; layout.py is the authority."""
    assert set(fake_aws.MUTABLE_KEYS) == set(layout.MUTABLE_KEYS)


# ---- build-inside.sh, whose pieces run on their own (the script itself needs the container) ----


@pytest.mark.parametrize(("version", "expected"), [("v0.36.0", "v0-36-0"), ("v10.2.30", "v10-2-30"), ("v1.0.0", "v1-0-0")])
def test_the_deployment_id_is_the_release_tag_with_dots_as_hyphens(version, expected):
    """Next 16.3.4 accepts only letters, digits, hyphens and underscores in NEXT_DEPLOYMENT_ID."""
    line = script_block(BUILD_INSIDE, "NEXT_DEPLOYMENT_ID=", 'NEXT_DEPLOYMENT_ID="$(printf \'%s\' "${version}" | tr . -)"')
    proc = subprocess.run(
        ["bash", "-c", f'set -euo pipefail\nversion={version}\n{line}\nexport NEXT_DEPLOYMENT_ID\nprintf %s "${{NEXT_DEPLOYMENT_ID}}"'],
        capture_output=True, text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert proc.stdout == expected
    assert re.fullmatch(r"[A-Za-z0-9_-]+", proc.stdout) and "ad" not in proc.stdout


def test_the_deployment_id_is_never_the_raw_tag():
    text = BUILD_INSIDE.read_text()
    assert 'export NEXT_DEPLOYMENT_ID="${version}"' not in text
    assert text.index("NEXT_DEPLOYMENT_ID=") < text.index("export NEXT_DEPLOYMENT_ID") < text.index("pnpm build:lambda:api-gateway")


def test_the_web_build_is_checked_before_it_is_packed():
    """build-inside.sh builds the OpenNext bundle, runs scripts/opennext-bundle.test.ts against it with
    REQUIRE_OPENNEXT_BUNDLE=1 (a missing bundle fails instead of skipping), and only then packs it. Each
    is matched as a whole live line, so a commented-out copy cannot satisfy it, and they are in this
    order, so the zip that ships is the bundle the check read."""
    lines = BUILD_INSIDE.read_text().split("\n")
    build = lines.index(OPENNEXT_BUILD_LINE)
    check = lines.index(
        "  (cd tools/dashboard && REQUIRE_OPENNEXT_BUNDLE=1 pnpm exec vitest run scripts/opennext-bundle.test.ts)"
    )
    pack = lines.index(PACK_LINE)
    assert build < check < pack


OPENNEXT_BUILD_LINE = "  (cd tools/dashboard && pnpm build:lambda:api-gateway)"
# The pack: web.zip and web-assets.zip, each with the THIRD-PARTY-NOTICES notices.py wrote. --notices
# comes last, so the call reads as it always has up to --out.
PACK_LINE = (
    '  python3 tools/release/pack_web.py --label "release build" customer'
    ' --open-next tools/dashboard/.open-next --out "${out}" --notices "${notices}"'
)
PNPM_LIST_LINE = '  (cd tools/dashboard && pnpm list --prod --depth Infinity --json) >"${work}/pnpm-list.json"'
# The whole listing, dev dependencies included and no package named: the build tools' subtrees are read
# from it (sbom.BUNDLED_BUILD_TOOLS), and pnpm's name filter would list only the paths leading to a tool.
PNPM_LIST_ALL_LINE = '  (cd tools/dashboard && pnpm list --depth Infinity --json) >"${work}/pnpm-list-all.json"'
NOTICES_PATH_LINE = '  notices="${work}/THIRD-PARTY-NOTICES"'
NOTICES_WRITE_LINE = (
    '  python3 tools/release/notices.py write --pnpm-list "${work}/pnpm-list.json" --pnpm-list-all "${work}/pnpm-list-all.json"'
    ' --metafiles "${meta}" --dashboard tools/dashboard --out "${notices}"'
)
NOTICES_CHECK_LINE = '  python3 tools/release/notices.py check "${out}"'


def dashboard_arm_lines() -> list[str]:
    text = BUILD_INSIDE.read_text()
    return text.split("\ndashboard)\n", 1)[1].split("\n*)\n", 1)[0].split("\n")


def test_the_notices_are_written_from_both_package_sets_before_the_first_dashboard_zip():
    """notices.py reads pnpm's production closure and the jobs bundles' metafiles, so both exist before
    it runs, and every dashboard zip is written after it, each carrying the file. The jobs bundles are
    still built after the OpenNext build, as they always were, so their inputs are unchanged."""
    lines = dashboard_arm_lines()
    for line in (PNPM_LIST_LINE, PNPM_LIST_ALL_LINE, NOTICES_PATH_LINE, NOTICES_WRITE_LINE, PACK_LINE, JOBS_ZIP_LINE):
        assert lines.count(line) == 1, line
    loop = lines.index("  for handler in ${handlers}; do")
    done = lines.index("  done", loop)
    assert lines.index(OPENNEXT_BUILD_LINE) < loop
    assert lines.index(PNPM_LIST_LINE) < lines.index(NOTICES_WRITE_LINE)
    assert lines.index(PNPM_LIST_ALL_LINE) < lines.index(NOTICES_WRITE_LINE)
    assert done < lines.index(NOTICES_PATH_LINE) < lines.index(NOTICES_WRITE_LINE)
    assert lines.index(NOTICES_WRITE_LINE) < lines.index(PACK_LINE) < lines.index(JOBS_ZIP_LINE)
    # No dashboard zip is written before the notices: the pack and the jobs zip are the only writers.
    writers = [i for i, l in enumerate(lines) if not l.lstrip().startswith("#") and ("pack_web.py" in l or "zipwriter.py" in l)]
    assert writers == [lines.index(PACK_LINE), lines.index(JOBS_ZIP_LINE)]


def commands(lines: list[str]) -> list[tuple[int, str]]:
    """The live commands of these lines, each continuation joined to the line it continues, with the
    index of its first line."""
    out: list[tuple[int, str]] = []
    pending: tuple[int, str] | None = None
    for i, line in enumerate(lines):
        if pending is None and line.lstrip().startswith("#"):
            continue
        start, text = pending if pending else (i, "")
        text += line.strip()
        if text.endswith("\\"):
            pending = (start, text[:-1])
        else:
            pending = None
            out.append((start, text))
    return out


def test_the_web_sbom_and_the_notices_read_the_same_two_listings():
    """The web SBOM and the notices read one package set: pnpm's production closure and, from the whole
    listing, the subtree of each build tool whose own code is compiled into a zip (sbom.BUNDLED_BUILD_TOOLS).
    So both commands name the same two files, both written before either runs, and notices.py check ties
    the result. The whole listing names no package: pnpm's name filter lists only the paths leading to a
    package, never what lies beneath it."""
    lines = dashboard_arm_lines()
    live = commands(lines)
    (web,) = [(i, c) for i, c in live if c.startswith("python3 tools/release/sbom.py web ")]
    (write,) = [(i, c) for i, c in live if c.startswith("python3 tools/release/notices.py write ")]
    for _, command in (web, write):
        assert '--pnpm-list "${work}/pnpm-list.json"' in command
        assert '--pnpm-list-all "${work}/pnpm-list-all.json"' in command
    listings = [(i, c) for i, c in live if "pnpm list" in c]
    assert [c for _, c in listings] == [PNPM_LIST_LINE.strip(), PNPM_LIST_ALL_LINE.strip()]
    assert max(i for i, _ in listings) < min(web[0], write[0])


def test_the_notices_are_checked_against_both_sboms_once_they_are_written():
    lines = dashboard_arm_lines()
    assert lines.count(NOTICES_CHECK_LINE) == 1
    check = lines.index(NOTICES_CHECK_LINE)
    sboms = [i for i, l in enumerate(lines) if l.startswith("  python3 tools/release/sbom.py ")]
    assert len(sboms) == 2 and max(sboms) < check
    assert lines.index(JOBS_ZIP_LINE) < check
    assert "notices.py" not in BUILD_INSIDE.read_text().split("\nagents)\n", 1)[1].split("\ndashboard)\n", 1)[0]


def test_the_pnpm_store_is_outside_the_checkout():
    text = BUILD_INSIDE.read_text()
    assert "export npm_config_store_dir=/tmp/pnpm-store" in text
    assert text.index("export npm_config_store_dir=") < text.index("pnpm install --frozen-lockfile")


def run_env_guard(tmp_path, names):
    dash = tmp_path / "tools" / "dashboard"
    dash.mkdir(parents=True)
    for n in names:
        (dash / n).write_text("SECRET=1\n")
    block = script_block(BUILD_INSIDE, "for f in tools/dashboard/.env*", "done")
    return subprocess.run(["bash", "-c", f"set -euo pipefail\ncd {tmp_path}\n{block}"], capture_output=True, text=True)


def test_the_tracked_example_env_files_do_not_stop_a_clean_build(tmp_path):
    proc = run_env_guard(tmp_path, [".env.example", ".env.accounts.example"])
    assert proc.returncode == 0, proc.stderr


@pytest.mark.parametrize("name", [".env", ".env.local", ".env.production", ".env.production.local", ".envrc"])
def test_an_env_file_in_the_dashboard_directory_stops_the_build(tmp_path, name):
    proc = run_env_guard(tmp_path, [".env.example", name])
    assert proc.returncode == 1
    assert f"tools/dashboard/{name}" in proc.stderr


def test_the_tracked_env_examples_are_the_only_env_files_a_clean_checkout_has():
    """The guard exempts *.example; a tracked file beyond those would fail every clean build."""
    tracked = subprocess.run(["git", "-C", str(REPO), "ls-files", "tools/dashboard"], capture_output=True, text=True, check=True).stdout.split()
    env_files = [Path(p).name for p in tracked if Path(p).name.startswith(".env")]
    assert all(n.endswith(".example") for n in env_files), env_files


# ---- reproduce.sh: the refusals that happen before any clone or network call ----


def run_reproduce(tmp_path, *args):
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "calls.log"
    for tool in ("git", "curl", "aws", "docker", "mktemp"):
        t = bin_dir / tool
        t.write_text(f'#!/usr/bin/env bash\nprintf "%s %s\\n" {tool} "$*" >> "{log}"\n')
        t.chmod(t.stat().st_mode | stat.S_IEXEC)
    e = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}"}
    proc = subprocess.run(["bash", str(REPRODUCE), *args], cwd=REPO, env=e, capture_output=True, text=True)
    return proc, (log.read_text() if log.exists() else "")


@pytest.mark.parametrize(
    ("args", "message"),
    [
        ((), "usage"),
        (("v0.36.0", "--bogus"), "usage"),
        (("v0.36.0", "--bogus", "example-profile"), "usage"),
        (("v0.36.0", "--profile"), "usage"),
        (("v0.36.0", "--profile", ""), "usage"),
        (("v0.36.0", "--profile", "example-profile", "extra"), "usage"),
        (("v0.36.0", "extra"), "usage"),
        (("0.36.0", "--profile", "example-profile"), "canonical"),
        (("v01.0.0", "--profile", "example-profile"), "canonical"),
        (("v0.36", "--profile", "example-profile"), "canonical"),
    ],
)
def test_reproduce_refuses_bad_arguments_before_touching_git_or_the_network(tmp_path, args, message):
    proc, calls = run_reproduce(tmp_path, *args)
    assert proc.returncode == 2, proc.stderr
    assert message in proc.stderr
    assert calls == ""


def test_reproduce_sets_the_ca_bundle_the_way_publish_does():
    first = "if [ -z \"${SSL_CERT_FILE:-}\" ]"
    assert script_block(REPRODUCE, first, "fi") == script_block(PUBLISH, first, "fi")
