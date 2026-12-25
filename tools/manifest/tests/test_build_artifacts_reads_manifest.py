# SPDX-License-Identifier: Apache-2.0
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "build-artifacts"))


def test_build_artifacts_agents_matches_manifest():
    import build_artifacts
    from manifest import load_manifest, id_to_package

    assert build_artifacts.AGENTS == id_to_package(load_manifest())
    # spot-check a couple so a silently-empty dict can't pass
    assert build_artifacts.AGENTS["cost-watchdog"] == "cost_watchdog"
    assert "drift-watcher" in build_artifacts.AGENTS


def test_build_artifacts_declares_no_dependency_list():
    """The zip's dependency set must come from the lock, not from a constant here.

    NO_LLM_AGENTS was the subtler half: it restated, as a hardcoded set, a fact that
    drift-watcher's pyproject.toml already states by omitting strands-agents. A second
    no-LLM agent would otherwise have silently shipped a ~15 MB Strands tree it never
    imports, with nothing to say so.
    """
    src = (REPO / "tools" / "build-artifacts" / "build_artifacts.py").read_text()
    body = re.sub(r"(?m)#.*$", "", src)  # a comment naming a constant must not satisfy this
    for gone in ("BASE_DEPS", "LLM_DEPS", "NO_LLM_AGENTS"):
        assert gone not in body, f"{gone} still declared; the lock is the single source"
    assert "requirements.lock.txt" in body
    assert "--require-hashes" in body


def test_resolved_versions_reads_the_staged_tree(tmp_path):
    """The sidecar must record what was INSTALLED, not what was requested.

    A source grep cannot pin this: an implementation reading requirements.lock.txt passes a
    grep as long as any stray 'dist-info' string survives elsewhere in the file. So this
    executes the real function against a staged tree instead.
    """
    import build_artifacts

    for d in ("boto3-1.43.64.dist-info", "typing_extensions-4.16.0.dist-info",
              "opentelemetry_instrumentation_threading-0.65b0.dist-info"):
        (tmp_path / d).mkdir()
    (tmp_path / "boto3").mkdir()                 # a real package dir, not dist-info
    (tmp_path / "notes.txt").write_text("x")     # a file, not a directory
    (tmp_path / "stray-9.9.9.dist-info").write_text("a file, not a directory")

    assert build_artifacts.resolved_versions(tmp_path) == [
        "boto3==1.43.64",
        "opentelemetry_instrumentation_threading==0.65b0",
        "typing_extensions==4.16.0",
    ]


def test_resolved_versions_ignores_a_requirements_file_in_the_stage(tmp_path):
    """Pins the design constraint directly: a requirements file present in the tree is not a source."""
    import build_artifacts

    (tmp_path / "boto3-1.43.64.dist-info").mkdir()
    (tmp_path / "requirements.lock.txt").write_text("ghostpkg==9.9.9 \\\n    --hash=sha256:aaaa\n")

    assert build_artifacts.resolved_versions(tmp_path) == ["boto3==1.43.64"]
