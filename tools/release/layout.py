# SPDX-License-Identifier: Apache-2.0
"""What a release builds and where each file is published (customer-edition release engineering spec
4.4, 4.5). One place, so preflight's expected list, the build jobs, publish and the audit cannot
disagree about names.

Bucket layout, in every opsybots-artifacts-<region> (and, during 0.x, the dashboard's files and the
dashboard template (DASHBOARD_TEMPLATES) in the private release bucket instead):

    agents/vX.Y.Z/<agent>.zip  .zip.sha256  .unsigned.zip  .zip.deps.txt  .zip.cdx.json
    functions/vX.Y.Z/<name>.zip  .zip.sha256  .unsigned.zip  .zip.cdx.json
    dashboard/vX.Y.Z/web.zip  jobs.zip  (each with .zip.sha256, .unsigned.zip, .zip.cdx.json)  web-assets.zip
    cloudformation/vX.Y.Z/<template>.yaml
    releases/vX.Y.Z.json       releases/index.json (mutable)
    agents/latest              (mutable)
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from versions import Version

PUBLIC_DASHBOARD_FROM = Version(1, 0, 0)  # decision 14: private until v1.0.0
# Templates that follow the dashboard's visibility (customer-edition install package decision 19):
# written to the private bucket with the dashboard's zips before PUBLIC_DASHBOARD_FROM, and to every
# region's public bucket from then on. Every other template is public from the start.
DASHBOARD_TEMPLATES = ("cloudformation/opsybots-dashboard.yaml",)
PRIVATE_REGION = "us-east-1"  # the private bucket's region during 0.x: only its leg writes the private record
STAGING_PREFIX = "staging"
SIGNED_PREFIX = "signed"
MUTABLE_KEYS = ("agents/latest", "releases/index.json")


@dataclass(frozen=True)
class Artifact:
    """One signed code artifact: what the build wrote and where it is published."""

    name: str  # unique within a release: the agent id, dashboard-web, dashboard-jobs, function-<dir>
    kind: str  # agent | function | dashboard-web | dashboard-jobs
    build_dir: str  # "agents" or "dashboard": which build job wrote it
    build_file: str  # path within that build's output
    key_dir: str  # agents | functions | dashboard
    base: str  # file name stem in the bucket

    def key(self, version: str) -> str:
        return f"{self.key_dir}/{version}/{self.base}.zip"

    def unsigned_key(self, version: str) -> str:
        return f"{self.key_dir}/{version}/{self.base}.unsigned.zip"

    def sha_key(self, version: str) -> str:
        return f"{self.key_dir}/{version}/{self.base}.zip.sha256"

    def sbom_key(self, version: str) -> str:
        return f"{self.key_dir}/{version}/{self.base}.zip.cdx.json"

    def deps_key(self, version: str) -> str:
        return f"{self.key_dir}/{version}/{self.base}.zip.deps.txt"

    def staging_key(self, version: str) -> str:
        return f"{STAGING_PREFIX}/{version}/{self.kind}/{self.base}.zip"

    def signed_prefix(self, version: str) -> str:
        return f"{SIGNED_PREFIX}/{version}/{self.kind}/{self.base}-"


def agent_ids(repo: Path) -> list[str]:
    return [a["id"] for a in json.loads((Path(repo) / "agents.manifest.json").read_text())["agents"]]


def function_names(repo: Path) -> list[str]:
    """One zip per directory under cloudformation/functions, the agents template's own functions
    (customer-edition E spec 4.5). A dot-directory (an editor's or a tool's scratch) is not a function."""
    root = Path(repo) / "cloudformation" / "functions"
    return sorted(p.name for p in root.iterdir() if p.is_dir() and not p.name.startswith(".")) if root.is_dir() else []


def artifacts(repo: Path) -> list[Artifact]:
    out = [Artifact(a, "agent", "agents", f"{a}.zip", "agents", a) for a in agent_ids(repo)]
    out += [Artifact("dashboard-web", "dashboard-web", "dashboard", "web.zip", "dashboard", "web")]
    out += [Artifact("dashboard-jobs", "dashboard-jobs", "dashboard", "jobs.zip", "dashboard", "jobs")]
    # Built by the agents target, beside the agents whose template they belong to, so the canary
    # (which runs only `build.sh agents`) builds and signs them too (E's plan, correction 1).
    out += [Artifact(f"function-{n}", "function", "agents", f"functions/{n}.zip", "functions", n) for n in function_names(repo)]
    return out


def expected_build_files(repo: Path) -> dict[str, list[str]]:
    """Every file each build job must hand over, and nothing else (build-manifest.json excluded)."""
    agents = []
    for a in agent_ids(repo):
        agents += [f"{a}.zip", f"{a}.zip.sha256", f"{a}.zip.deps.txt", f"{a}.zip.dist-info.json", f"{a}.zip.cdx.json"]
    for n in function_names(repo):
        agents += [f"functions/{n}.zip", f"functions/{n}.zip.cdx.json"]
    dashboard = ["web.zip", "web.zip.cdx.json", "web-assets.zip", "jobs.zip", "jobs.zip.cdx.json"]
    return {"agents": sorted(agents), "dashboard": sorted(dashboard)}


def dashboard_is_public(version: str) -> bool:
    return Version.parse(version) >= PUBLIC_DASHBOARD_FROM


def published_templates(repo: Path, commit: str) -> list[str]:
    """The top-level templates at the release commit, read from git, never from a build artifact."""
    out = subprocess.run(
        ["git", "-C", str(repo), "ls-tree", "--name-only", commit, "cloudformation/"],
        check=True, capture_output=True, text=True,
    ).stdout.split()
    return sorted(p for p in out if p.endswith(".yaml"))


def template_key(version: str, path: str) -> str:
    return f"cloudformation/{version}/{Path(path).name}"


def record_key(version: str) -> str:
    return f"releases/{version}.json"


def write_build_manifest(target: str, out: Path, repo: Path) -> str:
    """Check `out` holds exactly the expected files for `target`, write build-manifest.json (each
    file's sha256), and return that file's own sha256, which the build job reports and publish
    compares (spec 4.4: the publish job checks the artifacts it downloads by digest and by list)."""
    out = Path(out)
    files = sorted(p.relative_to(out).as_posix() for p in out.rglob("*") if p.is_file())
    files = [f for f in files if f != "build-manifest.json"]  # only the top-level one: a nested copy is a stray
    expected = expected_build_files(repo)[target]
    if files != expected:
        raise SystemExit(f"{out}: unexpected {sorted(set(files) - set(expected))}, missing {sorted(set(expected) - set(files))}")
    doc = {"files": {f: hashlib.sha256((out / f).read_bytes()).hexdigest() for f in files}}
    manifest = out / "build-manifest.json"
    manifest.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return hashlib.sha256(manifest.read_bytes()).hexdigest()


def main(argv: list[str]) -> int:
    if len(argv) != 3 or argv[0] != "manifest":
        print("usage: layout.py manifest agents|dashboard <out-dir>", file=sys.stderr)
        return 2
    print(write_build_manifest(argv[1], Path(argv[2]), Path(__file__).resolve().parents[2]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
