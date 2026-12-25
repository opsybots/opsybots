#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Build deployable Lambda zip artifacts for the self-deploy path.

One fat zip per agent: third-party deps (Linux x86_64 / py3.12 wheels) + the
shared opsybots_agents package + the agent package, all at the zip root, so the
Lambda handler `<agent_pkg>.lambda_handler.handler_multiregion` resolves at the
top level. Deterministic (sorted entries, fixed mtime) so identical inputs yield
byte-identical zips.

Usage: python tools/build-artifacts/build_artifacts.py [agent ...]
Outputs: dist/artifacts/<agent>.zip, dist/artifacts/<agent>.zip.sha256,
         dist/artifacts/<agent>.zip.deps.txt and dist/artifacts/<agent>.zip.dist-info.json
"""
from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "manifest"))
from manifest import load_manifest, id_to_package  # noqa: E402
from prune_unused import prune  # noqa: E402
from license_file import place_license  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
DIST = REPO / "dist" / "artifacts"
# Dependencies come from the committed workspace lock, exported per agent by `make lock`.
# The release build and the canary build read the same file, so two builds of one commit can no
# longer resolve independently (#254). Which agents get the Strands/Bedrock tree is decided by each
# agent's pyproject.toml alone: drift-watcher is a deterministic set-diff and simply does not
# declare strands-agents, so its export omits it (a ~15 MB saving on its zip and cold start).
REQUIREMENTS = "requirements.lock.txt"
PLATFORM = "x86_64-unknown-linux-gnu"
PY = "3.12"
EPOCH = (1980, 1, 1, 0, 0, 0)  # zipfile's minimum timestamp -> deterministic
IGNORE = shutil.ignore_patterns("__pycache__", "*.pyc", "*.pyo")

AGENTS = id_to_package(load_manifest())


def resolved_versions(stage: Path) -> list[str]:
    """Sorted `name==version` for every package installed into a staged build tree.

    Reads the BUILD OUTPUT (the .dist-info directories actually present) rather than the
    requirements file that requested them. Deriving this from the input would restate the
    request while looking like corroboration, and could not detect a build that did
    something else. It also drops environment-marker-narrowed packages for free: colorama
    and pywin32 are in the exported requirements under Windows-only markers and are
    correctly absent from a Linux build.
    """
    names = []
    for d in stage.iterdir():
        if d.is_dir() and d.name.endswith(".dist-info"):
            # rsplit, not split: defensive only. Packaging escapes the name portion to
            # underscores and PEP 440 versions carry no hyphen, so a real .dist-info name has
            # exactly one hyphen and the two are equivalent for any input that can reach here.
            # Deliberately untested: a fixture proving a difference would pin a case the
            # packaging spec forbids.
            name, version = d.name.removesuffix(".dist-info").rsplit("-", 1)
            names.append(f"{name}=={version}")
    return sorted(names)


def distributions(stage: Path) -> list[dict]:
    """Every distribution installed into a staged build tree, read from its own .dist-info.

    The SBOM generator needs what each shipped package declares about itself (licence,
    requirements, the wheel tags it was built for), and this staging tree is deleted once the zip
    is written, so it is recorded here, beside the zip, as <agent>.zip.dist-info.json. Like
    resolved_versions, it reads the build OUTPUT, after the prune, so it describes what ships.
    """
    from email.parser import Parser

    out = []
    for d in sorted(stage.iterdir()):
        if not (d.is_dir() and d.name.endswith(".dist-info")):
            continue
        meta = Parser().parsestr((d / "METADATA").read_text(encoding="utf-8", errors="replace"))
        name, version = meta.get("Name"), meta.get("Version")
        if not name or not version:
            raise ValueError(f"{d.name}: METADATA lacks Name or Version")
        wheel = d / "WHEEL"
        tags = []
        if wheel.is_file():
            tags = [
                line.split(":", 1)[1].strip()
                for line in wheel.read_text(encoding="utf-8").splitlines()
                if line.startswith("Tag:")
            ]
        license_text = (meta.get("License") or "").strip()
        if license_text.upper() == "UNKNOWN":
            # Legacy setuptools writes this placeholder. It names no licence, and recording it
            # would shadow the classifiers below.
            license_text = ""
        out.append(
            {
                "name": name,
                "version": version,
                "licenseExpression": meta.get("License-Expression"),
                # A long License field is the whole licence text; only a short one names it.
                "license": license_text if license_text and len(license_text) <= 100 and "\n" not in license_text else None,
                "licenseClassifiers": sorted(
                    c for c in meta.get_all("Classifier", []) if c.startswith("License ::")
                ),
                "requires": meta.get_all("Requires-Dist", []),
                "wheelTags": tags,
            }
        )
    return sorted(out, key=lambda x: x["name"].lower())


def build_one(agent: str, pkg: str) -> Path:
    stage = DIST / f"_stage_{agent}"
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    zip_path = DIST / f"{agent}.zip"
    try:
        # 1. third-party deps as Linux x86_64 wheels, unpacked at the zip root.
        # --require-hashes rejects any wheel whose hash does not match, and falls back to any
        # OTHER artifact for that version (e.g. the sdist) whose hash still matches. A build
        # failure needs every artifact's hash to mismatch, not just the wheel's (#254).
        subprocess.run(
            ["uv", "pip", "install", "--python-platform", PLATFORM, "--python-version", PY,
             "--target", str(stage), "--require-hashes",
             "-r", str(REPO / "agents" / agent / REQUIREMENTS)],
            check=True,
        )
        # 1b. drop never-imported dependencies. Runs BEFORE resolved_versions reads the
        # staged .dist-info set, so the published deps.txt sidecar describes what actually
        # ships. The zip builder and the container image used to prune the same way (#463);
        # the container build is gone, and the call stays so deps.txt matches the zip exactly.
        prune(stage)

        # 2. shared lib + agent code at the root.
        shutil.copytree(REPO / "shared/opsybots_agents/src/opsybots_agents", stage / "opsybots_agents", ignore=IGNORE)
        shutil.copytree(REPO / "agents" / agent / "src" / pkg, stage / pkg, ignore=IGNORE)

        # 2b. The licence at the zip root (customer-edition G spec 4.6).
        place_license(stage, REPO / "LICENSE")

        # 3. deterministic zip.
        if zip_path.exists():
            zip_path.unlink()
        files = sorted(p for p in stage.rglob("*") if p.is_file())
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for f in files:
                zi = zipfile.ZipInfo(str(f.relative_to(stage)), date_time=EPOCH)
                zi.external_attr = 0o644 << 16
                zi.compress_type = zipfile.ZIP_DEFLATED
                zf.writestr(zi, f.read_bytes())

        # Record what actually landed, read from the STAGED TREE (see resolved_versions).
        # Published beside the zip so an artifact can be audited with one curl instead of
        # a 28 MB download (#254).
        (DIST / f"{agent}.zip.deps.txt").write_text("\n".join(resolved_versions(stage)) + "\n")
        (DIST / f"{agent}.zip.dist-info.json").write_text(
            json.dumps({"schema": 1, "distributions": distributions(stage)}, indent=2) + "\n"
        )

        sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()
        (DIST / f"{agent}.zip.sha256").write_text(f"{sha}  {agent}.zip\n")
    finally:
        if stage.exists():
            shutil.rmtree(stage)
    return zip_path


def main(argv: list[str]) -> int:
    wanted = argv or list(AGENTS)
    DIST.mkdir(parents=True, exist_ok=True)
    for agent in wanted:
        if agent not in AGENTS:
            print(f"unknown agent: {agent} (choose from {list(AGENTS)})", file=sys.stderr)
            return 2
        z = build_one(agent, AGENTS[agent])
        print(f"{agent}: {z} ({z.stat().st_size / 1e6:.1f} MB zipped)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
