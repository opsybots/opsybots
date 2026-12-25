#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Read the workspace uv.lock and the per-agent requirements.lock.txt files.

Two consumers, both of which need this without uv on PATH:
  - check_agents.py Check 10, which runs in the `check` CI job (no uv there).
  - the CI botocore pin, which makes Check 9's rule set the botocore the fleet
    actually ships rather than whatever PyPI serves that day (#299).

Deliberately stdlib-only (tomllib + re). Shelling out to uv would make the
guard unavailable in the one job that needs it most.

CLI: python3 tools/manifest/uv_lock.py version <package>
"""
from __future__ import annotations

import re
import sys
import tomllib
from pathlib import Path

# A pinned line, optionally carrying an environment marker and a line continuation:
#   boto3==1.43.64 \
#   cffi==2.1.1 ; platform_python_implementation != 'PyPy' \
_PIN = re.compile(r"^([A-Za-z0-9._-]+)==([^\s;\\]+)")


def normalize(name: str) -> str:
    """PEP 503 name normalization, so `Typing_Extensions` and `typing-extensions` compare equal."""
    return re.sub(r"[-_.]+", "-", name).lower()


def locked_versions(repo_root: Path) -> dict[str, str]:
    """Every [[package]] in uv.lock as {normalized name: version}, workspace members included."""
    with open(Path(repo_root) / "uv.lock", "rb") as fh:
        data = tomllib.load(fh)
    return {normalize(p["name"]): p["version"] for p in data.get("package", [])}


def locked_version(repo_root: Path, name: str) -> str:
    versions = locked_versions(repo_root)
    key = normalize(name)
    if key not in versions:
        raise KeyError(f"{name} is not in uv.lock")
    return versions[key]


def requirement_pins(path: Path) -> dict[str, str]:
    """{normalized name: version} for every pinned line in a requirements.lock.txt."""
    pins: dict[str, str] = {}
    for line in Path(path).read_text().splitlines():
        m = _PIN.match(line)
        if m:
            pins[normalize(m.group(1))] = m.group(2)
    return pins


def requirements_without_hashes(path: Path) -> list[str]:
    """Normalized names of pins with no --hash before the next pin. Order preserved."""
    lines = Path(path).read_text().splitlines()
    starts = [(i, _PIN.match(line)) for i, line in enumerate(lines)]
    pins = [(i, m) for i, m in starts if m]
    bare: list[str] = []
    for idx, (i, m) in enumerate(pins):
        end = pins[idx + 1][0] if idx + 1 < len(pins) else len(lines)
        if not any("--hash=" in line for line in lines[i:end]):
            bare.append(normalize(m.group(1)))
    return bare


def main(argv: list[str]) -> int:
    if len(argv) != 2 or argv[0] != "version":
        print("usage: uv_lock.py version <package>", file=sys.stderr)
        return 2
    try:
        print(locked_version(Path.cwd(), argv[1]))
    except KeyError as exc:
        print(str(exc).strip('"'), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
