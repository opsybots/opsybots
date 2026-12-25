# SPDX-License-Identifier: Apache-2.0
"""Read the two sections of a pnpm v9 lockfile the SBOMs need, with the standard library only.

What it reads:

- `packages:`: each entry's `resolution: {integrity: ...}`, keyed `name@version`. Other keys under an
  entry (engines, os, cpu, peerDependencies and so on) are not read.
- `snapshots:`: each installed instance's `dependencies` and `optionalDependencies`, keyed `name@version`
  with any peer suffix in parentheses removed. Under a snapshot, `transitivePeerDependencies` and
  `optional` are ignored by name, and any other key is not read either.
- `importers:` and `settings:` are not read.

What raises ValueError rather than being skipped:

- a lockfile that is not version 9.0, or that has no `packages:` or no `snapshots:` section;
- a packages entry whose resolution carries no integrity (a git, tarball or directory dependency);
- a packages entry with no resolution line at all, or a resolution line before any entry;
- a dependency value that is not a plain version once its peer suffix is removed (a `link:` path, a
  URL, a git or tarball alias): "not a plain version" means the value contains `@`, `:` or `/`, and it
  is not a registry alias as below;
- a registry alias whose target is not a packages entry.

A registry alias (`string-width-cjs: string-width@4.2.3`, which installs string-width@4.2.3 under the
name string-width-cjs) is read as an edge to the package it names, `string-width@4.2.3`: that is the
component the artifact holds and the SBOM lists, under that name and that integrity.

pnpm writes these sections in one fixed shape: two-space indent, one key per line, and flow values in
braces or brackets (`resolution`, `engines`, `os`, `cpu`). A packages entry's `peerDependencies` and
`peerDependenciesMeta` are written as indented blocks, one peer per line, and are skipped like any
other key the reader does not read. The reader works line by line on that shape.
tests/test_pnpm_lock.py also reads the real tools/dashboard/pnpm-lock.yaml and counts its edges
independently of this reader.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

INTEGRITY = re.compile(r"integrity:\s*([A-Za-z0-9+/=]+-[A-Za-z0-9+/=]+)")
PEERS = re.compile(r"\(.*\)$")
# `name@version` or `@scope/name@version`, with a plain version: a registry alias's target.
ALIAS = re.compile(r"(?:@[a-z0-9][\w.~-]*/)?[a-z0-9][\w.~-]*@[^@:/]+")


def unquote(s: str) -> str:
    s = s.strip()
    if len(s) >= 2 and s[0] == s[-1] and s[0] in "'\"":
        return s[1:-1]
    return s


def split_key(key: str) -> tuple[str, str]:
    """'@scope/name@1.2.3(peer@1)' -> ('@scope/name', '1.2.3')."""
    base = PEERS.sub("", key)
    at = base.rindex("@")
    if at == 0:
        raise ValueError(f"no version in {key!r}")
    return base[:at], base[at + 1 :]


@dataclass
class Lock:
    integrity: dict[str, str] = field(default_factory=dict)  # name@version -> sha512-...
    # name@version -> sorted [name@version] of its direct dependencies. Peer-suffixed snapshot
    # variants of one name@version merge into one list (a union), since a purl-keyed SBOM cannot
    # carry per-variant edges; the SBOM keeps only the edges that point at installed components.
    deps: dict[str, list[str]] = field(default_factory=dict)

    def dependencies_of(self, name: str, version: str) -> list[str]:
        return self.deps.get(f"{name}@{version}", [])


def _sections(text: str) -> dict[str, list[str]]:
    sections: dict[str, list[str]] = {}
    current = None
    for line in text.splitlines():
        if line and not line.startswith(" "):
            current = line.rstrip(":").strip()
            sections[current] = []
        elif current is not None:
            sections[current].append(line)
    return sections


def _no_resolution(key: str) -> str:
    return f"{key}: packages entry has no resolution line"


def parse(text: str) -> Lock:
    if not text.startswith("lockfileVersion: '9.0'"):
        raise ValueError("only pnpm lockfile version 9.0 is understood")
    sections = _sections(text)
    for required in ("packages", "snapshots"):
        if required not in sections:
            raise ValueError(f"lockfile has no {required}: section")
    lock = Lock()

    key = None
    unresolved = None  # the packages entry still waiting for its resolution line
    for line in sections["packages"]:
        if not line.strip():
            continue
        if line.startswith("  ") and not line.startswith("    "):
            if unresolved is not None:
                raise ValueError(_no_resolution(unresolved))
            key = unquote(line.strip().rstrip(":"))
            split_key(key)
            unresolved = key
            continue
        if line.startswith("    resolution:"):
            if key is None:
                raise ValueError("packages: a resolution line appears before any entry")
            m = INTEGRITY.search(line)
            if not m:
                raise ValueError(
                    f"{key}: its resolution carries no integrity (git, tarball or directory dependency?), "
                    "which the SBOM needs"
                )
            name, version = split_key(key)
            lock.integrity[f"{name}@{version}"] = m.group(1)
            unresolved = None
    if unresolved is not None:
        raise ValueError(_no_resolution(unresolved))

    key, block = None, None
    for line in sections["snapshots"]:
        if not line.strip():
            continue
        if line.startswith("  ") and not line.startswith("    "):
            raw = line.strip()
            raw = raw[: -len(": {}")] if raw.endswith(": {}") else raw.rstrip(":")
            snapshot = unquote(raw)
            name, version = split_key(snapshot)
            key = f"{name}@{version}"
            lock.deps.setdefault(key, [])
            block = None
        elif line.startswith("    ") and not line.startswith("      "):
            block = line.strip().rstrip(":")
        elif line.startswith("      ") and block in ("dependencies", "optionalDependencies"):
            dep, _, ver = line.strip().partition(":")
            dep = unquote(dep)
            value = PEERS.sub("", unquote(ver.strip()))
            if ALIAS.fullmatch(value):
                if value not in lock.integrity:
                    raise ValueError(
                        f"{snapshot}: dependency {dep} is an alias of {value}, which is not a packages entry"
                    )
                lock.deps[key].append(value)
                continue
            if any(c in value for c in "@:/"):
                raise ValueError(
                    f"{snapshot}: dependency {dep} is {value}, an alias or a non-registry dependency "
                    "this reader does not understand"
                )
            lock.deps[key].append(f"{dep}@{value}")
    for k in lock.deps:
        lock.deps[k] = sorted(set(lock.deps[k]))
    return lock


def load(path: Path) -> Lock:
    return parse(Path(path).read_text())
