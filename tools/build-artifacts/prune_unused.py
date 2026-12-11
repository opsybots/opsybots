# SPDX-License-Identifier: BUSL-1.1
"""Remove third-party packages that ship in a Lambda bundle but are never imported (#463).

`mcp` is a hard, non-extra dependency of `strands-agents` (still `mcp<2.0.0,>=1.23.0` as of
1.54.0), so it cannot be dropped at the dependency level. We import none of it: we construct
`Agent(...)` with no MCP tools, and `grep -rn '^\\s*(import mcp|from mcp)' agents/ shared/`
returns nothing. Strands itself reaches for it only from `strands/tools/mcp/*`, which nothing
outside that package imports, so importing `strands` loads zero `mcp` modules.

It is not free to carry. It contributes four HIGH AWS Inspector `CODE_VULNERABILITY` findings
per agent, raised inside the CUSTOMER's account against Lambdas our onboarding installed there,
plus about 1.9 MB of dead payload on both deploy tracks. None of the four is reachable, and one
is wrong on its own terms: the flagged `hashlib.sha256` is the PKCE S256 challenge from RFC
7636, the mandated algorithm, not password hashing. We cannot suppress any of it, because the
finding is raised under the customer's own Inspector configuration, not ours. That asymmetry is
why this is a build change and not a suppression.

WHY THE WHOLE DISTRIBUTION, and not the two flagged subtrees. `mcp/__init__.py` does
`from .server.session import ServerSession`, and importing that executes `mcp/server/__init__.py`,
which imports `.fastmcp`, which pulls in `transport_security`. So removing `mcp/cli` + `mcp/server`
leaves a package that is present but un-importable, and removing only the four flagged files
leaves the same wreckage. Either way `import mcp` raises ModuleNotFoundError, which today is
harmless (nothing imports it) and tomorrow is a fleet-wide cold-start failure in a customer's
account the first time a Strands upgrade imports `strands.tools.mcp` eagerly. Removing the
distribution outright avoids that: the unused path then fails as a clean "No module named 'mcp'",
which is exactly what a correctly-packaged optional extra would do.

AND EVERYTHING ONLY MCP NEEDS. Deleting `mcp` left its own dependencies behind, installed for a
package that was no longer there. Twelve distributions are in every bundle that has mcp (all
but drift-watcher's) for no other reason: pyjwt (with its `crypto` extra), cryptography, cffi,
pycparser, starlette, sse-starlette, uvicorn, click, python-multipart, httpx-sse,
pydantic-settings and python-dotenv. The set is DERIVED, not chosen: it is every distribution
whose every dependent path from an agent in uv.lock runs through mcp.
`test_prunes_exactly_what_only_mcp_needs` recomputes it from the lock and fails in both
directions, when an agent starts needing one without mcp (a strands-agents release that
requires starlette directly, say) and when an mcp upgrade brings in a new one. A new one is
NOT added on the lock's say-so, because a module can be imported by a distribution that never
declared it. Two checks proved this set, and a new member needs both:
  - No importer outside the set, read from a built tree. The only static hits are dead ends:
    `urllib3.contrib.pyopenssl` imports cryptography, and botocore does try it, inside
    `try/except ImportError`, but it fails first on `import OpenSSL`, because pyOpenSSL is not
    installed, so botocore falls back to the stdlib SSLContext with or without cryptography.
    `httpx._main` (the httpx CLI) imports click but fails first on pygments, and httpx guards
    it. `strands.multiagent.a2a` imports starlette and uvicorn but fails first on the absent
    `a2a` SDK, and Strands only loads it lazily. `pydantic.v1.env_settings` imports dotenv
    lazily, for a v1 `BaseSettings` env file, and nothing here uses one.
  - A runtime check, in a venv synced from uv.lock: import every module of every agent and the
    shared library, then drive each agent's Strands review on BedrockModel to a structured
    result through a fake `converse_stream`. None of the set's modules is ever loaded.
What it buys: pyjwt alone carried fourteen OSV advisories in v0.36.0 and Amazon Inspector
raised every one against each agent Lambda in the customer's account (three CRITICAL), which
threat-scanner then reported back, none of it reachable. Inspector matches on the installed
version, not on reachability, so removing the package is the only fix that holds. The set is
also 17 MB of a 60 MB unpacked agent, and cryptography's Rust extension alone (14 MB) was most of
the bundle's compiled code.

WHY RECORD, and not the distribution's name. A distribution's import names are not its own:
pyjwt installs `jwt`, python-dotenv installs `dotenv`, python-multipart installs both
`multipart` and `python_multipart`, and cffi also installs the single file
`_cffi_backend.cpython-312-x86_64-linux-gnu.so` beside its package. Console scripts land in a
shared `bin/`, and `bin/mcp` shipped in eight of the nine v0.36.0 zips after its package was
gone. The installer's own RECORD lists all of it. pip --target spells a script
`../../bin/mcp` there, and the leading `..` is resolved back into the target rather than
followed out of it.

Both deploy tracks call this, the zip builder and every agent Dockerfile, so the container image
and the customer zip cannot disagree about what ships. That is the #254 lesson: three declaration
sites with nothing comparing them shipped different dependency sets from the same commit.
`check_agents.py` Check 18 enforces that both tracks keep calling it. The Dockerfiles copy this
file alone into the image, so it stays standard-library only.
"""

from __future__ import annotations

import csv
import posixpath
import re
import shutil
import sys
from pathlib import Path

# Distribution names (normalized, as uv.lock spells them) to delete from an installed-dependency
# tree. `mcp` is the one nothing imports although strands-agents requires it; the rest are
# installed only because mcp requires them, and test_prunes_exactly_what_only_mcp_needs keeps
# that list equal to what uv.lock says.
UNUSED_DISTRIBUTIONS = (
    "mcp",
    "cffi",
    "click",
    "cryptography",
    "httpx-sse",
    "pycparser",
    "pydantic-settings",
    "pyjwt",
    "python-dotenv",
    "python-multipart",
    "sse-starlette",
    "starlette",
    "uvicorn",
)

# Directories every distribution writes into, so ownership is per file inside them: console
# scripts, and the bytecode pip compiles for single-file modules such as `six.py`.
_SHARED_DIRS = ("bin", "__pycache__")


def _normalize(name: str) -> str:
    """PEP 503, so `python_multipart-0.0.32.dist-info` and `PyJWT-2.15.1.dist-info` match."""
    return re.sub(r"[-_.]+", "-", name).lower()


def _entries(info: Path) -> set[str]:
    """What a distribution installed, as paths directly under the target, read from its RECORD.

    An entry is a top-level name (a package directory, a single-file module, the .dist-info
    itself), except inside a shared directory, where each file is its own entry.
    """
    record = info / "RECORD"
    if not record.is_file():
        raise RuntimeError(f"{info.name} has no RECORD, so what it installed is unknown")
    entries = {info.name}
    for row in csv.reader(record.read_text(encoding="utf-8").splitlines()):
        if not row or posixpath.isabs(row[0]):
            continue
        parts = posixpath.normpath(row[0]).split("/")
        while parts and parts[0] == "..":
            parts.pop(0)
        if not parts or parts[0] in ("", "."):
            continue
        if parts[0] in _SHARED_DIRS:
            if len(parts) > 1:
                entries.add(f"{parts[0]}/{parts[1]}")
        else:
            entries.add(parts[0])
    return entries


def prune(target: Path, names: tuple[str, ...] = UNUSED_DISTRIBUTIONS) -> list[str]:
    """Delete each unused distribution from `target`. Returns the names actually removed.

    Absence is not an error: drift-watcher declares no `strands-agents`, so its bundle never
    had any of them to begin with. Deletes nothing at all when a distribution to remove has no
    RECORD or installed something a distribution that stays also claims.
    """
    target = Path(target)
    installed = {
        _normalize(info.name.split("-", 1)[0]): info
        for info in target.glob("*.dist-info")
        if info.is_dir()
    }
    doomed = {n: _entries(installed[_normalize(n)]) for n in names if _normalize(n) in installed}
    if not doomed:
        return []
    staying = {d for d in installed if d not in {_normalize(n) for n in doomed}}
    claimed = {entry: installed[d].name for d in staying for entry in _entries(installed[d])}
    for name, entries in doomed.items():
        shared = sorted(entries & claimed.keys())
        if shared:
            raise RuntimeError(
                f"{name} installed {shared}, which {sorted({claimed[e] for e in shared})} "
                "also claims; refusing to prune anything"
            )
    for entries in doomed.values():
        for entry in sorted(entries):
            path = target / entry
            if path.is_dir() and not path.is_symlink():
                shutil.rmtree(path)
            elif path.exists() or path.is_symlink():
                path.unlink()
    return list(doomed)


if __name__ == "__main__":
    for name in prune(Path(sys.argv[1])):
        print(f"pruned unused dependency: {name}")
