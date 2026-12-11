# SPDX-License-Identifier: BUSL-1.1
"""CycloneDX 1.6 SBOMs, one per code artifact (customer-edition release engineering spec 4.7).

    sbom.py agent    --name <id> --dist-info <x.zip.dist-info.json> --uv-lock uv.lock ...
    sbom.py jobs     --metafiles <dir of esbuild metafiles> --pnpm-lock <lock> --dashboard <dir> ...
    sbom.py web      --pnpm-list <pnpm list --prod output> --pnpm-list-all <pnpm list output> --pnpm-lock <lock> ...
    sbom.py function --name <name> ...
    every command:   --version vX.Y.Z --released-at <ISO 8601 UTC> --out <file>

Each SBOM describes what its artifact ships, read from the build's own output rather than from
what was requested:

- agent: the distributions in the zip (build_artifacts.py's dist-info.json sidecar, written before
  its staging tree is deleted), with edges and wheel hashes from uv.lock; an edge follows the extras
  a dependency asks for (mcp -> pyjwt[crypto] reaches cryptography). Exact.
- jobs: every node_modules input esbuild's metafile says it bundled, with edges and tarball
  integrity from pnpm-lock.yaml. Packages are keyed by name AND version: one name can ship at two
  versions in one bundle. Exact.
- web: pnpm's production closure, every node of `pnpm list --prod --depth Infinity --json` under the
  one project's dependencies and optionalDependencies (pnpm marks a repeated node `deduped` and
  leaves it childless, and the full expansion is often not the first node seen), and with it each
  build tool BUNDLED_BUILD_TOOLS names, a dev dependency whose own code a build step compiles into the
  zips, with its installed dependency subtree, read from the unfiltered
  `pnpm list --depth Infinity --json`. The set is a superset of what ships, as the metadata says,
  because the bundlers inline only what is imported and a tool's subtree holds its build-only
  dependencies too. That holds on one condition, which the list exists to keep: every build tool whose
  own code reaches a dashboard zip is on it, since no other dev dependency is read.
- function: standard-library Python, so the root component and its runtime.

The composition lists the root and every component, so the graph is marked complete as a whole (the
schema's composition references do not cascade). The root's own licence is its artifact's: the
dashboard's (LicenseRef-Opsybots-Commercial) for the jobs and web SBOMs, the repository LICENSE's
(BUSL-1.1) for the agents and functions; a dashboard SBOM is refused when the dashboard's LICENSE is
not on disk. Licences of the components are SPDX ids where the source gives one,
a PEP 639 expression for a License-Expression, an npm licence string that is an SPDX expression (it
holds " OR ", " AND " or " WITH ") as an expression, which CycloneDX 1.6 allows only as a
component's one licence entry, the classifiers when a Python distribution's short License: field is
not an id, and the name as written otherwise.

Silently empty output is refused (ValueError): no metafiles, a metafile that is not JSON, a
node_modules input outside pnpm's store, no components, a package the lock does not know, a wheel
the lock does not list, a pnpm list of other than one project, a build tool in BUNDLED_BUILD_TOOLS
the dashboard does not depend on. The command line also refuses a --released-at that is not
YYYY-MM-DDTHH:MM:SSZ and a --version that is not a canonical vX.Y.Z.

Reproducible: the serial number is a name-based UUID of the version and the artifact's name, and
the timestamp is the release's releasedAt, never the clock. Full BSI TR-03183-2 conformance is NOT
claimed (SHA-512 for PyPI wheels, file properties): EU-launch work. Standard library only; the
tests validate the output against the vendored CycloneDX 1.6 schema.
"""

from __future__ import annotations

import argparse
import base64
import functools
import json
import re
import sys
import tomllib
import uuid
from datetime import datetime
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import license as license_terms  # noqa: E402
import pnpm_lock  # noqa: E402
import versions  # noqa: E402

# The Licensor, as LICENSE names it (customer-edition G spec J6, counsel C1).
SUPPLIER = {"name": "Castawaze LLC", "contact": [{"email": "security@opsybots.com"}]}
TOOL = {"type": "application", "name": "opsybots-release-sbom", "version": "1"}
PNPM_STORE = re.compile(r"node_modules/\.pnpm/([^/]+)/node_modules/((?:@[^/]+/)?[^/]+)/")
SPDX_SCHEMA = HERE / "schemas" / "cyclonedx-1.6" / "spdx.schema.json"
SPDX_OPERATORS = (" OR ", " AND ", " WITH ")
IMPORTER_SECTIONS = ("dependencies", "optionalDependencies")  # the project's own production roots
ALL_IMPORTER_SECTIONS = ("dependencies", "devDependencies", "optionalDependencies")
RELEASED_AT_FORMAT = "%Y-%m-%dT%H:%M:%SZ"

# The dashboard's dev dependencies whose own code a build step compiles into a dashboard zip. pnpm's
# production closure leaves them out, so the web set adds each one with its installed dependency
# subtree (web_packages), and the web SBOM and THIRD-PARTY-NOTICES both name them. Over-listing a
# tool's build-only dependencies is accepted: the web SBOM's scope is a superset. A tool that is no
# longer a dependency of the dashboard refuses the build, so a removal or a rename updates this list.
BUNDLED_BUILD_TOOLS = (
    # OpenNext's adapter: esbuild compiles its server runtime into web.zip's server function (index.mjs
    # and its siblings), inlining what it imports, path-to-regexp among them, with no legal comment.
    "@opennextjs/aws",
    # Tailwind: its preflight CSS is compiled into the stylesheets web-assets.zip and jobs.zip's assets/
    # carry, and the minifier strips its license banner.
    "tailwindcss",
)


def pep503(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def pypi_purl(name: str, version: str) -> str:
    return f"pkg:pypi/{pep503(name)}@{version}"


def npm_purl(name: str, version: str) -> str:
    return f"pkg:npm/{name.replace('@', '%40', 1) if name.startswith('@') else name}@{version}"


def integrity_hex(integrity: str) -> tuple[str, str]:
    alg, _, b64 = integrity.partition("-")
    names = {"sha512": "SHA-512", "sha384": "SHA-384", "sha256": "SHA-256", "sha1": "SHA-1"}
    return names[alg], base64.b64decode(b64).hex()


@functools.cache
def spdx_ids() -> frozenset[str]:
    """The SPDX licence ids CycloneDX 1.6 accepts as `license.id`, from the vendored schema's enum."""
    return frozenset(json.loads(SPDX_SCHEMA.read_text())["enum"])


def license_entry(value: str) -> dict:
    """An SPDX id as `id`, anything else as the `name` it was written with."""
    return {"license": {"id": value}} if value in spdx_ids() else {"license": {"name": value}}


def npm_licenses(value: str) -> list[dict]:
    """A package.json licence string as a component's `licenses`: an SPDX expression as the one
    `expression` entry (CycloneDX 1.6 refuses an expression beside any other entry), else as
    license_entry."""
    if any(op in value for op in SPDX_OPERATORS):
        return [{"expression": value}]
    return [license_entry(value)]


def serial_number(version: str, artifact: str) -> str:
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://opsybots.com/sbom/{version}/{artifact}"))


def root_component(kind: str, artifact: str, version: str) -> dict:
    """The root of an artifact's SBOM. `kind` is the release record's kind for the artifact (agent,
    function, dashboard-web, dashboard-jobs): the root carries the licence of the LICENSE its zip ships
    with, the dashboard's own for the dashboard's and the repository's for every other (spec 4.7, 12.7)."""
    root = {
        "type": "application",
        "bom-ref": f"pkg:generic/opsybots/{artifact}@{version}",
        "name": f"opsybots-{artifact}",
        "version": version,
        "supplier": SUPPLIER,
    }
    root["licenses"] = [{"expression": license_terms.artifact_spdx(kind)}]
    return root


def document(kind: str, artifact: str, version: str, released_at: str, components: list[dict], edges: dict[str, list[str]], root_deps: list[str], scope: str, extra_properties: list[dict] | None = None) -> dict:
    root = root_component(kind, artifact, version)
    refs = {c["bom-ref"] for c in components}
    deps = [{"ref": root["bom-ref"], "dependsOn": sorted(set(d for d in root_deps if d in refs))}]
    for ref in sorted(refs):
        deps.append({"ref": ref, "dependsOn": sorted(set(d for d in edges.get(ref, []) if d in refs))})
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number(version, artifact),
        "version": 1,
        "metadata": {
            "timestamp": released_at,
            "tools": {"components": [TOOL]},
            "authors": [{"name": "Opsybots", "email": "security@opsybots.com"}],
            "supplier": SUPPLIER,
            "component": root,
            "properties": [
                {"name": "opsybots:scope", "value": scope},
                {
                    "name": "opsybots:scope-note",
                    "value": {
                        "exact": "Every component listed ships in the artifact.",
                        "superset": (
                            "The production dependency closure, with each build tool whose own code is compiled into the artifact and "
                            "that tool's dependencies: a superset of what ships, because the bundlers inline only what is imported."
                        ),
                    }[scope],
                },
                *(extra_properties or []),
            ],
        },
        "components": sorted(components, key=lambda c: c["bom-ref"]),
        "dependencies": deps,
        "compositions": [{"aggregate": "complete", "dependencies": [root["bom-ref"], *sorted(refs)]}],
    }


# ---- agent ------------------------------------------------------------------------------------

def _wheel_tags(filename: str) -> set[str]:
    stem = filename.removesuffix(".whl")
    parts = stem.split("-")
    py, abi, plat = parts[-3], parts[-2], parts[-1]
    return {f"{a}-{b}-{c}" for a in py.split(".") for b in abi.split(".") for c in plat.split(".")}


def _licenses_from_dist(d: dict) -> list[dict] | None:
    if d.get("licenseExpression"):
        return [{"expression": d["licenseExpression"]}]
    short = d.get("license")
    if short and short in spdx_ids():
        return [license_entry(short)]
    # A short License: field that is not an id ("Dual License") must not shadow the classifiers.
    names = list(dict.fromkeys(c.split(" :: ")[-1] for c in d.get("licenseClassifiers", [])))
    if names:
        return [license_entry(n) for n in names]
    return [{"license": {"name": short}}] if short else None


def _pulled_in(dep: dict, lock: dict, seen: frozenset = frozenset()) -> list[str]:
    """The packages (PEP 503 names) one uv.lock dependency entry pulls in: the package itself and,
    for each extra it asks for, the packages that extra names in the target's optional-dependencies
    (followed through an extra that names further extras)."""
    key = pep503(dep["name"])
    names = [key]
    optional = lock.get(key, {}).get("optional-dependencies", {})
    for extra in dep.get("extra", []):
        if (key, extra) not in seen:
            for member in optional.get(extra, []):
                names.extend(_pulled_in(member, lock, seen | {(key, extra)}))
    return names


def agent_sbom(name: str, dist_info: dict, uv_lock: dict, version: str, released_at: str) -> dict:
    lock = {pep503(p["name"]): p for p in uv_lock["package"]}
    installed = {pep503(d["name"]): d for d in dist_info["distributions"]}

    def installed_edges(entries: list[dict], own: str | None = None) -> list[str]:
        keys = {k for dep in entries for k in _pulled_in(dep, lock) if k in installed and k != own}
        return [pypi_purl(installed[k]["name"], installed[k]["version"]) for k in sorted(keys)]

    components, edges = [], {}
    for key, d in sorted(installed.items()):
        ref = pypi_purl(d["name"], d["version"])
        comp = {"type": "library", "bom-ref": ref, "name": d["name"], "version": d["version"], "purl": ref}
        lic = _licenses_from_dist(d)
        if lic:
            comp["licenses"] = lic
        entry = lock.get(key)
        if entry is None or entry["version"] != d["version"]:
            raise ValueError(f"{d['name']}=={d['version']} is in the zip but not in uv.lock at that version")
        tags = set(d.get("wheelTags", []))
        wheels = entry.get("wheels", [])
        if wheels:
            wheel = next((w for w in wheels if _wheel_tags(w["url"].rsplit("/", 1)[-1]) & tags), None)
            if wheel is None:
                raise ValueError(
                    f"{d['name']}=={d['version']}: none of its {len(wheels)} wheels in uv.lock matches the installed "
                    f"tags {sorted(tags)}, so the zip's hash cannot be named"
                )
            artifact_hash = wheel.get("hash")
        else:
            artifact_hash = (entry.get("sdist") or {}).get("hash")
        if artifact_hash:
            alg, _, digest = artifact_hash.partition(":")
            comp["hashes"] = [{"alg": {"sha256": "SHA-256", "sha512": "SHA-512"}[alg], "content": digest}]
        components.append(comp)
        edges[ref] = installed_edges(entry.get("dependencies", []), own=key)
    root_deps = []
    for member in (pep503(name), "opsybots-agents"):
        root_deps.extend(installed_edges(lock.get(member, {}).get("dependencies", [])))
    return document("agent", name, version, released_at, components, edges, root_deps, "exact")


# ---- npm (jobs and web) -----------------------------------------------------------------------

def npm_declared_license(package_json: Path | None) -> str | None:
    """The licence a package.json declares, as written: `license`, or its `type` when it is an object.
    None when there is no such file or it declares none. The SBOMs and notices.py read it alike."""
    if package_json is None or not package_json.is_file():
        return None
    lic = json.loads(package_json.read_text()).get("license")
    if isinstance(lic, dict):
        lic = lic.get("type")
    return lic if isinstance(lic, str) and lic else None


def _npm_component(name: str, ver: str, lock: pnpm_lock.Lock, package_json: Path | None) -> dict:
    ref = npm_purl(name, ver)
    comp = {"type": "library", "bom-ref": ref, "name": name, "version": ver, "purl": ref}
    integrity = lock.integrity.get(f"{name}@{ver}")
    if integrity is None:
        raise ValueError(f"{name}@{ver} is in the artifact but not in pnpm-lock.yaml")
    alg, digest = integrity_hex(integrity)
    comp["hashes"] = [{"alg": alg, "content": digest}]
    lic = npm_declared_license(package_json)
    if lic:
        comp["licenses"] = npm_licenses(lic)
    return comp


def _npm_edges(pkgs, lock: pnpm_lock.Lock) -> dict[str, list[str]]:
    """Each (name, version) in `pkgs` -> the purls of its lock dependencies."""
    edges = {}
    for name, ver in pkgs:
        edges[npm_purl(name, ver)] = [
            npm_purl(*pnpm_lock.split_key(dep)) for dep in lock.dependencies_of(name, ver)
        ]
    return edges


def store_package(path: str) -> tuple[str, str, str] | None:
    """A bundled input under pnpm's store -> (name, version, package directory), else None."""
    m = PNPM_STORE.search(path)
    if not m:
        return None
    store_dir, name = m.group(1), m.group(2)
    prefix = name.replace("/", "+") + "@"
    if not store_dir.startswith(prefix):
        raise ValueError(f"cannot read a version from {path}")
    version = store_dir[len(prefix):].split("_", 1)[0]
    return name, version, path[: m.end() - 1]


JOBS_ASSETS_NOTE = (
    "assets/ holds the web build's static files (the files web-assets.zip holds), which the install copies "
    "to the dashboard's assets bucket. The packages compiled into them are listed in web.zip.cdx.json, "
    "the web build's production closure with the build tools compiled into it."
)


def jobs_packages(metafiles: list[dict]) -> tuple[dict[tuple[str, str], str], set[str]]:
    """What esbuild's metafiles say the jobs bundles hold: each bundled (name, version) with its store
    directory, relative to the directory esbuild ran in, and the purls the first-party inputs import
    directly. The jobs SBOM and notices.py both read the package set from here."""
    if not metafiles:
        raise ValueError("no esbuild metafiles were given, so there is nothing to read the bundled packages from")
    dirs: dict[tuple[str, str], str] = {}
    root_deps: set[str] = set()
    for meta in metafiles:
        if not isinstance(meta.get("inputs"), dict):
            raise ValueError("an esbuild metafile has no inputs")
        for path, info in meta["inputs"].items():
            hit = store_package(path)
            if hit:
                key = (hit[0], hit[1])
                # One version can sit in several peer-suffixed store directories; take the lowest so the
                # document does not depend on the order the inputs are listed in.
                if key not in dirs or hit[2] < dirs[key]:
                    dirs[key] = hit[2]
            elif "node_modules/" in path:
                raise ValueError(f"{path} is under node_modules but not under pnpm's store, so it maps to no package")
            else:
                for imp in info.get("imports", []):
                    target = store_package(imp.get("path", ""))
                    if target:
                        root_deps.add(npm_purl(target[0], target[1]))
    if not dirs:
        raise ValueError("the metafiles bundle no package from node_modules")
    return dirs, root_deps


def jobs_sbom(metafiles: list[dict], lock: pnpm_lock.Lock, dashboard: Path, version: str, released_at: str) -> dict:
    dirs, root_deps = jobs_packages(metafiles)
    pkgs = set(dirs)
    components = [_npm_component(n, v, lock, dashboard / dirs[(n, v)] / "package.json") for n, v in sorted(pkgs)]
    return document(
        "dashboard-jobs", "dashboard-jobs", version, released_at, components, _npm_edges(pkgs, lock), sorted(root_deps), "exact",
        extra_properties=[{"name": "opsybots:assets", "value": JOBS_ASSETS_NOTE}],
    )


def _package_name(key: str, info: dict) -> str:
    """The package a listed node installs: pnpm keys a node by the name it is depended on as, which for an
    npm alias ("string-width-cjs": "npm:string-width@^4") is the alias, and names the package in `from`,
    as the lock does."""
    return info.get("from") or key


def _walk_pnpm_list(deps: dict, pkgs: dict[tuple[str, str], str | None]) -> None:
    """Every node of the tree, deduped stubs included: pnpm marks a repeated node `deduped` and leaves
    it childless, and the full expansion is often a different node, so a node seen once proves nothing
    about what lies beneath it. A link: or file: dependency is not a registry package and is skipped."""
    for name, info in (deps or {}).items():
        ver = info.get("version", "")
        if ver.startswith(("link:", "file:")):
            continue
        key = (_package_name(name, info), ver)
        if not pkgs.get(key):
            pkgs[key] = info.get("path") or None
        _walk_pnpm_list(info.get("dependencies"), pkgs)


def _one_project(listing: list[dict], which: str) -> dict:
    if not listing:
        raise ValueError(f"{which} output has no project")
    if len(listing) != 1:
        raise ValueError(f"{which} output has {len(listing)} projects; the web SBOM reads exactly one, the dashboard")
    return listing[0]


def _tool_roots(pnpm_list_all: list[dict], tools: tuple[str, ...]) -> dict[str, dict]:
    """Each tool's node among the one project's own dependencies, dev ones included, in the whole listing.
    A tool the dashboard does not depend on is refused: removed or renamed, so the list is out of date."""
    importer = _one_project(pnpm_list_all, "whole pnpm list")
    top: dict[str, dict] = {}
    for section in ALL_IMPORTER_SECTIONS:
        top.update(importer.get(section) or {})
    missing = [tool for tool in tools if tool not in top]
    if missing:
        raise ValueError(
            f"the dashboard does not depend on {', '.join(missing)}, which sbom.py's BUNDLED_BUILD_TOOLS names as compiled "
            "into its zips: if it was removed or renamed, update that list"
        )
    return {tool: top[tool] for tool in tools}


def build_tool_packages(pnpm_list_all: list[dict], tools: tuple[str, ...] = BUNDLED_BUILD_TOOLS) -> dict[tuple[str, str], str | None]:
    """Each build tool with its installed dependency subtree, from the unfiltered
    `pnpm list --depth Infinity --json` of the one project (pnpm's name filter lists the paths that lead
    to a package, never what lies beneath it): each (name, version) with the directory pnpm names for it.
    pnpm expands a repeated node once, wherever it meets it first (often under another dev dependency),
    and leaves the others childless stubs, so a node's children are every child any occurrence of its
    name and version lists anywhere in the listing (a superset when a peer variant lists others)."""
    roots = _tool_roots(pnpm_list_all, tools)
    children: dict[tuple[str, str], list[tuple[str, dict]]] = {}

    def index(deps: dict | None) -> None:
        for name, info in (deps or {}).items():
            kids = info.get("dependencies") or {}
            children.setdefault((_package_name(name, info), info.get("version", "")), []).extend(kids.items())
            index(kids)

    importer = pnpm_list_all[0]
    for section in ALL_IMPORTER_SECTIONS:
        index(importer.get(section))
    found: dict[tuple[str, str], str | None] = {}
    stack = list(roots.items())
    while stack:
        name, info = stack.pop()
        ver = info.get("version", "")
        if ver.startswith(("link:", "file:")):
            continue
        key = (_package_name(name, info), ver)
        seen = key in found
        if not found.get(key):
            found[key] = info.get("path") or None
        if not seen:
            stack.extend(children.get(key, []))
    return found


def web_packages(pnpm_list: list[dict], *, pnpm_list_all: list[dict], tools: tuple[str, ...] = BUNDLED_BUILD_TOOLS) -> dict[tuple[str, str], str | None]:
    """The web set: pnpm's production closure, from `pnpm list --prod --depth Infinity --json` of the one
    project, and each build tool in `tools` with its installed dependency subtree, from the unfiltered
    whole listing (build_tool_packages): each (name, version) with the directory pnpm names for it (None
    when it names none). The web SBOM and notices.py both read the package set from here."""
    importer = _one_project(pnpm_list, "pnpm list")
    pkgs: dict[tuple[str, str], str | None] = {}
    for section in IMPORTER_SECTIONS:
        _walk_pnpm_list(importer.get(section), pkgs)
    if not pkgs:
        raise ValueError("pnpm list reports no production dependencies")
    for key, path in build_tool_packages(pnpm_list_all, tools).items():
        if not pkgs.get(key):
            pkgs[key] = path
    return pkgs


def web_sbom(
    pnpm_list: list[dict], lock: pnpm_lock.Lock, version: str, released_at: str, *,
    pnpm_list_all: list[dict], tools: tuple[str, ...] = BUNDLED_BUILD_TOOLS,
) -> dict:
    pkgs = web_packages(pnpm_list, pnpm_list_all=pnpm_list_all, tools=tools)
    importer = pnpm_list[0]
    components = [
        _npm_component(n, v, lock, Path(pkgs[(n, v)]) / "package.json" if pkgs[(n, v)] else None) for n, v in sorted(pkgs)
    ]
    # The root depends on its production dependencies and on each build tool compiled into it.
    roots = [(_package_name(n, i), i["version"]) for section in IMPORTER_SECTIONS for n, i in (importer.get(section) or {}).items()]
    roots += [(_package_name(n, i), i["version"]) for n, i in _tool_roots(pnpm_list_all, tools).items()]
    root_deps = [npm_purl(n, v) for n, v in roots if (n, v) in pkgs]
    return document("dashboard-web", "dashboard-web", version, released_at, components, _npm_edges(pkgs, lock), root_deps, "superset")


# ---- function -----------------------------------------------------------------------------------

def function_sbom(name: str, version: str, released_at: str) -> dict:
    runtime = {"type": "platform", "bom-ref": "runtime:aws-lambda/python3.12", "name": "python", "version": "3.12"}
    return document("function", f"function-{name}", version, released_at, [runtime], {}, [runtime["bom-ref"]], "exact")


def write(doc: dict, out: Path) -> None:
    out.write_text(json.dumps(doc, indent=2, sort_keys=False) + "\n")


def _released_at(text: str) -> str:
    try:
        # Round-trip, so 2026-1-8T1:2:3Z (which strptime accepts) is refused: the timestamp is an input
        # to a reproducible document and must be exactly what the release recorded.
        ok = datetime.strptime(text, RELEASED_AT_FORMAT).strftime(RELEASED_AT_FORMAT) == text
    except ValueError:
        ok = False
    if not ok:
        raise argparse.ArgumentTypeError(f"{text!r} is not a UTC timestamp like 2026-10-08T15:04:11Z")
    return text


def _version(text: str) -> str:
    if not versions.is_canonical(text):
        raise argparse.ArgumentTypeError(f"{text!r} is not a canonical version (vX.Y.Z, no suffix, no leading zeros)")
    return text


def load_metafiles(directory: Path) -> list[dict]:
    paths = sorted(directory.glob("*.json"))
    if not paths:
        raise ValueError(f"no *.json esbuild metafiles in {directory}")
    metas = []
    for path in paths:
        try:
            meta = json.loads(path.read_text())
        except json.JSONDecodeError as e:
            raise ValueError(f"{path} is not valid JSON, so it is no esbuild metafile: {e}") from e
        if not isinstance(meta, dict) or not isinstance(meta.get("inputs"), dict):
            raise ValueError(f"{path} is not an esbuild metafile (it has no inputs)")
        metas.append(meta)
    return metas


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Write a CycloneDX 1.6 SBOM for one release artifact.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    for cmd in ("agent", "jobs", "web", "function"):
        p = sub.add_parser(cmd)
        p.add_argument("--version", required=True, type=_version)
        p.add_argument("--released-at", required=True, type=_released_at)
        p.add_argument("--out", required=True, type=Path)
        if cmd in ("agent", "function"):
            p.add_argument("--name", required=True)
        if cmd == "agent":
            p.add_argument("--dist-info", required=True, type=Path)
            p.add_argument("--uv-lock", required=True, type=Path)
        if cmd in ("jobs", "web"):
            p.add_argument("--pnpm-lock", required=True, type=Path)
        if cmd == "jobs":
            p.add_argument("--metafiles", required=True, type=Path)
            p.add_argument("--dashboard", required=True, type=Path)
        if cmd == "web":
            p.add_argument("--pnpm-list", required=True, type=Path, help="pnpm list --prod --depth Infinity --json")
            p.add_argument(
                "--pnpm-list-all", required=True, type=Path,
                help="pnpm list --depth Infinity --json, unfiltered: each of BUNDLED_BUILD_TOOLS is read from it with its subtree",
            )
    a = ap.parse_args(argv)
    if a.cmd == "agent":
        doc = agent_sbom(a.name, json.loads(a.dist_info.read_text()), tomllib.loads(a.uv_lock.read_text()), a.version, a.released_at)
    elif a.cmd == "jobs":
        doc = jobs_sbom(load_metafiles(a.metafiles), pnpm_lock.load(a.pnpm_lock), a.dashboard, a.version, a.released_at)
    elif a.cmd == "web":
        doc = web_sbom(
            json.loads(a.pnpm_list.read_text()), pnpm_lock.load(a.pnpm_lock), a.version, a.released_at,
            pnpm_list_all=json.loads(a.pnpm_list_all.read_text()),
        )
    else:
        doc = function_sbom(a.name, a.version, a.released_at)
    write(doc, a.out)
    print(f"{a.out}: {len(doc['components'])} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
