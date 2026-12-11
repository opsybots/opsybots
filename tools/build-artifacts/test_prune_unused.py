# SPDX-License-Identifier: BUSL-1.1
"""Tests for the never-imported-dependency prune shared by both deploy tracks (#463)."""

from __future__ import annotations

import re
import tomllib
from pathlib import Path

import pytest

import prune_unused

REPO = Path(__file__).resolve().parents[2]


def _install(
    target,
    name,
    version="1.29.0",
    *,
    modules=("__init__.py",),
    packages=None,
    singles=(),
    scripts=(),
    script_root="bin",
    info_name=None,
):
    """Lay out a distribution the way an installer does, RECORD included.

    `packages` are its top-level package directories (default: one named after the
    distribution), `singles` its top-level single-file modules, `scripts` its console scripts.
    `script_root` is how RECORD spells the scripts directory: uv writes `bin`, while pip
    --target writes `../../bin`, because pip installs into a scratch home scheme and then moves
    the tree, so its RECORD paths are relative to a directory that no longer exists.
    """
    rows = []
    packages = (name,) if packages is None else packages
    for top in packages:
        for m in modules:
            (target / top / m).parent.mkdir(parents=True, exist_ok=True)
            (target / top / m).write_text("")
            rows.append(f"{top}/{m}")
    for single in singles:
        (target / single).write_text("")
        rows.append(single)
    for script in scripts:
        (target / "bin").mkdir(exist_ok=True)
        (target / "bin" / script).write_text("")
        rows.append(f"{script_root}/{script}")
    info = target / f"{info_name or name}-{version}.dist-info"
    info.mkdir()
    rows.append(f"{info.name}/RECORD")
    (info / "RECORD").write_text("".join(f"{r},sha256=x,1\n" for r in rows))
    return target / packages[0] if packages else None, info


def test_removes_the_package_tree(tmp_path):
    pkg, _ = _install(tmp_path, "mcp", modules=("__init__.py", "server/auth/handlers/token.py"))
    prune_unused.prune(tmp_path)
    assert not pkg.exists()


def test_removes_the_matching_dist_info(tmp_path):
    # Leaving it behind would keep `mcp` in the published <agent>.zip.deps.txt sidecar and in
    # `unzip -Z1 | grep dist-info`, so the artifact would advertise a dependency it no longer
    # carries. A published artifact describing its own dependency set is what makes a release
    # auditable after the fact, so it has to stay truthful.
    _, info = _install(tmp_path, "mcp")
    prune_unused.prune(tmp_path)
    assert not info.exists()


def test_leaves_every_other_package_alone(tmp_path):
    strands, strands_info = _install(tmp_path, "strands", version="1.50.2")
    _install(tmp_path, "mcp")
    prune_unused.prune(tmp_path)
    assert strands.exists() and strands_info.exists()


def test_does_not_match_on_a_name_prefix(tmp_path):
    # "mcpx" is a different distribution. A prefix match here would silently delete it.
    other, other_info = _install(tmp_path, "mcpx")
    prune_unused.prune(tmp_path)
    assert other.exists() and other_info.exists()


def test_is_a_no_op_when_the_package_was_never_installed(tmp_path):
    # drift-watcher declares no strands-agents, so its bundle has no mcp to remove.
    _install(tmp_path, "boto3", version="1.43.64")
    assert prune_unused.prune(tmp_path) == []


def test_reports_what_it_removed(tmp_path):
    _install(tmp_path, "mcp")
    assert prune_unused.prune(tmp_path) == ["mcp"]


def test_mcp_is_the_declared_target(tmp_path):
    # The prune list is the contract with check_agents' both-tracks guard.
    assert "mcp" in prune_unused.UNUSED_DISTRIBUTIONS


def test_removes_a_top_level_module_that_is_a_single_file(tmp_path):
    # cffi installs `_cffi_backend.cpython-312-x86_64-linux-gnu.so` beside its package. A
    # prune that only knew the package directory would leave the compiled backend shipping.
    _install(tmp_path, "cffi", "2.1.1", singles=("_cffi_backend.cpython-312-x86_64-linux-gnu.so",))
    prune_unused.prune(tmp_path)
    assert not (tmp_path / "_cffi_backend.cpython-312-x86_64-linux-gnu.so").exists()


def test_removes_a_single_file_modules_bytecode_and_keeps_the_others(tmp_path):
    # pip compiles a single-file module (`six.py`, `typing_extensions.py`) into the ONE
    # top-level __pycache__ every such module shares, and lists the .pyc in RECORD.
    _install(tmp_path, "gone", "1.0", packages=(), singles=("gone.py",))
    _install(tmp_path, "six", "1.17.0", packages=(), singles=("six.py",))
    cache = tmp_path / "__pycache__"
    cache.mkdir()
    for mod, dist in (("gone", "gone-1.0"), ("six", "six-1.17.0")):
        (cache / f"{mod}.cpython-312.pyc").write_text("")
        with (tmp_path / f"{dist}.dist-info" / "RECORD").open("a") as record:
            record.write(f"__pycache__/{mod}.cpython-312.pyc,,\n")
    prune_unused.prune(tmp_path, ("gone",))
    assert not (tmp_path / "gone.py").exists()
    assert not (cache / "gone.cpython-312.pyc").exists()
    assert (tmp_path / "six.py").exists() and (cache / "six.cpython-312.pyc").exists()


def test_removes_every_top_level_package_a_distribution_installs(tmp_path):
    # python-multipart installs two import names, and neither matches the distribution name.
    _install(
        tmp_path,
        "python-multipart",
        "0.0.32",
        packages=("multipart", "python_multipart"),
        info_name="python_multipart",
    )
    prune_unused.prune(tmp_path)
    assert not (tmp_path / "multipart").exists()
    assert not (tmp_path / "python_multipart").exists()


@pytest.mark.parametrize(
    ("listed", "on_disk"),
    [("python-multipart", "python_multipart"), ("pyjwt", "PyJWT")],
)
def test_matches_the_dist_info_by_normalized_name(tmp_path, listed, on_disk):
    # A wheel escapes `-` to `_` in its .dist-info name and may keep the project's casing.
    _, info = _install(tmp_path, on_disk, packages=(), info_name=on_disk)
    assert prune_unused.prune(tmp_path, (listed,)) == [listed]
    assert not info.exists()


def test_removes_the_console_script_and_keeps_the_others(tmp_path):
    # uv --target writes `bin/<script>`, and the zip builder ships the whole stage, so
    # `bin/mcp` shipped in every v0.36.0 zip after its package was gone.
    _install(tmp_path, "mcp", scripts=("mcp",))
    _install(tmp_path, "httpx", "0.28.1", scripts=("httpx",))
    prune_unused.prune(tmp_path)
    assert not (tmp_path / "bin" / "mcp").exists()
    assert (tmp_path / "bin" / "httpx").exists()


def test_removes_the_console_script_from_a_pip_target_layout(tmp_path):
    # The Dockerfiles use pip, whose RECORD names the script `../../bin/mcp` while the file sits
    # at <target>/bin/mcp. Taken literally, that path points outside the target.
    _install(tmp_path, "mcp", scripts=("mcp",), script_root="../../bin")
    prune_unused.prune(tmp_path)
    assert not (tmp_path / "bin" / "mcp").exists()


def test_removes_files_the_record_does_not_list_inside_a_directory_it_owns(tmp_path):
    # pip compiles bytecode after install. Removing only RECORD's files would leave
    # __pycache__ behind, and with it a package directory that still looks importable.
    pkg, _ = _install(tmp_path, "mcp")
    (pkg / "__pycache__").mkdir()
    (pkg / "__pycache__" / "__init__.cpython-312.pyc").write_text("")
    prune_unused.prune(tmp_path)
    assert not pkg.exists()


def test_refuses_to_delete_what_a_kept_distribution_also_installs(tmp_path):
    # A shared top-level directory (a namespace package) would take the kept distribution's
    # files down with it. Nothing is deleted when the prune cannot do it cleanly.
    pkg, info = _install(tmp_path, "mcp", packages=("shared_ns",), modules=("a.py",))
    _install(tmp_path, "keeper", "1.0", packages=("shared_ns",), modules=("b.py",))
    with pytest.raises(RuntimeError, match="shared_ns"):
        prune_unused.prune(tmp_path)
    assert pkg.exists() and info.exists()


def test_never_deletes_outside_the_target(tmp_path):
    target = tmp_path / "target"
    target.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("keep me")
    _, info = _install(target, "mcp")
    with (info / "RECORD").open("a") as record:
        record.write(f"{outside},sha256=x,1\n")
    prune_unused.prune(target)
    assert outside.exists()


def test_fails_loudly_when_a_distribution_has_no_record(tmp_path):
    # Without RECORD there is no way to know what the distribution installed, and guessing
    # from its name is how `bin/mcp` and `_cffi_backend` would be missed.
    pkg, info = _install(tmp_path, "mcp")
    (info / "RECORD").unlink()
    with pytest.raises(RuntimeError, match="RECORD"):
        prune_unused.prune(tmp_path)
    assert pkg.exists()


# The Lambda target, for evaluating the environment markers uv.lock puts on dependency edges.
_LAMBDA = {
    "implementation_name": "cpython",
    "platform_machine": "x86_64",
    "platform_python_implementation": "CPython",
    "python_full_version": "3.12.0",
    "python_version": "3.12",
    "sys_platform": "linux",
}


def _marker_holds(marker: str | None) -> bool:
    if not marker:
        return True
    m = re.fullmatch(r"(\w+) (==|!=|<|<=|>|>=) '([^']*)'", marker)
    assert m and m.group(1) in _LAMBDA, (
        f"uv.lock has a dependency marker this test cannot evaluate: {marker!r}. Extend "
        "_marker_holds rather than skipping the edge, or the closure below is wrong."
    )
    key, op, want = m.groups()
    have = _LAMBDA[key]
    if op in ("==", "!="):
        return (have == want) == (op == "==")
    a, b = (tuple(int(x) for x in v.split(".")) for v in (have, want))
    return {"<": a < b, "<=": a <= b, ">": a > b, ">=": a >= b}[op]


def _installed_for(packages: dict, member: str, without: frozenset = frozenset()) -> set[str]:
    """Distributions a workspace member installs on Lambda, never passing through `without`.

    Follows runtime dependencies only (the export runs with --no-dev), and follows an extra
    only where an edge asks for it, so mcp's `pyjwt[crypto]` is what brings in cryptography.
    """
    seen: set[tuple[str, str | None]] = set()
    todo: list[tuple[str, str | None]] = [(member, None)]
    while todo:
        node = todo.pop()
        if node in seen or node[0] in without:
            continue
        seen.add(node)
        name, extra = node
        pkg = packages[name]
        deps = (
            pkg.get("dependencies", [])
            if extra is None
            else pkg.get("optional-dependencies", {}).get(extra, [])
        )
        for dep in deps:
            if _marker_holds(dep.get("marker")):
                todo.append((dep["name"], None))
                todo.extend((dep["name"], e) for e in dep.get("extra", []))
    return {name for name, _ in seen}


def test_prunes_exactly_what_only_mcp_needs():
    # The prune list is derived, not chosen: mcp, plus every distribution whose every dependent
    # path from an agent runs through mcp. Both halves of that fail here when a lock change
    # moves the line, which is what makes the prune safe to leave alone between reviews.
    lock = tomllib.loads((REPO / "uv.lock").read_text())
    packages = {p["name"]: p for p in lock["package"]}
    pruned = set(prune_unused.UNUSED_DISTRIBUTIONS)
    only_mcp: set[str] = set()
    for member in lock["manifest"]["members"]:
        installed = _installed_for(packages, member)
        without_mcp = _installed_for(packages, member, frozenset({"mcp"}))
        # SAFETY: every agent zip gets the same prune, so a distribution some agent reaches
        # without mcp (a strands-agents release that starts requiring starlette directly, say)
        # would be deleted out from under it.
        assert not pruned & without_mcp, (
            f"{member} needs {sorted(pruned & without_mcp)} on a path that does not run "
            "through mcp. Remove them from UNUSED_DISTRIBUTIONS before this lock ships."
        )
        if "mcp" in installed:
            only_mcp |= installed - without_mcp
    # COMPLETENESS: a new mcp-only dependency ships dead until someone proves nothing else
    # imports it and lists it.
    assert pruned == only_mcp, (
        f"uv.lock says only mcp needs {sorted(only_mcp)}, the prune list says {sorted(pruned)}. "
        "Before adding a distribution, grep a built zip for any importer of its modules and "
        "confirm a Strands review never loads it (see the module docstring)."
    )
