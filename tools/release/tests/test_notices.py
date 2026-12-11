# SPDX-License-Identifier: BUSL-1.1
"""notices.py: the THIRD-PARTY-NOTICES every dashboard zip carries, built from the two package sets the
dashboard's SBOMs read, and the build-time check that every SBOM component has its header line. Every
tree here is a fixture under tmp_path: a public tree has no dashboard."""

import base64
import json
import zipfile
from pathlib import Path

import pytest

import notices
import pnpm_lock
import sbom

RELEASED_AT = "2026-10-08T15:04:11Z"
MIT = b"MIT License\n\nCopyright (c) Example Author\n"


def package(dashboard: Path, name: str, version: str, licence: object = "MIT", files: dict[str, bytes] | None = None) -> str:
    """A package under pnpm's store in `dashboard`, laid out as `pnpm install` lays it out. Returns its
    directory relative to `dashboard`, the form an esbuild metafile names its inputs in."""
    rel = f"node_modules/.pnpm/{name.replace('/', '+')}@{version}/node_modules/{name}"
    d = dashboard / rel
    d.mkdir(parents=True)
    meta = {"name": name, "version": version}
    if licence is not None:
        meta["license"] = licence
    (d / "package.json").write_text(json.dumps(meta))
    for fname, data in (files or {}).items():
        (d / fname).parent.mkdir(parents=True, exist_ok=True)
        (d / fname).write_bytes(data)
    return rel


def node(dashboard: Path, version: str, rel: str | None, children: dict | None = None) -> dict:
    out = {"version": version}
    if rel is not None:
        out["path"] = str(dashboard / rel)
    if children:
        out["dependencies"] = children
    return out


def listing(dependencies: dict) -> list[dict]:
    """`pnpm list --prod --depth Infinity --json` of one project with these dependencies."""
    return [{"name": "example-dashboard", "version": "0.1.0", "path": "/build/example", "dependencies": dependencies}]


# For a tree with no build tools: a whole listing (`pnpm list --depth Infinity --json`) with no dev
# dependencies, and no build tool to read from it. The fleet below carries the real ones.
NO_TOOLS = {"pnpm_list_all": [{"name": "example-dashboard"}], "tools": ()}


def metafile(*rels: str) -> dict:
    """An esbuild metafile bundling one first-party input and a file of each package directory given."""
    inputs = {"scripts/lambda-jobs.ts": {"imports": [{"path": f"{rel}/index.js"} for rel in rels]}}
    for rel in rels:
        inputs[f"{rel}/index.js"] = {"imports": []}
    return {"inputs": inputs}


def text(dashboard: Path, deps: dict, metas: list[dict] | None = None) -> str:
    """The notices for these listed dependencies. Unless `metas` is given, the jobs bundles hold every
    top-level dependency that has a directory (the jobs reader, like the jobs SBOM, refuses metafiles
    that bundle no package)."""
    if metas is None:
        metas = [metafile(*(Path(n["path"]).relative_to(dashboard).as_posix() for n in deps.values() if "path" in n))]
    return notices.build(listing(deps), metas, dashboard, **NO_TOOLS).decode()


def block(out: str, ident: str) -> str:
    """One package's entry, from its header line up to the next separator, ending in one newline."""
    start = out.index(f"{notices.SEPARATOR}\n{ident} (")
    end = out.find(notices.SEPARATOR, start + len(notices.SEPARATOR))
    return out[start + len(notices.SEPARATOR) + 1 : end if end != -1 else len(out)].rstrip("\n") + "\n"


# ---- what each entry holds ----


def test_each_package_gets_its_header_line_and_its_license_text(tmp_path):
    a = package(tmp_path, "left-pad", "1.3.0", "WTFPL", {"LICENSE": b"left-pad's terms\n"})
    out = text(tmp_path, {"left-pad": node(tmp_path, "1.3.0", a)})
    assert block(out, "left-pad@1.3.0") == "left-pad@1.3.0 (WTFPL)\n\n--- LICENSE ---\nleft-pad's terms\n"


def test_a_package_with_a_license_md_and_a_notice_gets_both_texts_sorted_by_file_name(tmp_path):
    a = package(tmp_path, "pkg", "1.0.0", "Apache-2.0", {"NOTICE": b"the notice\n", "LICENSE.md": b"the licence\n", "README.md": b"not a licence\n"})
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert entry == "pkg@1.0.0 (Apache-2.0)\n\n--- LICENSE.md ---\nthe licence\n\n--- NOTICE ---\nthe notice\n"


def test_every_license_licence_copying_and_notice_name_counts_in_any_letter_case(tmp_path):
    files = {"licence.txt": b"1\n", "Copying": b"2\n", "notice.md": b"3\n", "License-MIT.txt": b"4\n", "CHANGELOG.md": b"no\n"}
    a = package(tmp_path, "pkg", "1.0.0", "MIT", files)
    (tmp_path / a / "LICENSES").mkdir()  # a directory is not a file, whatever its name
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert [l for l in entry.splitlines() if l.startswith("--- ")] == [
        "--- Copying ---", "--- License-MIT.txt ---", "--- licence.txt ---", "--- notice.md ---",
    ]


def test_every_license_and_notice_file_the_package_ships_is_included_labelled_by_its_path(tmp_path):
    """next, for one, ships the licences of the code compiled into it under dist/compiled/<pkg>/."""
    files = {
        "LICENSE": b"root\n",
        "dist/compiled/zeta/LICENSE": b"zeta\n",
        "dist/compiled/alpha/NOTICE.md": b"alpha notice\n",
        "dist/compiled/alpha/index.js": b"code\n",
        "lib/deep/er/COPYING.txt": b"deep\n",
    }
    a = package(tmp_path, "next", "16.4.0", "MIT", files)
    entry = block(text(tmp_path, {"next": node(tmp_path, "16.4.0", a)}), "next@16.4.0")
    assert entry == (
        "next@16.4.0 (MIT)\n\n--- LICENSE ---\nroot\n\n--- dist/compiled/alpha/NOTICE.md ---\nalpha notice\n\n"
        "--- dist/compiled/zeta/LICENSE ---\nzeta\n\n--- lib/deep/er/COPYING.txt ---\ndeep\n"
    )


def test_a_nested_node_modules_directory_and_a_linked_directory_are_not_read(tmp_path):
    """A nested node_modules holds other packages, each with its own entry; a link is not followed."""
    files = {"LICENSE": b"own\n", "node_modules/dep/LICENSE": b"dep's\n", "x/node_modules/y/NOTICE": b"y's\n"}
    a = package(tmp_path, "pkg", "1.0.0", "MIT", files)
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "LICENSE").write_bytes(b"outside\n")
    (tmp_path / a / "linked").symlink_to(tmp_path / "outside", target_is_directory=True)
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert entry == "pkg@1.0.0 (MIT)\n\n--- LICENSE ---\nown\n"


def test_a_nested_license_file_counts_as_the_packages_license_file(tmp_path):
    undeclared = package(tmp_path, "undeclared", "1.0.0", None, {"vendor/LICENSE": b"vendored\n"})
    declared = package(tmp_path, "declared", "1.0.0", "MIT", {"vendor/LICENSE": b"vendored\n"})
    out = text(tmp_path, {"undeclared": node(tmp_path, "1.0.0", undeclared), "declared": node(tmp_path, "1.0.0", declared)})
    assert block(out, "undeclared@1.0.0") == "undeclared@1.0.0 (no license declared)\n\n--- vendor/LICENSE ---\nvendored\n"
    assert block(out, "declared@1.0.0") == "declared@1.0.0 (MIT)\n\n--- vendor/LICENSE ---\nvendored\n"


@pytest.mark.parametrize(
    "name",
    ["LICENSE", "license", "Licence", "COPYING", "notice", "LICENSE-MIT", "LICENSE.md", "LICENSE.txt", "NOTICE.md",
     "LICENSE_APACHE", "copying.lesser", "LICENSE.MIT", "license.markdown"],
)
def test_a_license_licence_copying_or_notice_name_with_a_suffix_is_license_text(tmp_path, name):
    a = package(tmp_path, "pkg", "1.0.0", "MIT", {f"sub/{name}": b"the terms\n"})
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert entry == f"pkg@1.0.0 (MIT)\n\n--- sub/{name} ---\nthe terms\n"


@pytest.mark.parametrize(
    "name",
    ["license.js", "notice.ts", "LICENSE.mjs", "license.cjs", "license.mts", "license.cts", "License.jsx", "license.tsx",
     "license.json", "license.d.ts", "LICENSE.js.map", "licenses", "licensed.txt", "LICENSEE", "noticeboard.md",
     "copyingTool", "README.md", "my-license", "LICENSES"],
)
def test_a_source_file_or_another_name_is_not_license_text(tmp_path, name):
    """The rule is a whole name, not a prefix: a source file named license.js would otherwise be
    inlined as license text, a real risk once every directory of a package is read."""
    a = package(tmp_path, "pkg", "1.0.0", "MIT", {name: b"export const license = 1;\n", f"lib/{name}": b"export const license = 1;\n"})
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert entry == "pkg@1.0.0 (MIT)\n\n(no license file in the package)\n"


def test_a_declared_license_with_no_license_file_gets_its_header_and_says_so(tmp_path):
    a = package(tmp_path, "server-only", "0.0.1", "MIT")
    entry = block(text(tmp_path, {"server-only": node(tmp_path, "0.0.1", a)}), "server-only@0.0.1")
    assert entry == "server-only@0.0.1 (MIT)\n\n(no license file in the package)\n"


def test_a_license_file_with_no_declared_license_is_listed_with_its_text(tmp_path):
    a = package(tmp_path, "pkg", "1.0.0", None, {"LICENSE": MIT})
    entry = block(text(tmp_path, {"pkg": node(tmp_path, "1.0.0", a)}), "pkg@1.0.0")
    assert entry.startswith("pkg@1.0.0 (no license declared)\n\n--- LICENSE ---\nMIT License\n")


def test_the_declared_license_is_read_as_the_sbom_reads_it(tmp_path):
    a = package(tmp_path, "old-style", "1.0.0", {"type": "BSD-3-Clause"}, {"LICENSE": b"x\n"})
    b = package(tmp_path, "dual", "2.0.0", "(MIT OR Apache-2.0)", {"LICENSE": b"y\n"})
    out = text(tmp_path, {"old-style": node(tmp_path, "1.0.0", a), "dual": node(tmp_path, "2.0.0", b)})
    assert f"{notices.SEPARATOR}\nold-style@1.0.0 (BSD-3-Clause)\n" in out
    assert f"{notices.SEPARATOR}\ndual@2.0.0 ((MIT OR Apache-2.0))\n" in out


@pytest.mark.parametrize("licence", [None, "", {"url": "https://example.com"}, ["MIT"]])
def test_a_package_with_neither_a_license_file_nor_a_declared_license_refuses_the_build_naming_it(tmp_path, licence):
    good = package(tmp_path, "good", "1.0.0", "MIT", {"LICENSE": MIT})
    bad = package(tmp_path, "@scope/bad", "2.0.0", licence)
    worse = package(tmp_path, "worse", "3.0.0", None, {"README": b"no licence here\n"})
    deps = {"good": node(tmp_path, "1.0.0", good), "@scope/bad": node(tmp_path, "2.0.0", bad), "worse": node(tmp_path, "3.0.0", worse)}
    with pytest.raises(ValueError, match=r"neither a license file nor a declared license: @scope/bad@2\.0\.0, worse@3\.0\.0$"):
        text(tmp_path, deps)


def test_a_package_pnpm_lists_but_did_not_install_is_listed_as_not_installed(tmp_path):
    """pnpm's production closure names every platform's optional packages; only the build platform's
    are installed. The web SBOM lists the rest too, so the notices do, saying none of them ships."""
    bundled = package(tmp_path, "bundled", "1.0.0", "MIT", {"LICENSE": MIT})
    deps = {"sharp-other-platform": node(tmp_path, "0.35.5", "node_modules/.pnpm/sharp-other-platform@0.35.5/node_modules/sharp-other-platform")}
    entry = block(text(tmp_path, deps, [metafile(bundled)]), "sharp-other-platform@0.35.5")
    assert entry == "sharp-other-platform@0.35.5 (not installed)\n\n(not installed by this build, so in none of the dashboard's zips)\n"


def test_a_bundled_package_whose_directory_is_missing_is_refused_not_called_not_installed(tmp_path):
    """esbuild read the package's files moments before, so a missing directory means a wrong --dashboard
    or a broken tree, never a package the build did not install."""
    rel = "node_modules/.pnpm/gone@1.0.0/node_modules/gone"
    with pytest.raises(ValueError, match=r"the jobs bundles hold it but its directory is missing \(a wrong --dashboard\?\): gone@1\.0\.0$"):
        text(tmp_path, {"gone": node(tmp_path, "1.0.0", rel)}, [metafile(rel)])
    # pnpm's listing finds the package, but --dashboard points elsewhere: still refused.
    bundled = package(tmp_path, "bundled", "2.0.0", "MIT", {"LICENSE": MIT})
    with pytest.raises(ValueError, match=r"directory is missing \(a wrong --dashboard\?\): bundled@2\.0\.0$"):
        notices.build(listing({"bundled": node(tmp_path, "2.0.0", bundled)}), [metafile(bundled)], tmp_path / "elsewhere", **NO_TOOLS)


def test_a_package_pnpm_names_no_directory_for_is_refused(tmp_path):
    bundled = package(tmp_path, "bundled", "1.0.0", "MIT", {"LICENSE": MIT})
    with pytest.raises(ValueError, match=r"no directory to read: mystery@1\.0\.0$"):
        text(tmp_path, {"mystery": node(tmp_path, "1.0.0", None)}, [metafile(bundled)])


# ---- the package set: the union of what the two SBOMs read ----


def test_the_notices_cover_the_union_of_the_web_listing_and_the_jobs_metafiles(tmp_path):
    shared = package(tmp_path, "shared", "1.0.0", "MIT", {"LICENSE": MIT})
    web_only = package(tmp_path, "web-only", "1.0.0", "MIT", {"LICENSE": MIT})
    jobs_only = package(tmp_path, "jobs-only", "1.0.0", "ISC", {"LICENSE": b"isc\n"})
    out = text(tmp_path, {"shared": node(tmp_path, "1.0.0", shared), "web-only": node(tmp_path, "1.0.0", web_only)}, [metafile(shared, jobs_only)])
    assert notices.listed(out) == {"shared@1.0.0", "web-only@1.0.0", "jobs-only@1.0.0"}
    assert out.count(f"{notices.SEPARATOR}\nshared@1.0.0 (") == 1


def test_entries_are_sorted_by_name_then_version(tmp_path):
    rels = {key: package(tmp_path, *key, "MIT", {"LICENSE": MIT}) for key in [("zod", "3.0.0"), ("@aws-sdk/client-s3", "3.1.0"), ("pg-types", "3.0.0"), ("pg-types", "2.2.0")]}
    deps = {
        "zod": node(tmp_path, "3.0.0", rels[("zod", "3.0.0")]),
        "pg-types": node(tmp_path, "3.0.0", rels[("pg-types", "3.0.0")], {"pg-types": node(tmp_path, "2.2.0", rels[("pg-types", "2.2.0")])}),
        "@aws-sdk/client-s3": node(tmp_path, "3.1.0", rels[("@aws-sdk/client-s3", "3.1.0")]),
    }
    out = text(tmp_path, deps)
    headers = [l for l in out.splitlines() if l.endswith(" (MIT)")]
    assert headers == ["@aws-sdk/client-s3@3.1.0 (MIT)", "pg-types@2.2.0 (MIT)", "pg-types@3.0.0 (MIT)", "zod@3.0.0 (MIT)"]


# ---- the bytes depend on the packages only ----


def fleet(root: Path) -> tuple[list[dict], list[dict], list[dict]]:
    """A production listing, two metafiles and the whole listing over several packages, some with several
    license files. The whole listing's dev dependencies are sbom.BUNDLED_BUILD_TOOLS (OpenNext's adapter
    with path-to-regexp beneath it, and Tailwind) and vitest, which is no build tool."""
    a = package(root, "alpha", "1.0.0", "MIT", {
        "LICENSE": MIT, "NOTICE": b"alpha notice\n", "dist/compiled/b/LICENSE": b"b\n", "dist/compiled/a/LICENSE.md": b"a\n",
        "dist/z/notice.txt": b"z\n", "dist/compiled/a/node_modules/x/LICENSE": b"not alpha's\n",
    })
    b = package(root, "@scope/beta", "2.0.0", "Apache-2.0", {"LICENSE.txt": b"apache\n", "notice": b"beta notice\n", "COPYING": b"copying\n"})
    c = package(root, "gamma", "3.0.0", "ISC")
    d = package(root, "delta", "4.0.0", "MIT", {"LICENSE": MIT})
    deps = {"alpha": node(root, "1.0.0", a, {"gamma": node(root, "3.0.0", c)}), "@scope/beta": node(root, "2.0.0", b)}
    opennext = package(root, "@opennextjs/aws", "4.1.9", "MIT", {"LICENSE": b"opennext's terms\n"})
    regexp = package(root, "path-to-regexp", "6.3.0", "MIT", {"LICENSE": b"path-to-regexp's terms\n"})
    tailwind = package(root, "tailwindcss", "4.3.3", "MIT", {"LICENSE": b"tailwind's terms\n"})
    vitest = package(root, "vitest", "4.0.0", "MIT", {"LICENSE": MIT})
    everything = [{**listing(deps)[0], "devDependencies": {
        "@opennextjs/aws": node(root, "4.1.9", opennext, {"path-to-regexp": node(root, "6.3.0", regexp)}),
        "tailwindcss": node(root, "4.3.3", tailwind),
        "vitest": node(root, "4.0.0", vitest),
    }}]
    return listing(deps), [metafile(a, d), metafile(b)], everything


def built(root: Path) -> bytes:
    pnpm, metas, everything = fleet(root)
    return notices.build(pnpm, metas, root, pnpm_list_all=everything)


def test_each_bundled_build_tool_and_what_it_pulls_in_gets_an_entry_with_its_text(tmp_path):
    """OpenNext's adapter (path-to-regexp inlined with it) and Tailwind are dev dependencies whose own
    code the build compiles into the zips; vitest is a dev dependency too, and is not."""
    out = built(tmp_path).decode()
    assert {"@opennextjs/aws@4.1.9", "path-to-regexp@6.3.0", "tailwindcss@4.3.3"} <= notices.listed(out)
    assert "vitest@4.0.0" not in notices.listed(out)
    assert block(out, "path-to-regexp@6.3.0") == "path-to-regexp@6.3.0 (MIT)\n\n--- LICENSE ---\npath-to-regexp's terms\n"
    assert block(out, "tailwindcss@4.3.3") == "tailwindcss@4.3.3 (MIT)\n\n--- LICENSE ---\ntailwind's terms\n"


def test_two_runs_give_the_same_bytes(tmp_path):
    pnpm, metas, everything = fleet(tmp_path)
    assert notices.build(pnpm, metas, tmp_path, pnpm_list_all=everything) == notices.build(pnpm, metas, tmp_path, pnpm_list_all=everything)


def test_the_bytes_do_not_depend_on_directory_order_or_the_order_inputs_are_listed_in(tmp_path, monkeypatch):
    pnpm, metas, everything = fleet(tmp_path)
    want = notices.build(pnpm, metas, tmp_path, pnpm_list_all=everything)
    reversed_deps = dict(reversed(list(pnpm[0]["dependencies"].items())))
    reversed_metas = [{"inputs": dict(reversed(list(m["inputs"].items())))} for m in reversed(metas)]
    reversed_dev = [{**everything[0], "devDependencies": dict(reversed(list(everything[0]["devDependencies"].items())))}]
    real_iterdir = Path.iterdir
    monkeypatch.setattr(Path, "iterdir", lambda self: iter(sorted(real_iterdir(self), reverse=True)))
    assert notices.build(listing(reversed_deps), reversed_metas, tmp_path, pnpm_list_all=reversed_dev) == want


def test_the_bytes_hold_no_path_of_the_build_machine(tmp_path):
    out = built(tmp_path).decode()
    assert str(tmp_path) not in out and "node_modules" not in out


def test_the_bytes_do_not_depend_on_where_the_tree_sits(tmp_path):
    """Two checkouts of one commit (the release build and the private rebuild) give the same file."""
    first, second = tmp_path / "one", tmp_path / "elsewhere" / "two"
    assert built(first) == built(second)


def test_line_endings_and_a_byte_order_mark_are_normalized(tmp_path):
    a = package(tmp_path, "crlf", "1.0.0", "MIT", {"LICENSE": b"\xef\xbb\xbf\r\nline one\r\nline two\r\n\r\n"})
    b = package(tmp_path, "latin", "1.0.0", "MIT", {"LICENSE": "caf\u00e9\n".encode("latin-1")})
    out = text(tmp_path, {"crlf": node(tmp_path, "1.0.0", a), "latin": node(tmp_path, "1.0.0", b)})
    assert block(out, "crlf@1.0.0") == "crlf@1.0.0 (MIT)\n\n--- LICENSE ---\nline one\nline two\n"
    assert block(out, "latin@1.0.0") == "latin@1.0.0 (MIT)\n\n--- LICENSE ---\ncaf\u00e9\n"
    assert "\r" not in out


def test_the_file_opens_with_what_it_is_and_ends_with_one_newline(tmp_path):
    out = built(tmp_path).decode()
    assert out.startswith("THIRD-PARTY-NOTICES\n\n")
    assert out.endswith("\n") and not out.endswith("\n\n")


# ---- the check: every SBOM component has its header line in the notices its zip carries ----


def sbom_doc(*idents: str) -> dict:
    return {"components": [{"name": i.rsplit("@", 1)[0], "version": i.rsplit("@", 1)[1]} for i in idents]}


def build_out(out: Path, notice_text: str | None, web: dict, jobs: dict) -> None:
    out.mkdir(parents=True, exist_ok=True)
    for name in ("web.zip", "web-assets.zip", "jobs.zip"):
        with zipfile.ZipFile(out / name, "w") as zf:
            zf.writestr("LICENSE", b"terms\n")
            if notice_text is not None:
                zf.writestr(notices.NOTICES, notice_text.encode())
    (out / "web.zip.cdx.json").write_text(json.dumps(web))
    (out / "jobs.zip.cdx.json").write_text(json.dumps(jobs))


NOTICES_TEXT = (
    "THIRD-PARTY-NOTICES\n\n"
    f"{notices.SEPARATOR}\n@scope/a@1.0.0 (MIT)\n\n--- LICENSE ---\nterms\n\n"
    f"{notices.SEPARATOR}\nb@2.0.0 (not installed)\n\n(not installed by this build, so in none of the dashboard's zips)\n\n"
    f"{notices.SEPARATOR}\nc@3.0.0 (ISC)\n\n(no license file in the package)\n"
)


def test_listed_reads_every_header_line_and_nothing_else():
    assert notices.listed(NOTICES_TEXT) == {"@scope/a@1.0.0", "b@2.0.0", "c@3.0.0"}
    # A line shaped like a header but not after a separator is license text, not a header.
    assert notices.listed("THIRD-PARTY-NOTICES\n\nd@4.0.0 (MIT)\n") == set()


def test_the_check_passes_when_every_component_of_both_sboms_has_a_header_line(tmp_path):
    build_out(tmp_path, NOTICES_TEXT, sbom_doc("@scope/a@1.0.0", "b@2.0.0", "c@3.0.0"), sbom_doc("@scope/a@1.0.0"))
    assert notices.check(tmp_path) == []


def test_the_check_names_every_component_with_no_header_line_by_its_sbom(tmp_path):
    build_out(tmp_path, NOTICES_TEXT, sbom_doc("@scope/a@1.0.0", "z@9.0.0", "c@3.1.0"), sbom_doc("y@1.0.0"))
    assert notices.check(tmp_path) == [
        "web.zip.cdx.json: c@3.1.0 has no header line in web.zip's THIRD-PARTY-NOTICES",
        "web.zip.cdx.json: z@9.0.0 has no header line in web.zip's THIRD-PARTY-NOTICES",
        "jobs.zip.cdx.json: y@1.0.0 has no header line in jobs.zip's THIRD-PARTY-NOTICES",
    ]


def test_the_check_reads_each_sboms_own_zip(tmp_path):
    build_out(tmp_path, NOTICES_TEXT, sbom_doc("@scope/a@1.0.0"), sbom_doc("@scope/a@1.0.0"))
    with zipfile.ZipFile(tmp_path / "jobs.zip", "w") as zf:
        zf.writestr(notices.NOTICES, "THIRD-PARTY-NOTICES\n")
    assert notices.check(tmp_path) == ["jobs.zip.cdx.json: @scope/a@1.0.0 has no header line in jobs.zip's THIRD-PARTY-NOTICES"]


def test_the_check_refuses_a_zip_with_no_notices_and_a_missing_zip_or_sbom(tmp_path):
    build_out(tmp_path, None, sbom_doc("@scope/a@1.0.0"), sbom_doc("@scope/a@1.0.0"))
    assert notices.check(tmp_path) == [
        "web.zip: no THIRD-PARTY-NOTICES at its root to check web.zip.cdx.json against",
        "jobs.zip: no THIRD-PARTY-NOTICES at its root to check jobs.zip.cdx.json against",
    ]
    (tmp_path / "web.zip").unlink()
    (tmp_path / "jobs.zip.cdx.json").unlink()
    assert notices.check(tmp_path) == ["web.zip: missing, so web.zip.cdx.json cannot be checked", "jobs.zip.cdx.json: missing"]


# ---- end to end: sbom.py's documents and notices.py's file, from the same inputs, agree ----


def lock_for(keys: list[tuple[str, str]]) -> pnpm_lock.Lock:
    integrity = "sha512-" + base64.b64encode(bytes(64)).decode()
    lines = ["lockfileVersion: '9.0'", "", "packages:", ""]
    for name, version in keys:
        lines += [f"  '{name}@{version}':", f"    resolution: {{integrity: {integrity}}}", ""]
    lines += ["snapshots:", ""]
    lines += [f"  '{name}@{version}': {{}}" for name, version in keys]
    return pnpm_lock.parse("\n".join(lines) + "\n")


@pytest.mark.usefixtures("example_dashboard_license")  # the SBOM roots name the dashboard's licence, read from a file
def test_the_sboms_sbom_py_writes_and_the_notices_from_the_same_inputs_pass_the_check(tmp_path):
    dash = tmp_path / "dashboard"
    pnpm, metas, everything = fleet(dash)
    lock = lock_for([
        ("alpha", "1.0.0"), ("@scope/beta", "2.0.0"), ("gamma", "3.0.0"), ("delta", "4.0.0"),
        ("@opennextjs/aws", "4.1.9"), ("path-to-regexp", "6.3.0"), ("tailwindcss", "4.3.3"),
    ])
    out = tmp_path / "out"
    data = notices.build(pnpm, metas, dash, pnpm_list_all=everything).decode()
    web = sbom.web_sbom(pnpm, lock, "v1.0.0", RELEASED_AT, pnpm_list_all=everything)
    build_out(out, data, web, sbom.jobs_sbom(metas, lock, dash, "v1.0.0", RELEASED_AT))
    assert notices.check(out) == []
    # A notices file that lost one entry no longer passes: the two cannot drift apart.
    build_out(out, data.replace(f"{notices.SEPARATOR}\ngamma@3.0.0 (", "gamma@3.0.0 ("), web, {"components": []})
    assert notices.check(out) == ["web.zip.cdx.json: gamma@3.0.0 has no header line in web.zip's THIRD-PARTY-NOTICES"]
    # Nor does one written without the build tools the SBOM lists.
    build_out(out, notices.build(pnpm, metas, dash, **NO_TOOLS).decode(), web, {"components": []})
    assert notices.check(out) == [
        f"web.zip.cdx.json: {ident} has no header line in web.zip's THIRD-PARTY-NOTICES"
        for ident in ("@opennextjs/aws@4.1.9", "path-to-regexp@6.3.0", "tailwindcss@4.3.3")
    ]


# ---- the command line ----


def write_inputs(tmp_path: Path) -> tuple[Path, Path, Path, Path]:
    dash = tmp_path / "dashboard"
    pnpm, metas, everything = fleet(dash)
    (tmp_path / "pnpm-list.json").write_text(json.dumps(pnpm))
    (tmp_path / "pnpm-list-all.json").write_text(json.dumps(everything))
    (tmp_path / "meta").mkdir()
    for i, m in enumerate(metas):
        (tmp_path / "meta" / f"handler-{i}.json").write_text(json.dumps(m))
    return dash, tmp_path / "pnpm-list.json", tmp_path / "pnpm-list-all.json", tmp_path / "meta"


def write_argv(dash: Path, pnpm: Path, everything: Path, meta: Path, out: Path) -> list[str]:
    return ["write", "--pnpm-list", str(pnpm), "--pnpm-list-all", str(everything), "--metafiles", str(meta), "--dashboard", str(dash), "--out", str(out)]


def test_the_command_line_writes_the_file_the_library_builds(tmp_path, capsys):
    dash, pnpm, everything, meta = write_inputs(tmp_path)
    out = tmp_path / "THIRD-PARTY-NOTICES"
    rc = notices.main(write_argv(dash, pnpm, everything, meta, out))
    assert rc == 0
    assert out.read_bytes() == notices.build(
        json.loads(pnpm.read_text()), sbom.load_metafiles(meta), dash, pnpm_list_all=json.loads(everything.read_text())
    )
    assert capsys.readouterr().out == f"{out}: 7 packages, {out.stat().st_size} bytes\n"


def test_the_command_line_refuses_with_an_annotation_and_writes_nothing(tmp_path, capsys):
    dash, pnpm, everything, meta = write_inputs(tmp_path)
    package(dash, "unlicensed", "1.0.0", None)
    doc = json.loads(pnpm.read_text())
    doc[0]["dependencies"]["unlicensed"] = node(dash, "1.0.0", "node_modules/.pnpm/unlicensed@1.0.0/node_modules/unlicensed")
    pnpm.write_text(json.dumps(doc))
    out = tmp_path / "THIRD-PARTY-NOTICES"
    rc = notices.main(write_argv(dash, pnpm, everything, meta, out))
    assert rc == 1
    assert capsys.readouterr().out == "::error::notices: neither a license file nor a declared license: unlicensed@1.0.0\n"
    assert not out.exists()


def test_the_command_line_refuses_a_whole_listing_that_lacks_a_build_tool_and_writes_nothing(tmp_path, capsys):
    """The tool was removed or renamed, so sbom.BUNDLED_BUILD_TOOLS is out of date and the notices would
    lose what it compiles into the zips."""
    dash, pnpm, everything, meta = write_inputs(tmp_path)
    doc = json.loads(everything.read_text())
    del doc[0]["devDependencies"]["@opennextjs/aws"]
    everything.write_text(json.dumps(doc))
    out = tmp_path / "THIRD-PARTY-NOTICES"
    assert notices.main(write_argv(dash, pnpm, everything, meta, out)) == 1
    assert "::error::notices: the dashboard does not depend on @opennextjs/aws" in capsys.readouterr().out
    assert not out.exists()


def test_the_command_line_requires_the_whole_listing(tmp_path, capsys):
    dash, pnpm, everything, meta = write_inputs(tmp_path)
    out = tmp_path / "THIRD-PARTY-NOTICES"
    argv = write_argv(dash, pnpm, everything, meta, out)
    i = argv.index("--pnpm-list-all")
    with pytest.raises(SystemExit) as raised:
        notices.main(argv[:i] + argv[i + 2:])
    assert raised.value.code == 2
    assert "--pnpm-list-all" in capsys.readouterr().err
    assert not out.exists()


def test_the_command_line_check_exits_by_what_it_found(tmp_path, capsys):
    build_out(tmp_path, NOTICES_TEXT, sbom_doc("@scope/a@1.0.0"), sbom_doc("@scope/a@1.0.0"))
    assert notices.main(["check", str(tmp_path)]) == 0
    assert capsys.readouterr().out == "web.zip and jobs.zip: every SBOM component has its THIRD-PARTY-NOTICES entry\n"
    build_out(tmp_path, NOTICES_TEXT, sbom_doc("z@9.0.0"), sbom_doc("@scope/a@1.0.0"))
    assert notices.main(["check", str(tmp_path)]) == 1
    assert capsys.readouterr().out == "::error::notices: web.zip.cdx.json: z@9.0.0 has no header line in web.zip's THIRD-PARTY-NOTICES\n"
