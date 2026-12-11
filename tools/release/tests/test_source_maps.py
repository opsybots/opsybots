# SPDX-License-Identifier: BUSL-1.1
"""source_maps.py: a first-party source map would carry the dashboard's original TypeScript into a
bundle that becomes publicly downloadable (G spec 12.3, decision A13). Every case builds a real zip."""

import zipfile
from pathlib import Path

import source_maps


def make_zip(tmp_path: Path, files: dict[str, bytes]) -> zipfile.ZipFile:
    path = tmp_path / "bundle.zip"
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return zipfile.ZipFile(path)


def test_a_clean_bundle_has_no_problem(tmp_path):
    zf = make_zip(tmp_path, {"index.mjs": b"export const handler = 1;\n", "style.css": b"a { color: red }\n", "logo.png": b"png"})
    assert source_maps.problems(zf, "web.zip") == []


def test_a_first_party_map_file_is_refused(tmp_path):
    zf = make_zip(tmp_path, {"index.mjs": b"x\n", "app.js.map": b"{}", ".next/server/chunks/page.js.map": b"{}"})
    assert source_maps.problems(zf, "web.zip") == [
        "web.zip: .next/server/chunks/page.js.map is a source map",
        "web.zip: app.js.map is a source map",
    ]


def test_a_map_inside_node_modules_is_allowed(tmp_path):
    zf = make_zip(
        tmp_path,
        {
            "node_modules/.pnpm/pkg@1.0.0/node_modules/pkg/index.js.map": b"{}",
            "node_modules/pkg/dist/index.js.map": b"{}",
            "index.mjs": b"x\n",
        },
    )
    assert source_maps.problems(zf, "web.zip") == []


def test_a_directory_named_like_a_map_is_not_a_map(tmp_path):
    zf = make_zip(tmp_path, {"app.js.map/": b"", "index.mjs": b"x\n"})
    assert source_maps.problems(zf, "web.zip") == []


def test_an_inline_map_comment_is_refused(tmp_path):
    comment = b"export const a = 1;\n//# sourceMappingURL=data:application/json;base64,e30=\n"
    zf = make_zip(tmp_path, {"chunk.js": comment, "server.mjs": comment, "legacy.cjs": comment})
    assert source_maps.problems(zf, "jobs.zip") == [
        "jobs.zip: chunk.js carries an inline source map",
        "jobs.zip: legacy.cjs carries an inline source map",
        "jobs.zip: server.mjs carries an inline source map",
    ]


def test_an_inline_map_comment_in_a_stylesheet_is_refused(tmp_path):
    zf = make_zip(tmp_path, {"assets/app.css": b"a { color: red }\n/*# sourceMappingURL=data:application/json;base64,e30= */\n"})
    assert source_maps.problems(zf, "web-assets.zip") == ["web-assets.zip: assets/app.css carries an inline source map"]


def test_the_older_at_form_and_indentation_are_inline_maps_too(tmp_path):
    zf = make_zip(tmp_path, {"a.js": b"x\n  //@ sourceMappingURL=data:application/json;base64,e30=\n", "b.css": b"x\n\t/*@sourceMappingURL=data:x */\n"})
    assert source_maps.problems(zf, "web.zip") == [
        "web.zip: a.js carries an inline source map",
        "web.zip: b.css carries an inline source map",
    ]


def test_an_inline_map_inside_node_modules_is_allowed(tmp_path):
    zf = make_zip(tmp_path, {"node_modules/pkg/index.js": b"x\n//# sourceMappingURL=data:application/json;base64,e30=\n"})
    assert source_maps.problems(zf, "web.zip") == []


def test_a_dangling_relative_map_reference_is_allowed(tmp_path):
    """Next's server chunks end with this comment while OpenNext copies none of the maps: it must pass,
    or every release build fails."""
    zf = make_zip(tmp_path, {".next/server/chunks/page.js": b"export const a = 1;\n//# sourceMappingURL=page.js.map\n"})
    assert source_maps.problems(zf, "web.zip") == []


def test_the_phrase_inside_code_is_not_a_comment(tmp_path):
    zf = make_zip(
        tmp_path,
        {
            "a.js": b'const s = "sourceMappingURL=data:";\n',
            "b.js": b'const t = "//# sourceMappingURL=data:application/json;base64,e30=";\n',
            "c.css": b'a::after { content: "/*# sourceMappingURL=data: */"; }\n',
        },
    )
    assert source_maps.problems(zf, "web.zip") == []


def test_other_file_types_are_not_scanned_for_inline_maps(tmp_path):
    zf = make_zip(tmp_path, {"notes.txt": b"//# sourceMappingURL=data:application/json;base64,e30=\n", "page.html": b"//# sourceMappingURL=data:x\n"})
    assert source_maps.problems(zf, "web.zip") == []


def test_the_extensions_are_matched_whatever_their_letter_case(tmp_path):
    """A `.MAP` file or an inline map in a `.JS` file is as much a source map as the lower-case forms:
    a case-sensitive match would let either through."""
    inline = b"export const a = 1;\n//# sourceMappingURL=data:application/json;base64,e30=\n"
    zf = make_zip(
        tmp_path,
        {
            "App.JS.MAP": b"{}",
            "chunk.JS": inline,
            "server.Mjs": inline,
            "legacy.CJS": inline,
            "style.CSS": b"a { color: red }\n/*# sourceMappingURL=data:application/json;base64,e30= */\n",
        },
    )
    assert source_maps.problems(zf, "web.zip") == [
        "web.zip: App.JS.MAP is a source map",
        "web.zip: chunk.JS carries an inline source map",
        "web.zip: legacy.CJS carries an inline source map",
        "web.zip: server.Mjs carries an inline source map",
        "web.zip: style.CSS carries an inline source map",
    ]
