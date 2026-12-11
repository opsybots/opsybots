# SPDX-License-Identifier: BUSL-1.1
"""pack_web.py against a small fake OpenNext output in pnpm's link shape. Real node runs the load
check, so these need Node on PATH (the build image and CI have it). Off CI a missing node skips them;
under CI it fails them, and the test that CI has node."""

import json
import os
import shutil
import zipfile
from pathlib import Path

import pytest

import license as license_terms
import pack_web
from zipwriter import is_link

pytestmark = pytest.mark.skipif(
    shutil.which("node") is None and not os.environ.get("CI"), reason="needs node for the load check (never skipped under CI)"
)

GOOD = 'import pg from "pg";\nexport const handler = async () => ({ statusCode: 200, pg: typeof pg.Pool });\n'
BANNER = "globalThis.openNextDebug = false;globalThis.openNextVersion = \"4.1.5\";\n"


DASHBOARD_LICENSE = b"OpsyBots Dashboard License\n\nthe dashboard's own terms\n"
NOTICES = b"THIRD-PARTY-NOTICES\n\nthe bundled packages' terms\n"


@pytest.fixture(autouse=True)
def dashboard_license(tmp_path_factory, monkeypatch):
    """pack_customer reads the dashboard's own LICENSE (license.DASHBOARD_LICENSE_PATH). A public tree has
    no dashboard, so every test packs against a fixture file with these bytes, never the real one."""
    path = tmp_path_factory.mktemp("dashboard-license") / "LICENSE"
    path.write_bytes(DASHBOARD_LICENSE)
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", path)
    return path


def make_build(root: Path, handler: str = GOOD, banner: str = BANNER) -> Path:
    fn = root / "server-functions" / "default"
    nm = fn / "node_modules"
    pg_store = nm / ".pnpm" / "pg@8.23.0" / "node_modules"
    types_store = nm / ".pnpm" / "pg-types@2.2.0" / "node_modules"
    (pg_store / "pg").mkdir(parents=True)
    (types_store / "pg-types").mkdir(parents=True)
    (types_store / "pg-types" / "index.js").write_text("module.exports = { parse: (v) => v };\n")
    (pg_store / "pg" / "index.js").write_text('const types = require("pg-types"); module.exports = { Pool: function Pool() {}, types };\n')
    os.symlink("../../pg-types@2.2.0/node_modules/pg-types", pg_store / "pg-types")
    os.symlink(".pnpm/pg@8.23.0/node_modules/pg", nm / "pg")
    (fn / "index.mjs").write_text(banner + handler)
    assets = root / "assets"
    (assets / "_next" / "static" / "chunks").mkdir(parents=True)
    (assets / "brand").mkdir()
    (assets / "_next" / "static" / "chunks" / "a.js").write_text("js")
    (assets / "brand" / "logo.png").write_bytes(b"png")
    (assets / "BUILD_ID").write_text("v0.36.0")
    return root


def test_ci_has_node_so_the_load_checks_run_there():
    if os.environ.get("CI"):
        assert shutil.which("node"), "CI runs the web load check: node must be on PATH"


def test_the_load_check_reads_its_verdict_from_stdout_alone(tmp_path):
    """A bundle that writes to stderr while it is imported (a deprecation warning, say) still loads:
    the verdict is the last line on stdout, never the last line of everything printed."""
    root = make_build(tmp_path / "on", handler='console.error("a warning at import");\n' + GOOD)
    links, loaded = pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")
    assert loaded == "handler function"


def test_a_load_check_with_no_verdict_prints_what_the_import_printed(tmp_path, capsys):
    root = make_build(tmp_path / "on", handler='console.log("starting up");\nconsole.error("a warning");\nprocess.exit(0);\nexport const handler = async () => 1;\n')
    with pytest.raises(pack_web.PackError, match="did not report a handler function"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")
    printed = capsys.readouterr().out
    assert "starting up" in printed and "a warning" in printed


def test_a_real_shaped_bundle_packs_keeps_its_links_and_loads(tmp_path):
    root = make_build(tmp_path / "on")
    links, loaded = pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")
    assert links == 2
    assert loaded == "handler function"
    with zipfile.ZipFile(tmp_path / "server.zip") as zf:
        assert is_link(zf.getinfo("node_modules/pg"))
        assert "index.mjs" in zf.namelist()


def test_an_unresolvable_dependency_fails_with_nodes_own_error(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    nm = root / "server-functions" / "default" / "node_modules"
    os.unlink(nm / "pg")
    shutil.copytree(nm / ".pnpm" / "pg@8.23.0" / "node_modules" / "pg", nm / "pg")
    with pytest.raises(pack_web.PackError, match=r"^server\.zip does not load: Error: Cannot find module 'pg-types'"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")


def test_an_absolute_link_stops_the_pack_before_any_zip(tmp_path):
    root = make_build(tmp_path / "on")
    nm = root / "server-functions" / "default" / "node_modules"
    os.unlink(nm / "pg")
    os.symlink(str(nm / ".pnpm" / "pg@8.23.0" / "node_modules" / "pg"), nm / "pg")
    with pytest.raises(pack_web.PackError, match="which points at nothing on Lambda"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")
    assert not (tmp_path / "server.zip").exists()


def test_no_handler_function_fails(tmp_path):
    root = make_build(tmp_path / "on", handler="export const handler = 1;\n")
    with pytest.raises(pack_web.PackError, match="index.mjs exports no handler function"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")


def test_the_customer_pack_writes_both_zips_and_the_asset_manifest(tmp_path):
    root = make_build(tmp_path / "on")
    got = pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    assert got["loads"] == "handler function"
    with zipfile.ZipFile(tmp_path / "out" / "web.zip") as zf:
        manifest = json.loads(zf.read("opsybots-assets.json"))
    assert [a["path"] for a in manifest["assets"]] == ["BUILD_ID", "_next/static/chunks/a.js", "brand/logo.png"]
    with zipfile.ZipFile(tmp_path / "out" / "web-assets.zip") as zf:
        assert sorted(zf.namelist()) == ["BUILD_ID", "LICENSE", "THIRD-PARTY-NOTICES", "_next/static/chunks/a.js", "brand/logo.png"]


def test_the_customer_pack_refuses_a_debug_build(tmp_path):
    root = make_build(tmp_path / "on", banner="globalThis.openNextDebug = true;\n")
    with pytest.raises(pack_web.PackError, match="debug mode on"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_the_customer_pack_refuses_an_asset_with_no_route(tmp_path):
    root = make_build(tmp_path / "on")
    (root / "assets" / "robots.txt").write_text("x")
    with pytest.raises(pack_web.PackError, match="robots.txt has no route"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_the_cli_prints_an_annotation_on_failure(tmp_path, capsys):
    root = make_build(tmp_path / "on", handler="export const handler = 1;\n")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out")])
    assert rc == 1
    assert "::error::web artifact pack: web.zip does not load: index.mjs exports no handler function" in capsys.readouterr().out


def test_the_load_check_imports_from_the_zip_never_from_the_bundle(tmp_path, monkeypatch):
    """A zip that leaves pg-types' store directory out keeps every link (the count agrees) but cannot
    load, while the bundle on disk still loads: only a check that unpacks the zip catches it."""
    root = make_build(tmp_path / "on")
    real = pack_web.write_zip

    def dropping(src, out, extra=None):
        stats = real(src, out, extra)
        with zipfile.ZipFile(out) as zin:
            kept = [(i, zin.read(i)) for i in zin.infolist() if "pg-types@2.2.0" not in i.filename]
        with zipfile.ZipFile(out, "w") as zout:
            for info, data in kept:
                zout.writestr(info, data)
        return stats

    monkeypatch.setattr(pack_web, "write_zip", dropping)
    with pytest.raises(pack_web.PackError, match="Cannot find module 'pg-types'"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")


def test_a_link_the_zip_writer_refuses_is_a_pack_error_not_a_traceback(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    nm = root / "server-functions" / "default" / "node_modules"
    os.symlink("../../../outside", nm / "escape")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out")])
    assert rc == 1
    assert "::error::web artifact pack: web.zip cannot be written:" in capsys.readouterr().out


def test_a_bundle_with_no_build_banner_is_refused_as_such(tmp_path):
    root = make_build(tmp_path / "on", banner="")
    with pytest.raises(pack_web.PackError, match="no OpenNext build banner"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_an_inline_source_map_is_refused_even_with_debug_off(tmp_path):
    root = make_build(tmp_path / "on", banner="globalThis.openNextDebug = false;\n//# sourceMappingURL=data:application/json;base64,e30=\n")
    with pytest.raises(pack_web.PackError, match="inline source map"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_a_first_party_source_map_in_the_server_bundle_is_refused(tmp_path):
    root = make_build(tmp_path / "on")
    (root / "server-functions" / "default" / "app.js.map").write_text("{}")
    with pytest.raises(pack_web.PackError, match="web.zip: app.js.map is a source map"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_a_first_party_source_map_among_the_assets_is_refused(tmp_path):
    root = make_build(tmp_path / "on")
    (root / "assets" / "_next" / "static" / "chunks" / "a.js.map").write_text("{}")
    with pytest.raises(pack_web.PackError, match=r"web-assets.zip: _next/static/chunks/a.js.map is a source map"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_an_inline_source_map_in_an_asset_is_refused(tmp_path):
    root = make_build(tmp_path / "on")
    (root / "assets" / "_next" / "static" / "chunks" / "a.js").write_text("js\n//# sourceMappingURL=data:application/json;base64,e30=\n")
    with pytest.raises(pack_web.PackError, match="web-assets.zip: _next/static/chunks/a.js carries an inline source map"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


def test_a_map_in_node_modules_and_a_dangling_reference_still_pack(tmp_path):
    root = make_build(tmp_path / "on")
    bundle = root / "server-functions" / "default"
    pg = bundle / "node_modules" / ".pnpm" / "pg@8.23.0" / "node_modules" / "pg"
    (pg / "index.js.map").write_text("{}")
    (bundle / "chunk.js").write_text("export const a = 1;\n//# sourceMappingURL=chunk.js.map\n")
    got = pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    assert got["loads"] == "handler function"


def test_the_zip_must_keep_every_symlink_the_bundle_has(tmp_path, monkeypatch):
    root = make_build(tmp_path / "on")
    real = pack_web.write_zip

    def drop_links(src, out, extra=None):
        stats = real(src, out, extra)
        with zipfile.ZipFile(out) as zin:
            kept = [(i, zin.read(i)) for i in zin.infolist() if not is_link(i)]
        with zipfile.ZipFile(out, "w") as zout:
            for info, data in kept:
                zout.writestr(info, data)
        return stats

    monkeypatch.setattr(pack_web, "write_zip", drop_links)
    with pytest.raises(pack_web.PackError, match="holds 0 symlinks, the bundle has 2"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")


def test_a_module_that_exits_at_import_is_not_a_loaded_handler(tmp_path):
    root = make_build(tmp_path / "on", handler="process.exit(0);\nexport const handler = async () => 1;\n")
    with pytest.raises(pack_web.PackError, match="did not report a handler function"):
        pack_web.pack_server(root / "server-functions" / "default", tmp_path / "server.zip")


def test_a_customer_tree_without_an_index_is_a_pack_error(tmp_path):
    root = make_build(tmp_path / "on")
    os.unlink(root / "server-functions" / "default" / "index.mjs")
    with pytest.raises(pack_web.PackError, match="no .*index.mjs, the file the web function's handler"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)


ENV_NAMES = [".env", ".env.production", ".env.local", ".env.production.local", ".env.example", ".envrc"]


@pytest.mark.parametrize("name", ENV_NAMES)
def test_the_server_pack_refuses_an_env_file_at_the_top_of_the_bundle(tmp_path, name):
    root = make_build(tmp_path / "on")
    bundle = root / "server-functions" / "default"
    (bundle / name).write_text("SECRET=1\n")
    with pytest.raises(pack_web.PackError, match=rf"{name.replace('.', r'[.]')} is an environment file"):
        pack_web.pack_server(bundle, tmp_path / "server.zip")
    assert not (tmp_path / "server.zip").exists()


@pytest.mark.parametrize("name", [".env", ".env.production"])
def test_the_server_pack_finds_an_env_file_anywhere_under_the_bundle(tmp_path, name):
    root = make_build(tmp_path / "on")
    bundle = root / "server-functions" / "default"
    nested = bundle / ".next" / "standalone" / "tools" / "dashboard"
    nested.mkdir(parents=True)
    (nested / name).write_text("SECRET=1\n")
    with pytest.raises(pack_web.PackError, match=rf"^\.next/standalone/tools/dashboard/{name.replace('.', r'[.]')} is an environment file"):
        pack_web.pack_server(bundle, tmp_path / "server.zip")


@pytest.mark.parametrize("name", [".env", ".env.production"])
def test_the_customer_pack_refuses_an_env_file_too(tmp_path, name):
    root = make_build(tmp_path / "on")
    (root / "server-functions" / "default" / name).write_text("SECRET=1\n")
    with pytest.raises(pack_web.PackError, match="is an environment file"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    assert not (tmp_path / "out" / "web.zip").exists()


def test_the_cli_packs_the_customer_build_and_prints_one_summary_line(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out")])
    assert rc == 0
    assert capsys.readouterr().out.splitlines() == [
        "web.zip: 2 symlinks, loads: handler function; web-assets.zip: 4 files"
    ]
    assert (tmp_path / "out" / "web.zip").is_file() and (tmp_path / "out" / "web-assets.zip").is_file()


def test_the_cli_reports_an_env_file_as_an_annotation(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    (root / "server-functions" / "default" / ".env").write_text("SECRET=1\n")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out")])
    assert rc == 1
    assert "::error::web artifact pack: .env is an environment file" in capsys.readouterr().out


def test_a_symlink_named_like_an_env_file_is_refused_and_similar_names_are_not(tmp_path):
    root = make_build(tmp_path / "on")
    bundle = root / "server-functions" / "default"
    os.symlink("index.mjs", bundle / ".env.production")
    with pytest.raises(pack_web.PackError, match=r"[.]env[.]production is an environment file"):
        pack_web.pack_server(bundle, tmp_path / "server.zip")
    other = make_build(tmp_path / "other")
    for fine in ("env.js", "dotenv.js", "environment.json", "a.env"):
        (other / "server-functions" / "default" / fine).write_text("x")
    links, loaded = pack_web.pack_server(other / "server-functions" / "default", tmp_path / "ok.zip")
    assert loaded == "handler function"


def test_both_customer_zips_carry_the_dashboards_licence_not_the_repositorys(tmp_path):
    root = make_build(tmp_path / "on")
    pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    repository = (Path(pack_web.__file__).resolve().parents[2] / "LICENSE").read_bytes()
    assert repository != DASHBOARD_LICENSE
    for name in ("web.zip", "web-assets.zip"):
        with zipfile.ZipFile(tmp_path / "out" / name) as zf:
            assert zf.read("LICENSE") == DASHBOARD_LICENSE, name


def test_a_missing_dashboard_licence_stops_the_pack_and_writes_no_zip(tmp_path, dashboard_license):
    dashboard_license.unlink()
    root = make_build(tmp_path / "on")
    with pytest.raises(pack_web.PackError, match="the dashboard's LICENSE cannot be read"):
        pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    assert not (tmp_path / "out" / "web.zip").exists()


def test_the_cli_reports_a_missing_dashboard_licence_as_an_annotation(tmp_path, dashboard_license, capsys):
    dashboard_license.unlink()
    root = make_build(tmp_path / "on")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out")])
    assert rc == 1
    assert "::error::web artifact pack: the dashboard's LICENSE cannot be read" in capsys.readouterr().out


def test_both_customer_zips_carry_the_third_party_notices_they_are_given(tmp_path):
    root = make_build(tmp_path / "on")
    pack_web.pack_customer(root, tmp_path / "out", NOTICES)
    for name in ("web.zip", "web-assets.zip"):
        with zipfile.ZipFile(tmp_path / "out" / name) as zf:
            assert zf.read("THIRD-PARTY-NOTICES") == NOTICES, name


def test_a_pack_without_notices_writes_zips_without_them(tmp_path):
    """The pull-request pack check packs a build it has no notices for. A release cannot: license_check.py
    refuses a dashboard zip without THIRD-PARTY-NOTICES."""
    root = make_build(tmp_path / "on")
    pack_web.pack_customer(root, tmp_path / "out", None)
    for name in ("web.zip", "web-assets.zip"):
        with zipfile.ZipFile(tmp_path / "out" / name) as zf:
            assert "THIRD-PARTY-NOTICES" not in zf.namelist(), name


def test_the_cli_packs_the_notices_file_it_is_given(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    (tmp_path / "THIRD-PARTY-NOTICES").write_bytes(NOTICES)
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out"), "--notices", str(tmp_path / "THIRD-PARTY-NOTICES")])
    assert rc == 0
    assert capsys.readouterr().out.splitlines() == ["web.zip: 2 symlinks, loads: handler function; web-assets.zip: 5 files"]
    for name in ("web.zip", "web-assets.zip"):
        with zipfile.ZipFile(tmp_path / "out" / name) as zf:
            assert zf.read("THIRD-PARTY-NOTICES") == NOTICES, name


def test_the_cli_reports_a_notices_file_it_cannot_read_and_writes_no_zip(tmp_path, capsys):
    root = make_build(tmp_path / "on")
    rc = pack_web.main(["customer", "--open-next", str(root), "--out", str(tmp_path / "out"), "--notices", str(tmp_path / "absent")])
    assert rc == 1
    assert "::error::web artifact pack: the third-party notices cannot be read:" in capsys.readouterr().out
    assert not (tmp_path / "out" / "web.zip").exists()
