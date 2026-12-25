# SPDX-License-Identifier: Apache-2.0
"""The asset rules."""

import json
import subprocess
import sys
from pathlib import Path

from assets import IMMUTABLE, REVALIDATE, asset_manifest, cache_control_for, check_assets, content_type_for, manifest_json


def test_lookups():
    assert content_type_for("_next/static/chunks/a.js") == "text/javascript; charset=utf-8"
    assert content_type_for("BUILD_ID") == "text/plain; charset=utf-8"
    assert content_type_for("brand/BUILD_ID") is None
    assert content_type_for("brand/x.exe") is None
    assert cache_control_for("_next/static/chunks/a.js") == IMMUTABLE
    assert cache_control_for("brand/logo.png") == REVALIDATE


def make_assets(root: Path) -> Path:
    (root / "_next" / "static" / "chunks").mkdir(parents=True)
    (root / "brand").mkdir()
    (root / "_next" / "static" / "chunks" / "a.js").write_text("js")
    (root / "brand" / "logo.png").write_bytes(b"png")
    (root / "BUILD_ID").write_text("v0.36.0")
    (root / ".gitkeep").write_text("")
    return root


def test_a_real_shaped_asset_tree_passes_and_is_described(tmp_path):
    assets = make_assets(tmp_path / "assets")
    assert check_assets(assets) == []
    manifest = asset_manifest(assets)
    assert [a["path"] for a in manifest] == [".gitkeep", "BUILD_ID", "_next/static/chunks/a.js", "brand/logo.png"]
    assert manifest[2]["cacheControl"] == IMMUTABLE
    assert all(len(a["sha256"]) == 64 for a in manifest)
    json.dumps(manifest)


def test_a_new_top_level_file_an_unknown_type_and_a_link_fail(tmp_path):
    assets = make_assets(tmp_path / "assets")
    (assets / "robots.txt").write_text("x")
    (assets / "brand" / "tool.exe").write_bytes(b"x")
    (assets / "brand" / "link.png").symlink_to("logo.png")
    problems = check_assets(assets)
    assert any("assets/robots.txt has no route" in p for p in problems)
    assert any("brand/tool.exe: no Content-Type" in p for p in problems)
    assert any("brand/link.png is not a regular file" in p for p in problems)


def test_no_hashed_output_fails(tmp_path):
    assets = tmp_path / "assets"
    (assets / "brand").mkdir(parents=True)
    (assets / "brand" / "logo.png").write_bytes(b"png")
    assert "assets/_next/static holds no files" in check_assets(assets)


def test_manifest_is_sorted_by_path_string_not_by_path_parts(tmp_path):
    assets = tmp_path / "assets"
    (assets / "brand" / "a").mkdir(parents=True)
    (assets / "brand" / "a-b.png").write_bytes(b"x")
    (assets / "brand" / "a" / "b.png").write_bytes(b"y")
    assert [a["path"] for a in asset_manifest(assets)] == ["brand/a-b.png", "brand/a/b.png"]


def test_manifest_json_is_the_manifest_in_a_schema_envelope(tmp_path):
    assets = make_assets(tmp_path / "assets")
    raw = manifest_json(assets)
    assert raw.endswith(b"\n")
    parsed = json.loads(raw)
    assert parsed == {"schema": 1, "assets": asset_manifest(assets)}
    build_id = next(a for a in parsed["assets"] if a["path"] == "BUILD_ID")
    assert build_id["contentType"] == "text/plain; charset=utf-8"


def test_an_unrouted_directory_under_next_fails(tmp_path):
    assets = make_assets(tmp_path / "assets")
    (assets / "_next" / "other").mkdir()
    (assets / "_next" / "other" / "x.js").write_text("js")
    assert any("assets/_next/other has no route" in p for p in check_assets(assets))


def test_the_manifest_command_writes_manifest_json(tmp_path):
    root = tmp_path / "assets"
    (root / "_next" / "static").mkdir(parents=True)
    (root / "_next" / "static" / "a.js").write_text("1")
    out = tmp_path / "m.json"
    script = Path(__file__).resolve().parents[1] / "assets.py"
    subprocess.run([sys.executable, str(script), "manifest", str(root), str(out)], check=True)
    assert out.read_bytes() == manifest_json(root)
