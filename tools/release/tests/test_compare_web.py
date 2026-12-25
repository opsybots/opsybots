# SPDX-License-Identifier: Apache-2.0
import json
import warnings
import zipfile

import pytest

from compare_web import compare, load_rules

RULES = load_rules()


def preview_props(preview_id="aaa"):
    """The shape of .next/server/preview-props.json: the build's previewProps, three keys and no more."""
    return {
        "previewModeId": preview_id,
        "previewModeSigningKey": preview_id * 2,
        "previewModeEncryptionKey": preview_id * 3,
    }


def web_zip(path, preview_id="aaa", extra=None, index=b"export const handler = 1;\n"):
    manifest = {
        "version": 4,
        "routes": {},
        "preview": {"previewModeId": preview_id, "previewModeSigningKey": preview_id * 2, "previewModeEncryptionKey": preview_id * 3},
    }
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr("index.mjs", index)
        zf.writestr(".next/prerender-manifest.json", json.dumps(manifest))
        zf.writestr(".next/server/preview-props.json", json.dumps(preview_props(preview_id)))
        for name, data in (extra or {}).items():
            zf.writestr(name, data)
    return path


def test_a_difference_inside_the_named_fields_passes(tmp_path):
    a = web_zip(tmp_path / "a.zip", "aaa")
    b = web_zip(tmp_path / "b.zip", "bbb")
    assert compare(a, b, RULES) == []


def test_a_difference_outside_them_fails(tmp_path):
    a = web_zip(tmp_path / "a.zip", "aaa")
    b = web_zip(tmp_path / "b.zip", "bbb", index=b"export const handler = 2;\n")
    assert compare(a, b, RULES) == ["index.mjs: content differs"]


def test_an_added_or_missing_entry_fails(tmp_path):
    a = web_zip(tmp_path / "a.zip")
    b = web_zip(tmp_path / "b.zip", extra={"extra.js": b"1"})
    assert compare(a, b, RULES) == [f"extra.js: only in {b}"]


def test_a_named_field_that_has_gone_fails_loudly(tmp_path):
    with zipfile.ZipFile(tmp_path / "a.zip", "w") as zf:
        zf.writestr(".next/prerender-manifest.json", json.dumps({"preview": {}}))
        # the second copy is whole, so only the manifest's missing keys can raise
        zf.writestr(".next/server/preview-props.json", json.dumps(preview_props()))
    with pytest.raises(KeyError, match="out of date"):
        compare(tmp_path / "a.zip", tmp_path / "a.zip", RULES)


def test_every_named_field_has_a_reason():
    assert all(r["reason"] for r in RULES)
    assert {r["file"] for r in RULES} == {".next/prerender-manifest.json", ".next/server/preview-props.json"}


MANIFEST = ".next/prerender-manifest.json"
PROPS = ".next/server/preview-props.json"
REG = 0o100644 << 16


def zip_of(path, entries):
    """Write a zip from (name, data, external_attr) tuples, in order."""
    with zipfile.ZipFile(path, "w") as zf:
        for name, data, attr in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = attr
            zf.writestr(info, data)
    return path


def manifest_entry(preview_id="aaa", version=4):
    manifest = {
        "version": version,
        "routes": {},
        "preview": {
            "previewModeId": preview_id,
            "previewModeSigningKey": preview_id * 2,
            "previewModeEncryptionKey": preview_id * 3,
        },
    }
    return (MANIFEST, json.dumps(manifest).encode(), REG)


def props_entry(preview_id="aaa", **overrides):
    return (PROPS, json.dumps({**preview_props(preview_id), **overrides}).encode(), REG)


def build_entries(preview_id="aaa", version=4):
    """The two files Next 16.4 writes the same three random keys to."""
    return [manifest_entry(preview_id, version), props_entry(preview_id)]


def test_a_manifest_difference_outside_the_named_fields_fails(tmp_path):
    a = zip_of(tmp_path / "a.zip", build_entries("aaa", version=4))
    b = zip_of(tmp_path / "b.zip", build_entries("bbb", version=5))
    assert compare(a, b, RULES) == [f"{MANIFEST}: content differs"]


def test_the_mask_is_exactly_the_three_keys_in_each_of_the_two_files():
    assert [(r["file"], r["pointer"]) for r in RULES] == [
        (MANIFEST, "/preview/previewModeId"),
        (MANIFEST, "/preview/previewModeSigningKey"),
        (MANIFEST, "/preview/previewModeEncryptionKey"),
        (PROPS, "/previewModeId"),
        (PROPS, "/previewModeSigningKey"),
        (PROPS, "/previewModeEncryptionKey"),
    ]


def test_an_exec_bit_difference_fails(tmp_path):
    a = zip_of(tmp_path / "a.zip", [*build_entries(), ("bin/start", b"#!/bin/sh\n", 0o100644 << 16)])
    b = zip_of(tmp_path / "b.zip", [*build_entries(), ("bin/start", b"#!/bin/sh\n", 0o100755 << 16)])
    assert compare(a, b, RULES) == ["bin/start: mode 100644 != 100755"]


def test_a_link_against_a_file_with_the_same_bytes_fails(tmp_path):
    a = zip_of(tmp_path / "a.zip", [*build_entries(), ("lib/current", b"releases/1", 0o120777 << 16)])
    b = zip_of(tmp_path / "b.zip", [*build_entries(), ("lib/current", b"releases/1", 0o100644 << 16)])
    assert compare(a, b, RULES) == ["lib/current: mode 120777 != 100644"]


def test_an_entry_only_in_a_fails(tmp_path):
    a = zip_of(tmp_path / "a.zip", [*build_entries(), ("index.mjs", b"x", REG), ("extra.js", b"1", REG)])
    b = zip_of(tmp_path / "b.zip", [*build_entries(), ("index.mjs", b"x", REG)])
    assert compare(a, b, RULES) == [f"extra.js: only in {a}"]


@pytest.mark.parametrize("repeated_in", ["a", "b"])
def test_a_repeated_name_is_refused(tmp_path, repeated_in):
    doubled = [*build_entries(), ("index.mjs", b"x", REG), ("index.mjs", b"x", REG)]
    single = [*build_entries(), ("index.mjs", b"x", REG)]
    with warnings.catch_warnings():
        # zipfile warns "Duplicate name" while it writes the repeat; the test is about compare.
        warnings.simplefilter("ignore")
        a = zip_of(tmp_path / "a.zip", doubled if repeated_in == "a" else single)
        b = zip_of(tmp_path / "b.zip", doubled if repeated_in == "b" else single)
        with pytest.raises(ValueError, match="repeated"):
            compare(a, b, RULES)


def test_a_zip_without_the_named_manifest_fails_loudly(tmp_path):
    a = zip_of(tmp_path / "a.zip", [("index.mjs", b"x", REG)])
    with pytest.raises(KeyError, match="out of date"):
        compare(a, a, RULES)


@pytest.mark.parametrize("preview", ["a string", 5])
def test_a_preview_that_is_not_an_object_fails_loudly(tmp_path, preview):
    manifest = json.dumps({"version": 4, "preview": preview}).encode()
    a = zip_of(tmp_path / "a.zip", [(MANIFEST, manifest, REG), props_entry()])
    with pytest.raises(KeyError, match="out of date"):
        compare(a, a, RULES)


def test_key_order_counts(tmp_path):
    preview = {"previewModeId": "aaa", "previewModeSigningKey": "aaaaaa", "previewModeEncryptionKey": "aaaaaaaaa"}
    in_order = {"version": 4, "routes": {}, "preview": preview}
    reordered = {"routes": {}, "version": 4, "preview": preview}
    a = zip_of(tmp_path / "a.zip", [(MANIFEST, json.dumps(in_order).encode(), REG), props_entry()])
    b = zip_of(tmp_path / "b.zip", [(MANIFEST, json.dumps(reordered).encode(), REG), props_entry()])
    assert compare(a, b, RULES) == [f"{MANIFEST}: content differs"]


# Next 16.4 writes the build's preview keys a second time, to .next/server/preview-props.json, from the
# same random draw as prerender-manifest.json's /preview (build/index.js, writeManifest of
# PREVIEW_PROPS_MANIFEST). Without these rules the v0.40.0 reproduce check failed on that file.


def test_the_second_copy_of_the_preview_keys_may_differ(tmp_path):
    a = zip_of(tmp_path / "a.zip", build_entries("aaa"))
    b = zip_of(tmp_path / "b.zip", build_entries("bbb"))
    assert compare(a, b, RULES) == []


def test_the_second_copy_differing_alone_still_passes(tmp_path):
    a = zip_of(tmp_path / "a.zip", [manifest_entry("aaa"), props_entry("aaa")])
    b = zip_of(tmp_path / "b.zip", [manifest_entry("aaa"), props_entry("bbb")])
    assert compare(a, b, RULES) == []


@pytest.mark.parametrize("key", ["previewModeId", "previewModeSigningKey", "previewModeEncryptionKey"])
def test_each_of_the_three_keys_in_the_second_copy_is_blanked_on_its_own(tmp_path, key):
    a = zip_of(tmp_path / "a.zip", [manifest_entry(), props_entry()])
    b = zip_of(tmp_path / "b.zip", [manifest_entry(), props_entry(**{key: "changed"})])
    assert compare(a, b, RULES) == []


@pytest.mark.parametrize(
    "b_props",
    [
        {"previewModeId": "aaa", "previewModeSigningKey": "aaaaaa", "previewModeEncryptionKey": "aaaaaaaaa", "other": "x"},
        {"previewModeId": "aaa", "previewModeSigningKey": "aaaaaa", "previewModeEncryptionKey": "aaaaaaaaa", "previewModeExpireAt": 1},
        {"previewModeEncryptionKey": "aaaaaaaaa", "previewModeSigningKey": "aaaaaa", "previewModeId": "aaa"},
    ],
    ids=["an added key", "a differently named added key", "the same keys in another order"],
)
def test_any_other_difference_in_the_second_copy_still_fails(tmp_path, b_props):
    a = zip_of(tmp_path / "a.zip", [manifest_entry(), props_entry()])
    b = zip_of(tmp_path / "b.zip", [manifest_entry(), (PROPS, json.dumps(b_props).encode(), REG)])
    assert compare(a, b, RULES) == [f"{PROPS}: content differs"]


def test_a_changed_value_under_another_key_of_the_second_copy_fails(tmp_path):
    a = zip_of(tmp_path / "a.zip", [manifest_entry(), props_entry(other="one")])
    b = zip_of(tmp_path / "b.zip", [manifest_entry(), props_entry(other="two")])
    assert compare(a, b, RULES) == [f"{PROPS}: content differs"]


@pytest.mark.parametrize("key", ["previewModeId", "previewModeSigningKey", "previewModeEncryptionKey"])
def test_a_second_copy_that_has_lost_a_named_key_fails_loudly(tmp_path, key):
    props = {k: v for k, v in preview_props().items() if k != key}
    a = zip_of(tmp_path / "a.zip", [manifest_entry(), (PROPS, json.dumps(props).encode(), REG)])
    with pytest.raises(KeyError, match="out of date"):
        compare(a, a, RULES)


def test_a_zip_without_the_second_copy_fails_loudly(tmp_path):
    a = zip_of(tmp_path / "a.zip", [manifest_entry(), ("index.mjs", b"x", REG)])
    with pytest.raises(KeyError, match=f"{PROPS} is not in the zip"):
        compare(a, a, RULES)
