# SPDX-License-Identifier: BUSL-1.1
"""sbom.py from fixture trees (spec 6.1): each reader's output, validated against the vendored
CycloneDX 1.6 schema, with the serial number and timestamp taken from the inputs, never the clock."""

import json
import re
import tomllib
from pathlib import Path

import pytest
from jsonschema import Draft7Validator
from referencing import Registry, Resource

import license as license_terms
import pnpm_lock
import sbom

HERE = Path(__file__).parent
FIX = HERE / "fixtures" / "sbom"
SCHEMAS = HERE.parent / "schemas" / "cyclonedx-1.6"
RELEASED_AT = "2026-10-08T15:04:11Z"

# A public tree holds no dashboard, so the dashboard SBOMs read a fixture file for their root licence.
pytestmark = pytest.mark.usefixtures("example_dashboard_license")


def validator() -> Draft7Validator:
    docs = {p.name: json.loads(p.read_text()) for p in SCHEMAS.glob("*.json")}
    registry = Registry().with_resources(
        (doc["$id"], Resource.from_contents(doc)) for doc in docs.values()
    )
    return Draft7Validator(docs["bom-1.6.schema.json"], registry=registry)


def assert_valid(doc):
    errors = sorted(validator().iter_errors(doc), key=lambda e: list(e.path))
    assert not errors, "\n".join(f"{list(e.path)}: {e.message}" for e in errors[:10])


def agent_doc():
    return sbom.agent_sbom(
        "cost-watchdog",
        json.loads((FIX / "dist-info.json").read_text()),
        tomllib.loads((FIX / "uv.lock").read_text()),
        "v0.36.0",
        RELEASED_AT,
    )


def jobs_doc():
    metas = [json.loads(p.read_text()) for p in sorted(FIX.glob("*.meta.json"))]
    return sbom.jobs_sbom(metas, pnpm_lock.load(FIX / "pnpm-lock.yaml"), FIX / "dashboard", "v0.36.0", RELEASED_AT)


def fill_fixture(path: Path) -> str:
    """A FIX listing with its *_PATH placeholders swapped for this machine's fixture store."""
    store = FIX / "dashboard" / "node_modules" / ".pnpm"
    listing = path.read_text()
    for placeholder, directory in (
        ("PG_TYPES_PATH", store / "pg-types@2.2.0" / "node_modules" / "pg-types"),
        ("PG_PATH", store / "pg@8.23.0" / "node_modules" / "pg"),
        ("S3_PATH", store / "@aws-sdk+client-s3@3.1124.0" / "node_modules" / "@aws-sdk" / "client-s3"),
        ("OPENNEXT_PATH", store / "@opennextjs+aws@4.1.9" / "node_modules" / "@opennextjs" / "aws"),
        ("REGEXP_PATH", store / "path-to-regexp@6.3.0" / "node_modules" / "path-to-regexp"),
        ("TAILWIND_PATH", store / "tailwindcss@4.3.3" / "node_modules" / "tailwindcss"),
    ):
        listing = listing.replace(placeholder, str(directory))
    return listing


def web_listings() -> tuple[list[dict], list[dict]]:
    """The production listing and the whole listing (dev dependencies included) of one dashboard, whose
    dev dependencies hold sbom.BUNDLED_BUILD_TOOLS and one more (vitest) that is not compiled into it."""
    return json.loads(fill_fixture(FIX / "pnpm-list.json")), json.loads(fill_fixture(FIX / "pnpm-list-all.json"))


def web_doc():
    prod, everything = web_listings()
    return sbom.web_sbom(prod, pnpm_lock.load(FIX / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, pnpm_list_all=everything)


@pytest.mark.parametrize("make", [agent_doc, jobs_doc, web_doc, lambda: sbom.function_sbom("first-run-kickoff", "v0.36.0", RELEASED_AT)])
def test_every_reader_writes_a_valid_cyclonedx_1_6_document(make):
    doc = make()
    assert doc["specVersion"] == "1.6"
    assert_valid(doc)


@pytest.mark.parametrize("make", [agent_doc, jobs_doc, web_doc])
def test_the_same_inputs_give_the_same_document(make):
    assert json.dumps(make()) == json.dumps(make())


def test_serial_number_and_timestamp_come_from_the_inputs():
    a, b = agent_doc(), sbom.agent_sbom(
        "cost-watchdog", json.loads((FIX / "dist-info.json").read_text()), tomllib.loads((FIX / "uv.lock").read_text()), "v0.36.1", RELEASED_AT
    )
    assert a["metadata"]["timestamp"] == RELEASED_AT
    assert a["serialNumber"] == sbom.serial_number("v0.36.0", "cost-watchdog")
    assert a["serialNumber"] != b["serialNumber"]
    assert a["serialNumber"].startswith("urn:uuid:")


def test_the_agent_sbom_lists_exactly_what_ships_with_its_wheel_hashes_and_edges():
    doc = agent_doc()
    refs = {c["bom-ref"]: c for c in doc["components"]}
    assert set(refs) == {"pkg:pypi/boto3@1.43.64", "pkg:pypi/botocore@1.43.64", "pkg:pypi/pydantic-core@2.33.0"}
    # The manylinux x86_64 wheel's hash, not the macOS one: the zip carries what the build installed.
    assert refs["pkg:pypi/pydantic-core@2.33.0"]["hashes"] == [{"alg": "SHA-256", "content": "4" * 64}]
    assert refs["pkg:pypi/pydantic-core@2.33.0"]["licenses"] == [{"license": {"name": "MIT License"}}]
    assert refs["pkg:pypi/botocore@1.43.64"]["licenses"] == [{"expression": "Apache-2.0"}]
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps["pkg:pypi/boto3@1.43.64"] == ["pkg:pypi/botocore@1.43.64"]
    # The root depends on the agent's and the shared library's own dependencies; mcp is not
    # installed (pruned), so no edge points at it.
    assert deps["pkg:generic/opsybots/cost-watchdog@v0.36.0"] == ["pkg:pypi/boto3@1.43.64", "pkg:pypi/pydantic-core@2.33.0"]
    assert doc["metadata"]["component"]["licenses"] == [{"expression": "BUSL-1.1"}]
    # Ruling 5: the composition lists the root and every component, so the transitive graph is complete.
    assert doc["compositions"] == [
        {"aggregate": "complete", "dependencies": ["pkg:generic/opsybots/cost-watchdog@v0.36.0", *sorted(refs)]}
    ]


def test_a_shipped_distribution_missing_from_the_lock_is_refused():
    info = json.loads((FIX / "dist-info.json").read_text())
    info["distributions"].append({"name": "mystery", "version": "1.0", "wheelTags": []})
    with pytest.raises(ValueError, match="mystery==1.0"):
        sbom.agent_sbom("cost-watchdog", info, tomllib.loads((FIX / "uv.lock").read_text()), "v0.36.0", RELEASED_AT)


def test_the_jobs_sbom_maps_bundled_inputs_to_packages():
    doc = jobs_doc()
    refs = {c["bom-ref"]: c for c in doc["components"]}
    assert set(refs) == {"pkg:npm/pg@8.23.0", "pkg:npm/pg-types@2.2.0", "pkg:npm/%40aws-sdk/client-s3@3.1124.0"}
    assert refs["pkg:npm/pg@8.23.0"]["hashes"][0]["alg"] == "SHA-512"
    assert refs["pkg:npm/pg@8.23.0"]["licenses"] == [{"license": {"id": "MIT"}}]
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps["pkg:npm/pg@8.23.0"] == ["pkg:npm/pg-types@2.2.0"]
    # Our code imports pg directly from lib/ and the S3 client from the migrate handler.
    assert deps["pkg:generic/opsybots/dashboard-jobs@v0.36.0"] == ["pkg:npm/%40aws-sdk/client-s3@3.1124.0", "pkg:npm/pg@8.23.0"]
    assert doc["metadata"]["component"]["licenses"] == [{"expression": "LicenseRef-Opsybots-Commercial"}]
    assert {"name": "opsybots:scope", "value": "exact"} in doc["metadata"]["properties"]


def test_the_jobs_sbom_says_what_its_assets_carry():
    props = {p["name"]: p["value"] for p in jobs_doc()["metadata"]["properties"]}
    assert "web.zip.cdx.json" in props["opsybots:assets"]
    assert props["opsybots:scope"] == "exact"


def test_the_web_sbom_is_the_production_closure_with_the_bundled_build_tools_and_says_it_is_a_superset():
    """OpenNext's adapter and Tailwind are dev dependencies whose own code the build compiles into the
    zips, so each joins the set with its dependencies; vitest, another dev dependency, does not."""
    doc = web_doc()
    s3, opennext, regexp, tailwind = (
        "pkg:npm/%40aws-sdk/client-s3@3.1124.0", "pkg:npm/%40opennextjs/aws@4.1.9", "pkg:npm/path-to-regexp@6.3.0", "pkg:npm/tailwindcss@4.3.3",
    )
    assert {c["bom-ref"] for c in doc["components"]} == {"pkg:npm/pg@8.23.0", "pkg:npm/pg-types@2.2.0", s3, opennext, regexp, tailwind}
    deps = {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}
    assert deps["pkg:generic/opsybots/dashboard-web@v0.36.0"] == [s3, opennext, "pkg:npm/pg@8.23.0", tailwind]
    assert deps[opennext] == [s3, regexp]
    props = {p["name"]: p["value"] for p in doc["metadata"]["properties"]}
    assert props["opsybots:scope"] == "superset"
    assert "build tool" in props["opsybots:scope-note"]


def test_store_package_reads_scoped_and_peer_suffixed_store_directories():
    assert sbom.store_package("node_modules/.pnpm/@aws-sdk+client-s3@3.1124.0/node_modules/@aws-sdk/client-s3/dist-cjs/index.js") == (
        "@aws-sdk/client-s3", "3.1124.0", "node_modules/.pnpm/@aws-sdk+client-s3@3.1124.0/node_modules/@aws-sdk/client-s3"
    )
    assert sbom.store_package("node_modules/.pnpm/next@16.3.4_react-dom@19.2.0_react@19.2.0__react@19.2.0/node_modules/next/dist/x.js")[:2] == ("next", "16.3.4")
    assert sbom.store_package("lib/jobs/run.ts") is None


def test_the_vendored_schema_is_cyclonedx_1_6_at_specification_tag_1_6_1():
    """The three files from github.com/CycloneDX/specification, tag 1.6.1 (the 1.6 schema's errata
    release; documents still declare specVersion 1.6), byte for byte."""
    import hashlib

    want = {
        "bom-1.6.schema.json": "efc54d749e32a6e16abd19394b80b4c67d846e12c782e04505130375f94ea541",
        "spdx.schema.json": "c41917196639055e9f9670811bac23ef777732144f3ff5a2f39686f61580dbe6",
        "jsf-0.82.schema.json": "8bae002c25e723db7ee1f26afde680ae1a2b1a8f6b4b4b0fd65dc3becb090aae",
    }
    got = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in SCHEMAS.glob("*.json")}
    assert got == want


def test_the_function_root_carries_the_repositorys_licence():
    doc = sbom.function_sbom("first-run-kickoff", "v0.36.0", RELEASED_AT)
    assert doc["metadata"]["component"]["licenses"] == [{"expression": "BUSL-1.1"}]


# ---- fix round 1: the SBOMs on real input ---------------------------------------------------------
# The first fixtures were hand-written and hid six defects that the real esbuild metafiles and the real
# `pnpm list --prod --depth Infinity` output exposed. These fixtures are trimmed from the real shapes:
# two versions of one name, a deduped stub met before its full node, a link: dependency, a uv.lock extra.

MULTI = FIX / "multi"
EXTRAS = FIX / "extras"
STORE = FIX / "dashboard" / "node_modules" / ".pnpm"
MULTI_REFS = {"pkg:npm/pg@8.23.0", "pkg:npm/pg-cursor@2.0.0", "pkg:npm/pg-types@2.2.0", "pkg:npm/pg-types@3.0.0"}
SDIST_SHA256 = "cb6c1f993ed9b90fcf74f911b9131714dfdbe5699ecf997597b870b199878fe8"


def fill_paths(text: str) -> str:
    """Swap the PATH_* placeholders for this machine's fixture store, so no fixture holds an absolute path."""
    paths = {
        "PATH_IMPORTER": str(FIX / "dashboard"),
        "PATH_PG": str(STORE / "pg@8.23.0" / "node_modules" / "pg"),
        "PATH_PG_TYPES_2": str(STORE / "pg-types@2.2.0" / "node_modules" / "pg-types"),
        "PATH_PG_TYPES_3": str(STORE / "pg-types@3.0.0" / "node_modules" / "pg-types"),
        "PATH_PG_CURSOR": str(STORE / "pg-cursor@2.0.0_pg@8.23.0" / "node_modules" / "pg-cursor"),
        "PATH_SHARED": str(FIX / "shared"),
    }
    return re.sub(r"\bPATH_[A-Z0-9_]+\b", lambda m: paths[m.group(0)], text)


def multi_metas():
    return [json.loads(p.read_text()) for p in sorted(MULTI.glob("*.meta.json"))]


def multi_jobs_doc(metas=None):
    metas = multi_metas() if metas is None else metas
    return sbom.jobs_sbom(metas, pnpm_lock.load(MULTI / "pnpm-lock.yaml"), FIX / "dashboard", "v0.36.0", RELEASED_AT)


def multi_listing():
    return json.loads(fill_paths((MULTI / "pnpm-list.json").read_text()))


# For the tests of pnpm's production closure alone: a whole listing with no dev dependencies, and no
# build tools to read from it.
NO_TOOLS = {"pnpm_list_all": [{"name": "opsybots-dashboard"}], "tools": ()}


def multi_web_doc():
    return sbom.web_sbom(multi_listing(), pnpm_lock.load(MULTI / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, **NO_TOOLS)


def extras_info():
    return json.loads((EXTRAS / "dist-info.json").read_text())


def extras_doc(info=None):
    info = extras_info() if info is None else info
    return sbom.agent_sbom("extra-agent", info, tomllib.loads((EXTRAS / "uv.lock").read_text()), "v0.36.0", RELEASED_AT)


def edges(doc):
    return {d["ref"]: d["dependsOn"] for d in doc["dependencies"]}


def test_the_new_fixtures_hold_no_absolute_paths():
    for path in [*MULTI.glob("*.json"), *EXTRAS.glob("*.json")]:
        assert not re.search(r'"(/|[A-Za-z]:\\)', path.read_text()), path


# 1. jobs: keyed by (name, version) -------------------------------------------------------------

def test_the_jobs_sbom_lists_every_version_of_a_name_and_keeps_every_edge():
    doc = multi_jobs_doc()
    refs = {c["bom-ref"]: c for c in doc["components"]}
    assert set(refs) == MULTI_REFS
    deps = edges(doc)
    assert deps["pkg:npm/pg@8.23.0"] == ["pkg:npm/pg-types@2.2.0"]
    assert deps["pkg:npm/pg-cursor@2.0.0"] == ["pkg:npm/pg-types@3.0.0", "pkg:npm/pg@8.23.0"]
    assert deps["pkg:generic/opsybots/dashboard-jobs@v0.36.0"] == [
        "pkg:npm/pg-cursor@2.0.0", "pkg:npm/pg-types@3.0.0", "pkg:npm/pg@8.23.0"
    ]
    assert_valid(doc)


def test_the_jobs_sbom_does_not_depend_on_input_order():
    metas = multi_metas()
    flipped = [{**m, "inputs": dict(reversed(list(m["inputs"].items())))} for m in reversed(metas)]
    assert json.dumps(multi_jobs_doc(flipped), indent=2) == json.dumps(multi_jobs_doc(metas), indent=2)
    # pg-cursor is bundled from two peer-suffixed store directories; the licence is read from the
    # lowest-sorting one (the only one holding a package.json), whichever the metafile lists first.
    refs = {c["bom-ref"]: c for c in multi_jobs_doc(flipped)["components"]}
    assert refs["pkg:npm/pg-cursor@2.0.0"]["licenses"] == [{"license": {"name": "SEE LICENSE IN LICENSE.md"}}]


# 2. web: walk every node, deduped stubs included ----------------------------------------------

def test_the_web_sbom_walks_every_node_even_when_a_deduped_stub_comes_first():
    """pg is met first as a childless deduped stub with no path, under pg-cursor; its full node (and
    pg-types 2.2.0 beneath it) comes later. pg-types is in the closure twice, at two versions."""
    doc = multi_web_doc()
    refs = {c["bom-ref"]: c for c in doc["components"]}
    assert set(refs) == MULTI_REFS
    assert not any("shared" in ref for ref in refs), "the link: dependency is not a package"
    deps = edges(doc)
    assert deps["pkg:npm/pg@8.23.0"] == ["pkg:npm/pg-types@2.2.0"]
    assert deps["pkg:generic/opsybots/dashboard-web@v0.36.0"] == ["pkg:npm/pg-cursor@2.0.0", "pkg:npm/pg@8.23.0"]
    # The stub has no path, so pg's licence comes from the first node that has one.
    assert refs["pkg:npm/pg@8.23.0"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert {"name": "opsybots:scope", "value": "superset"} in doc["metadata"]["properties"]
    assert_valid(doc)


# 3. refuse silently empty output --------------------------------------------------------------

@pytest.mark.parametrize(
    "metas, message",
    [
        ([], "no esbuild metafiles"),
        ([{"outputs": {}}], "has no inputs"),
        ([{"inputs": {"scripts/a.ts": {"imports": []}}}], "bundle no package"),
        (
            [{"inputs": {"scripts/a.ts": {"imports": []}, "node_modules/left-pad/index.js": {"imports": []}}}],
            "left-pad",
        ),
    ],
)
def test_the_jobs_sbom_refuses_input_that_would_give_an_empty_or_partial_document(metas, message):
    with pytest.raises(ValueError, match=message):
        sbom.jobs_sbom(metas, pnpm_lock.load(FIX / "pnpm-lock.yaml"), FIX / "dashboard", "v0.36.0", RELEASED_AT)


@pytest.mark.parametrize(
    "listing, message",
    [
        ([], "no project"),
        ([{"name": "opsybots-dashboard"}], "no production dependencies"),
        ([{"name": "opsybots-dashboard", "dependencies": {}}], "no production dependencies"),
        ([{"name": "opsybots-dashboard", "dependencies": {"shared": {"version": "link:../shared"}}}], "no production dependencies"),
    ],
)
def test_the_web_sbom_refuses_a_listing_with_no_packages(listing, message):
    with pytest.raises(ValueError, match=message):
        sbom.web_sbom(listing, pnpm_lock.load(FIX / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, **NO_TOOLS)


def test_the_command_line_refuses_a_metafiles_directory_with_no_json(tmp_path):
    empty = tmp_path / "metafiles"
    empty.mkdir()
    argv = ["jobs", "--metafiles", str(empty), "--pnpm-lock", str(FIX / "pnpm-lock.yaml"), "--dashboard", str(FIX / "dashboard"),
            "--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(tmp_path / "o.json")]
    with pytest.raises(ValueError, match="no .*json"):
        sbom.main(argv)
    assert not (tmp_path / "o.json").exists()


def test_the_command_line_names_a_json_file_that_is_not_an_esbuild_metafile(tmp_path):
    folder = tmp_path / "metafiles"
    folder.mkdir()
    (folder / "lambda-jobs.json").write_text((MULTI / "lambda-a.meta.json").read_text())
    (folder / "stray.json").write_text('{"schema": 1}')
    argv = ["jobs", "--metafiles", str(folder), "--pnpm-lock", str(MULTI / "pnpm-lock.yaml"), "--dashboard", str(FIX / "dashboard"),
            "--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(tmp_path / "o.json")]
    with pytest.raises(ValueError, match="stray.json"):
        sbom.main(argv)


# 4. agent edges follow uv.lock extras ---------------------------------------------------------

def test_agent_edges_follow_the_extras_a_dependency_asks_for():
    doc = extras_doc()
    deps = edges(doc)
    root = "pkg:generic/opsybots/extra-agent@v0.36.0"
    # mcp asks for pyjwt[crypto]: an edge to pyjwt and to what the crypto extra names that is installed
    # (not-installed is named by the extra but not shipped, so no edge points at it).
    assert deps["pkg:pypi/mcp@1.29.0"] == ["pkg:pypi/cryptography@50.0.0", "pkg:pypi/pyjwt@2.13.0"]
    # pyjwt's tests extra names socksio, which is installed, but nothing asked for that extra.
    assert deps["pkg:pypi/pyjwt@2.13.0"] == []
    assert deps["pkg:pypi/cryptography@50.0.0"] == ["pkg:pypi/cffi@2.1.1"]
    # The root's own members ask for extras too: the shared library depends on httpx[socks].
    assert deps[root] == ["pkg:pypi/httpx@0.29.0", "pkg:pypi/mcp@1.29.0", "pkg:pypi/sdist-only@0.5.0", "pkg:pypi/socksio@1.0.0"]
    reached, stack = set(), list(deps[root])
    while stack:
        ref = stack.pop()
        if ref not in reached:
            reached.add(ref)
            stack.extend(deps[ref])
    assert reached == {c["bom-ref"] for c in doc["components"]}, "every shipped distribution is reachable from the root"
    assert_valid(doc)


# 5. the composition marks the whole graph complete --------------------------------------------

@pytest.mark.parametrize(
    "make",
    [agent_doc, jobs_doc, web_doc, multi_jobs_doc, multi_web_doc, extras_doc, lambda: sbom.function_sbom("first-run-kickoff", "v0.36.0", RELEASED_AT)],
)
def test_the_composition_marks_the_root_and_every_component_complete(make):
    doc = make()
    root = doc["metadata"]["component"]["bom-ref"]
    assert doc["compositions"] == [
        {"aggregate": "complete", "dependencies": [root, *sorted(c["bom-ref"] for c in doc["components"])]}
    ]


# 6. licences ----------------------------------------------------------------------------------

def test_licences_are_spdx_ids_expressions_classifiers_or_names():
    refs = {c["bom-ref"]: c for c in extras_doc()["components"]}
    assert refs["pkg:pypi/cffi@2.1.1"]["licenses"] == [{"expression": "MIT"}]
    # An SPDX id in the short License: field is an id, and wins over the classifier.
    assert refs["pkg:pypi/cryptography@50.0.0"]["licenses"] == [{"license": {"id": "Apache-2.0"}}]
    # "Dual License" is not an SPDX id, so the classifiers speak instead of it.
    assert refs["pkg:pypi/httpx@0.29.0"]["licenses"] == [
        {"license": {"name": "Apache Software License"}},
        {"license": {"name": "BSD License"}},
    ]
    # Not an id, and no classifiers: the name as written.
    assert refs["pkg:pypi/mcp@1.29.0"]["licenses"] == [{"license": {"name": "Custom Terms"}}]
    assert "licenses" not in refs["pkg:pypi/sdist-only@0.5.0"]


def test_npm_licence_strings_follow_the_same_spdx_id_rule():
    assert sbom.license_entry("Apache-2.0") == {"license": {"id": "Apache-2.0"}}
    assert sbom.license_entry("SEE LICENSE IN LICENSE.md") == {"license": {"name": "SEE LICENSE IN LICENSE.md"}}
    refs = {c["bom-ref"]: c for c in multi_jobs_doc()["components"]}
    assert refs["pkg:npm/pg-types@3.0.0"]["licenses"] == [{"license": {"id": "MIT"}}]
    assert refs["pkg:npm/pg-cursor@2.0.0"]["licenses"] == [{"license": {"name": "SEE LICENSE IN LICENSE.md"}}]


# 7. a package the lock does not know is refused -----------------------------------------------

@pytest.mark.parametrize("make", [multi_jobs_doc, multi_web_doc], ids=["jobs", "web"])
def test_an_npm_package_missing_from_the_lock_is_refused(make, monkeypatch):
    real = pnpm_lock.load

    def without_pg_types(path):
        lock = real(path)
        del lock.integrity["pg-types@2.2.0"]
        return lock

    monkeypatch.setattr(pnpm_lock, "load", without_pg_types)
    with pytest.raises(ValueError, match=r"pg-types@2\.2\.0"):
        make()


# 8. the wheel hash is the installed wheel's, or the sdist's, never a guess --------------------

def test_a_shipped_wheel_that_matches_no_wheel_in_the_lock_is_refused():
    info = extras_info()
    next(d for d in info["distributions"] if d["name"] == "cffi")["wheelTags"] = ["cp312-cp312-manylinux_2_17_x86_64"]
    with pytest.raises(ValueError, match="cffi"):
        extras_doc(info)


def test_the_sdist_hash_is_used_only_when_the_lock_has_no_wheels():
    refs = {c["bom-ref"]: c for c in extras_doc()["components"]}
    assert refs["pkg:pypi/sdist-only@0.5.0"]["hashes"] == [{"alg": "SHA-256", "content": SDIST_SHA256}]


# 9. the command line validates its inputs -----------------------------------------------------

@pytest.mark.parametrize(
    "released_at",
    ["2026-10-08", "2026-10-08T15:04:11", "2026-10-08T15:04:11+00:00", "2026-10-08 15:04:11Z", "2026-1-8T1:2:3Z", "yesterday"],
)
def test_the_command_line_refuses_a_released_at_that_is_not_utc_seconds(released_at, tmp_path, capsys):
    out = tmp_path / "o.json"
    with pytest.raises(SystemExit) as raised:
        sbom.main(["function", "--name", "x", "--version", "v0.36.0", "--released-at", released_at, "--out", str(out)])
    assert raised.value.code == 2
    assert "--released-at" in capsys.readouterr().err
    assert not out.exists()


@pytest.mark.parametrize("version", ["0.36.0", "v0.36", "v0.36.0-rc1", "v01.2.3", "latest"])
def test_the_command_line_refuses_a_version_that_is_not_canonical(version, tmp_path, capsys):
    out = tmp_path / "o.json"
    with pytest.raises(SystemExit) as raised:
        sbom.main(["function", "--name", "x", "--version", version, "--released-at", RELEASED_AT, "--out", str(out)])
    assert raised.value.code == 2
    assert "--version" in capsys.readouterr().err
    assert not out.exists()


# 13. main() end to end ------------------------------------------------------------------------

def cli_case(kind, tmp_path):
    out = tmp_path / f"{kind}.cdx.json"
    common = ["--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(out)]
    if kind == "agent":
        argv = ["agent", "--name", "cost-watchdog", "--dist-info", str(FIX / "dist-info.json"), "--uv-lock", str(FIX / "uv.lock"), *common]
        want = agent_doc()
    elif kind == "jobs":
        folder = tmp_path / "metafiles"
        folder.mkdir()
        for path in MULTI.glob("*.meta.json"):
            (folder / path.name).write_text(path.read_text())
        argv = ["jobs", "--metafiles", str(folder), "--pnpm-lock", str(MULTI / "pnpm-lock.yaml"), "--dashboard", str(FIX / "dashboard"), *common]
        want = multi_jobs_doc()
    elif kind == "web":
        prod, everything = tmp_path / "pnpm-list.json", tmp_path / "pnpm-list-all.json"
        prod.write_text(fill_fixture(FIX / "pnpm-list.json"))
        everything.write_text(fill_fixture(FIX / "pnpm-list-all.json"))
        argv = ["web", "--pnpm-list", str(prod), "--pnpm-list-all", str(everything), "--pnpm-lock", str(FIX / "pnpm-lock.yaml"), *common]
        want = web_doc()
    else:
        argv = ["function", "--name", "first-run-kickoff", *common]
        want = sbom.function_sbom("first-run-kickoff", "v0.36.0", RELEASED_AT)
    return argv, out, want


@pytest.mark.parametrize("kind", ["agent", "jobs", "web", "function"])
def test_the_command_line_writes_the_document_the_library_builds_and_it_validates(kind, tmp_path, capsys):
    argv, out, want = cli_case(kind, tmp_path)
    assert sbom.main(argv) == 0
    doc = json.loads(out.read_text())
    assert doc == want
    assert_valid(doc)
    assert out.read_text().endswith("}\n")
    assert f"{out}: {len(doc['components'])} components" in capsys.readouterr().out


# 8. final wave: optional roots, one project, SPDX expressions, unreadable metafiles ---------------

def store_path(*parts):
    return str(STORE.joinpath(*parts))


def test_the_web_sbom_walks_the_importers_optional_dependencies_too():
    """An optional dependency of the dashboard itself is in pnpm list's optionalDependencies, not its
    dependencies, and ships all the same."""
    listing = [{
        "name": "opsybots-dashboard", "version": "0.1.0", "path": str(FIX / "dashboard"),
        "dependencies": {"pg": {"from": "pg", "version": "8.23.0", "path": store_path("pg@8.23.0", "node_modules", "pg")}},
        "optionalDependencies": {
            "@aws-sdk/client-s3": {"from": "@aws-sdk/client-s3", "version": "3.1124.0",
                                   "path": store_path("@aws-sdk+client-s3@3.1124.0", "node_modules", "@aws-sdk", "client-s3")},
        },
    }]
    doc = sbom.web_sbom(listing, pnpm_lock.load(FIX / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, **NO_TOOLS)
    s3 = "pkg:npm/%40aws-sdk/client-s3@3.1124.0"
    assert s3 in {c["bom-ref"] for c in doc["components"]}
    assert edges(doc)["pkg:generic/opsybots/dashboard-web@v0.36.0"] == [s3, "pkg:npm/pg@8.23.0"]
    assert_valid(doc)


def test_the_web_sbom_refuses_a_listing_of_more_than_one_project():
    with pytest.raises(ValueError, match="pnpm list output has 2 projects"):
        sbom.web_sbom(multi_listing() * 2, pnpm_lock.load(MULTI / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, **NO_TOOLS)


@pytest.mark.parametrize("expression", ["(MIT OR Apache-2.0)", "MIT AND BSD-3-Clause", "GPL-2.0-only WITH Classpath-exception-2.0"])
def test_an_npm_licence_that_is_an_spdx_expression_is_its_components_only_licence_entry(tmp_path, expression):
    pkg = tmp_path / "pg"
    pkg.mkdir()
    (pkg / "package.json").write_text(json.dumps({"name": "pg", "version": "8.23.0", "license": expression}))
    listing = [{"name": "opsybots-dashboard", "dependencies": {"pg": {"from": "pg", "version": "8.23.0", "path": str(pkg)}}}]
    doc = sbom.web_sbom(listing, pnpm_lock.load(FIX / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, **NO_TOOLS)
    (pg,) = [c for c in doc["components"] if c["name"] == "pg"]
    assert pg["licenses"] == [{"expression": expression}]
    assert_valid(doc)
    # CycloneDX 1.6 takes an expression only as the sole entry: beside another, the document is invalid.
    pg["licenses"].append({"license": {"id": "MIT"}})
    assert list(validator().iter_errors(doc))


def test_the_command_line_names_a_metafile_that_is_not_json(tmp_path):
    folder = tmp_path / "metafiles"
    folder.mkdir()
    (folder / "lambda-jobs.json").write_text((MULTI / "lambda-a.meta.json").read_text())
    (folder / "broken.json").write_text('{"inputs": ')
    argv = ["jobs", "--metafiles", str(folder), "--pnpm-lock", str(MULTI / "pnpm-lock.yaml"), "--dashboard", str(FIX / "dashboard"),
            "--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(tmp_path / "o.json")]
    with pytest.raises(ValueError, match=r"broken\.json is not valid JSON"):
        sbom.main(argv)
    assert not (tmp_path / "o.json").exists()


@pytest.mark.parametrize("kind", ["agent", "function"])
def test_an_agent_or_function_root_carries_the_repositorys_licence(kind):
    expected = [{"expression": license_terms.spdx_id(license_terms.LICENSE_PATH.read_text())}]
    assert expected == [{"expression": "BUSL-1.1"}]
    assert sbom.root_component(kind, "x", "v1.0.0")["licenses"] == expected


@pytest.mark.parametrize("kind", ["dashboard-web", "dashboard-jobs"])
def test_a_dashboard_root_carries_the_dashboards_licence(kind):
    assert sbom.root_component(kind, "x", "v1.0.0")["licenses"] == [{"expression": "LicenseRef-Opsybots-Commercial"}]


def test_the_jobs_and_web_documents_name_the_dashboards_licence_and_stay_valid():
    """The agent and function documents are asserted beside their other fields above."""
    for doc in (jobs_doc(), web_doc()):
        assert doc["metadata"]["component"]["licenses"] == [{"expression": "LicenseRef-Opsybots-Commercial"}]
        assert_valid(doc)


def test_a_dashboard_sbom_is_refused_when_there_is_no_dashboard_license(monkeypatch, tmp_path):
    """The public tree has no dashboard: a dashboard SBOM must not quietly name the repository's licence."""
    monkeypatch.setattr(license_terms, "DASHBOARD_LICENSE_PATH", tmp_path / "absent-LICENSE")
    with pytest.raises(license_terms.LicenseError, match="dashboard/LICENSE does not exist"):
        web_doc()
    with pytest.raises(license_terms.LicenseError, match="dashboard/LICENSE does not exist"):
        jobs_doc()
    assert agent_doc()["metadata"]["component"]["licenses"] == [{"expression": "BUSL-1.1"}]


def test_the_supplier_is_the_licensor_license_names():
    """Spec J6: the Licensor in LICENSE is the SBOM supplier, for our root and the document."""
    licensor = re.search(r"^Licensor:\s*(.+)$", license_terms.LICENSE_PATH.read_text(), re.M).group(1).strip()
    doc = sbom.function_sbom("first-run-kickoff", "v0.38.0", RELEASED_AT)
    assert doc["metadata"]["supplier"]["name"] == licensor
    assert doc["metadata"]["component"]["supplier"]["name"] == licensor


# 14. the build tools compiled into the bundle ---------------------------------------------------
# A dev dependency whose own code a build step compiles into a dashboard zip (sbom.BUNDLED_BUILD_TOOLS)
# is in no production closure, so the web set adds each one's installed subtree, read from the whole
# listing (`pnpm list --depth Infinity --json`).


def n(version: str, path: str, deps: dict | None = None, deduped: bool = False) -> dict:
    """One node of a pnpm listing, shaped as pnpm 10 writes it (a deduped stub is childless)."""
    out = {"version": version, "path": path}
    if deps:
        out["dependencies"] = deps
    if deduped:
        out.update(deduped=True, dedupedDependenciesCount=1)
    return out


def project(**sections) -> list[dict]:
    return [{"name": "opsybots-dashboard", "version": "0.1.0", "path": "/build/example", **sections}]


PROD = project(dependencies={"app": n("1.0.0", "/s/app")})


def dedupe_listing() -> list[dict]:
    """pnpm expands a repeated node once, wherever it meets it first (here under another dev dependency),
    and leaves every other occurrence a childless stub; `deep` leads back to the tool, a cycle."""
    return project(
        dependencies={"app": n("1.0.0", "/s/app")},
        devDependencies={
            "other-dev": n("1.0.0", "/s/other-dev", {
                "inlined": n("2.0.0", "/s/inlined", {"deep": n("3.0.0", "/s/deep", {"tool": n("9.0.0", "/s/tool", deduped=True)})}),
            }),
            "tool": n("9.0.0", "/s/tool", {"inlined": n("2.0.0", "/s/inlined", deduped=True), "app": n("1.0.0", "/s/app", deduped=True)}),
            "unrelated": n("1.0.0", "/s/unrelated"),
        },
    )


def test_a_build_tools_subtree_joins_the_web_set_through_its_deduped_stubs():
    """The tool's children are stubs whose expansion sits under other-dev; the walk reaches through them
    to deep and stops at the cycle back to the tool. Dev dependencies that are not tools stay out."""
    got = sbom.web_packages(PROD, pnpm_list_all=dedupe_listing(), tools=("tool",))
    assert got == {
        ("app", "1.0.0"): "/s/app",
        ("tool", "9.0.0"): "/s/tool",
        ("inlined", "2.0.0"): "/s/inlined",
        ("deep", "3.0.0"): "/s/deep",
    }


def test_a_build_tool_listed_among_the_production_dependencies_is_read_there():
    everything = project(dependencies={"app": n("1.0.0", "/s/app"), "tool": n("9.0.0", "/s/tool", {"x": n("1.0.0", "/s/x")})})
    got = sbom.web_packages(PROD, pnpm_list_all=everything, tools=("tool",))
    assert set(got) == {("app", "1.0.0"), ("tool", "9.0.0"), ("x", "1.0.0")}


def test_one_version_expanded_twice_with_different_children_keeps_every_child():
    """Two occurrences of one name and version (a peer variant) may list different children; the set
    keeps them all, a superset rather than a guess."""
    everything = project(devDependencies={
        "a": n("1.0.0", "/s/a", {"shared": n("1.0.0", "/s/shared", {"left": n("1.0.0", "/s/left")})}),
        "tool": n("9.0.0", "/s/tool", {"shared": n("1.0.0", "/s/shared", {"right": n("1.0.0", "/s/right")})}),
    })
    got = sbom.web_packages(PROD, pnpm_list_all=everything, tools=("tool",))
    assert {("left", "1.0.0"), ("right", "1.0.0"), ("shared", "1.0.0")} <= set(got)
    assert ("a", "1.0.0") not in got


def test_a_package_the_production_closure_names_with_no_directory_takes_the_tools_directory():
    prod = project(dependencies={"app": n("1.0.0", "/s/app", {"x": {"from": "x", "version": "1.0.0", "deduped": True}})})
    everything = project(devDependencies={"tool": n("9.0.0", "/s/tool", {"x": n("1.0.0", "/s/x")})})
    got = sbom.web_packages(prod, pnpm_list_all=everything, tools=("tool",))
    assert got[("x", "1.0.0")] == "/s/x"


def test_an_aliased_package_is_the_package_its_alias_installs():
    """`"string-width-cjs": "npm:string-width@^4"`: pnpm keys the node by the alias and names the package
    in `from`, and the lock records string-width@4.2.3, so the set holds the package, not the alias. The
    same rule holds in the production closure."""
    alias = {"from": "string-width", "version": "4.2.3", "path": "/s/string-width"}
    everything = project(devDependencies={"tool": n("9.0.0", "/s/tool", {"string-width-cjs": alias})})
    got = sbom.web_packages(PROD, pnpm_list_all=everything, tools=("tool",))
    assert got[("string-width", "4.2.3")] == "/s/string-width"
    assert not any(name == "string-width-cjs" for name, _ in got)
    prod = project(dependencies={"app": n("1.0.0", "/s/app", {"string-width-cjs": alias})})
    assert ("string-width", "4.2.3") in sbom.web_packages(prod, **NO_TOOLS)


@pytest.mark.parametrize("missing", [("gone",), ("gone", "renamed")])
def test_a_build_tool_the_dashboard_does_not_depend_on_refuses_the_build(missing):
    """Removed or renamed: the list is out of date, so the set would silently lose what the tool inlines.
    A package the tool merely pulls in (here `gone` beneath it) is not the dashboard's dependency."""
    everything = project(devDependencies={"tool": n("9.0.0", "/s/tool", {"gone": n("1.0.0", "/s/gone")})})
    with pytest.raises(ValueError, match=rf"does not depend on {', '.join(missing)}.*BUNDLED_BUILD_TOOLS"):
        sbom.web_packages(PROD, pnpm_list_all=everything, tools=("tool", *missing))


@pytest.mark.parametrize("listing, message", [([], "has no project"), (project() * 2, "has 2 projects")])
def test_the_whole_listing_is_of_the_one_project_too(listing, message):
    with pytest.raises(ValueError, match=f"whole pnpm list output {message}"):
        sbom.web_packages(PROD, pnpm_list_all=listing, tools=("tool",))


def reversed_tree(value):
    """The same listing with every mapping in reverse order."""
    if isinstance(value, dict):
        return {k: reversed_tree(v) for k, v in reversed(list(value.items()))}
    if isinstance(value, list):
        return [reversed_tree(v) for v in value]
    return value


def test_the_web_set_and_document_do_not_depend_on_the_order_pnpm_lists_in():
    want = sbom.web_packages(PROD, pnpm_list_all=dedupe_listing(), tools=("tool",))
    got = sbom.web_packages(reversed_tree(PROD), pnpm_list_all=reversed_tree(dedupe_listing()), tools=("tool",))
    assert sorted(got.items()) == sorted(want.items())
    prod, everything = web_listings()
    doc = sbom.web_sbom(reversed_tree(prod), pnpm_lock.load(FIX / "pnpm-lock.yaml"), "v0.36.0", RELEASED_AT, pnpm_list_all=reversed_tree(everything))
    assert json.dumps(doc, indent=2) == json.dumps(web_doc(), indent=2)


def test_the_web_command_line_requires_the_whole_listing(tmp_path, capsys):
    out = tmp_path / "o.json"
    prod = tmp_path / "pnpm-list.json"
    prod.write_text(fill_fixture(FIX / "pnpm-list.json"))
    with pytest.raises(SystemExit) as raised:
        sbom.main(["web", "--pnpm-list", str(prod), "--pnpm-lock", str(FIX / "pnpm-lock.yaml"),
                   "--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(out)])
    assert raised.value.code == 2
    assert "--pnpm-list-all" in capsys.readouterr().err
    assert not out.exists()


def test_the_web_command_line_refuses_a_whole_listing_that_lacks_a_build_tool(tmp_path):
    prod, everything = tmp_path / "pnpm-list.json", tmp_path / "pnpm-list-all.json"
    prod.write_text(fill_fixture(FIX / "pnpm-list.json"))
    doc = json.loads(fill_fixture(FIX / "pnpm-list-all.json"))
    del doc[0]["devDependencies"]["tailwindcss"]
    everything.write_text(json.dumps(doc))
    out = tmp_path / "o.json"
    with pytest.raises(ValueError, match="does not depend on tailwindcss"):
        sbom.main(["web", "--pnpm-list", str(prod), "--pnpm-list-all", str(everything), "--pnpm-lock", str(FIX / "pnpm-lock.yaml"),
                   "--version", "v0.36.0", "--released-at", RELEASED_AT, "--out", str(out)])
    assert not out.exists()
