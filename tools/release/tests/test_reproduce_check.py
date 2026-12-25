# SPDX-License-Identifier: Apache-2.0
"""reproduce_check.py: the verdict reproduce.sh reaches from the published records and the rebuilt files.
The records and the clone are built here; nothing is downloaded and nothing is built."""

import hashlib
import json
import os
import shutil
from pathlib import Path

import pytest

import layout
import reproduce_check as rc
from zipwriter import write_zip

COMMIT = "a" * 40
DATA = {
    "agents/a1.zip": b"agent one",
    "agents/a2.zip": b"agent two",
    "dashboard/web.zip": b"web",
    "dashboard/jobs.zip": b"jobs",
    "agents/functions/f1.zip": b"function one",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def make_clone(tmp_path):
    clone = tmp_path / "clone"
    (clone / "cloudformation" / "functions" / "f1").mkdir(parents=True)
    (clone / "agents.manifest.json").write_text(json.dumps({"agents": [{"id": "a1"}, {"id": "a2"}]}))
    for rel, data in DATA.items():
        path = clone / "dist" / "release" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return clone


def entry(name, kind, data=b"", **extra):
    return {"name": name, "kind": kind, "key": f"x/{name}.zip", "bytes": len(data), "unsignedSha256": sha(data), "sha256": "signed", **extra}


def record(bucket, artifacts, version="v0.36.0", commit=COMMIT):
    return {"version": version, "commit": commit, "bucket": bucket, "artifacts": artifacts}


A1 = entry("a1", "agent", DATA["agents/a1.zip"])
A2 = entry("a2", "agent", DATA["agents/a2.zip"])
F1 = entry("function-f1", "function", DATA["agents/functions/f1.zip"])
WEB = entry("dashboard-web", "dashboard-web", DATA["dashboard/web.zip"], unsignedKey="dashboard/v0.36.0/web.unsigned.zip")
JOBS = entry("dashboard-jobs", "dashboard-jobs", DATA["dashboard/jobs.zip"])
TEMPLATE = entry("opsybots-onboarding.yaml", "template", b"t")
ASSETS = entry("dashboard-assets", "dashboard-assets", b"assets")


def no_web(rec, art):
    raise AssertionError("the web zip should not be fetched here")


def run(tmp_path, records, version="v0.36.0", fetch_web=no_web, web_diffs=None, clone=None):
    clone = clone or make_clone(tmp_path)
    return rc.compare_records(
        records, layout.artifacts(clone), version, clone / "dist" / "release",
        fetch_web, web_diffs or (lambda built, published: []),
    )


def public_and_private():
    return [record("public", [A1, A2, F1, TEMPLATE]), record("private", [WEB, JOBS, ASSETS])]


def with_web(tmp_path, data=DATA["dashboard/web.zip"]):
    """The published unsigned web.zip, by default the very bytes the record's unsignedSha256 names."""
    published = tmp_path / "published-web.zip"
    published.write_bytes(data)
    return lambda rec, art: published


def test_a_release_whose_records_match_passes_and_says_what_it_skipped(tmp_path):
    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path))
    assert report.ok and report.failed == 0 and report.compared == 5 and report.skipped == 2
    assert "skip opsybots-onboarding.yaml (template: not rebuilt here)" in report.lines
    assert "skip dashboard-assets (dashboard-assets: not rebuilt here)" in report.lines
    assert [l for l in report.lines if l.startswith("OK   ")]
    assert not [l for l in report.lines if l.startswith("FAIL")]


def test_from_v1_0_0_the_dashboard_is_expected_in_the_public_record(tmp_path):
    records = [record("public", [A1, A2, F1, WEB, JOBS, TEMPLATE, ASSETS], version="v1.0.0")]
    assert run(tmp_path, records, version="v1.0.0", fetch_web=with_web(tmp_path)).ok


def test_before_v1_0_0_a_dashboard_artifact_in_the_public_record_fails(tmp_path):
    records = [record("public", [A1, A2, F1, JOBS]), record("private", [WEB, ASSETS])]
    report = run(tmp_path, records, fetch_web=with_web(tmp_path))
    assert not report.ok
    assert any("dashboard-jobs" in l and "private" in l for l in report.lines if l.startswith("FAIL"))


def test_a_record_missing_an_expected_artifact_fails(tmp_path):
    records = [record("public", [A1, F1, TEMPLATE]), record("private", [WEB, JOBS, ASSETS])]
    report = run(tmp_path, records, fetch_web=with_web(tmp_path))
    assert not report.ok
    assert "FAIL a2: expected in the public record, and it is not there" in report.lines


def test_a_missing_private_record_fails_every_dashboard_artifact(tmp_path):
    report = run(tmp_path, [record("public", [A1, A2, F1, TEMPLATE])])
    assert not report.ok
    failed = [l for l in report.lines if l.startswith("FAIL")]
    assert any("dashboard-web" in l for l in failed) and any("dashboard-jobs" in l for l in failed)


def test_an_unknown_kind_fails(tmp_path):
    odd = entry("mystery", "firmware", b"x")
    report = run(tmp_path, [record("public", [A1, A2, F1, odd]), record("private", [WEB, JOBS])], fetch_web=with_web(tmp_path))
    assert not report.ok
    assert "FAIL mystery: unknown kind 'firmware'" in report.lines


def test_templates_and_dashboard_assets_are_skipped_not_compared(tmp_path):
    report = run(tmp_path, [record("public", [A1, A2, F1, TEMPLATE]), record("private", [WEB, JOBS, ASSETS])], fetch_web=with_web(tmp_path))
    assert report.skipped == 2 and report.compared == 5


def test_a_zip_that_no_longer_matches_its_record_fails(tmp_path):
    clone = make_clone(tmp_path)
    (clone / "dist" / "release" / "agents" / "a1.zip").write_bytes(b"changed")
    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path), clone=clone)
    assert not report.ok and report.failed == 1
    assert any(l.startswith("FAIL a1: rebuilt ") and sha(b"changed") in l for l in report.lines)


def test_a_rebuilt_file_that_is_missing_fails(tmp_path):
    clone = make_clone(tmp_path)
    (clone / "dist" / "release" / "dashboard" / "jobs.zip").rename(clone / "dist" / "release" / "dashboard" / "jobs.moved")
    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path), clone=clone)
    assert not report.ok
    assert any(l.startswith("FAIL dashboard-jobs: no rebuilt file") for l in report.lines)


def test_nothing_compared_is_a_failure_even_with_nothing_failing(tmp_path):
    clone = make_clone(tmp_path)
    report = rc.compare_records([record("public", [TEMPLATE])], [], "v0.36.0", clone / "dist" / "release", no_web, lambda b, p: [])
    assert report.failed == 1 and report.compared == 0 and not report.ok
    assert "FAIL no artifact was compared" in report.lines


def test_an_artifact_the_commits_layout_does_not_know_fails(tmp_path):
    ghost = entry("ghost", "agent", b"g")
    report = run(tmp_path, [record("public", [A1, A2, F1, ghost]), record("private", [WEB, JOBS])], fetch_web=with_web(tmp_path))
    assert not report.ok
    assert "FAIL ghost: not an artifact of this commit's layout" in report.lines


def test_the_web_zip_is_compared_through_the_named_fields(tmp_path):
    seen = []

    def diffs(built, published):
        seen.append((built.name, published.name))
        return []

    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path), web_diffs=diffs)
    assert report.ok and seen == [("web.zip", "published-web.zip")]
    assert "OK   dashboard-web (after the named per-build fields)" in report.lines


def test_a_web_zip_that_differs_fails_and_says_where(tmp_path):
    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path), web_diffs=lambda b, p: ["server/index.mjs: content differs"])
    assert not report.ok
    assert any(l.startswith("FAIL dashboard-web:") and "server/index.mjs: content differs" in l for l in report.lines)


def test_a_published_web_zip_that_is_not_the_records_unsigned_build_fails_before_any_comparison(tmp_path):
    compared = []
    report = run(tmp_path, public_and_private(), fetch_web=with_web(tmp_path, b"another build"),
                 web_diffs=lambda built, published: compared.append(published) or [])
    assert not report.ok and report.failed == 1
    assert (f"FAIL dashboard-web: the published web.zip is {sha(b'another build')}, "
            f"but the record's unsignedSha256 is {WEB['unsignedSha256']}") in report.lines
    assert compared == []


@pytest.mark.parametrize("error", [OSError("connection refused"), KeyError("rules out of date"), ValueError("repeated entry")])
def test_a_web_zip_that_cannot_be_fetched_or_compared_fails(tmp_path, error):
    def broken(rec, art):
        raise error

    report = run(tmp_path, public_and_private(), fetch_web=broken)
    assert not report.ok
    assert any(l.startswith("FAIL dashboard-web:") for l in report.lines)


def test_a_record_for_another_commit_or_version_is_refused():
    good = record("public", [])
    assert rc.record_problems([good], "v0.36.0", COMMIT) == []
    other = rc.record_problems([record("public", [], commit="b" * 40)], "v0.36.0", COMMIT)
    assert len(other) == 1 and "commit" in other[0]
    assert "version" in rc.record_problems([record("public", [], version="v0.35.0")], "v0.36.0", COMMIT)[0]
    assert "bucket" in rc.record_problems([record("elsewhere", [])], "v0.36.0", COMMIT)[0]


def test_the_expected_bucket_follows_the_dashboard_rule():
    arts = {a.name: a for a in layout.artifacts(Path(__file__).resolve().parents[3])}
    assert rc.expected_bucket(arts["dashboard-web"], "v0.36.0") == "private"
    assert rc.expected_bucket(arts["dashboard-web"], "v1.0.0") == "public"
    assert rc.expected_bucket(arts["cost-watchdog"], "v0.36.0") == "public"


def write_records(tmp_path, *records):
    paths = []
    for i, rec_ in enumerate(records):
        p = tmp_path / f"record-{i}.json"
        p.write_text(json.dumps(rec_))
        paths.append(p)
    return paths


def test_the_records_command_stops_a_record_from_another_commit(tmp_path, capsys):
    (p,) = write_records(tmp_path, record("public", [], commit="b" * 40))
    assert rc.main(["records", "--version", "v0.36.0", "--commit", COMMIT, "--record", str(p)]) == 1
    assert "FAIL" in capsys.readouterr().out
    (ok,) = write_records(tmp_path, record("public", []))
    assert rc.main(["records", "--version", "v0.36.0", "--commit", COMMIT, "--record", str(ok)]) == 0


def test_a_non_canonical_version_is_refused_by_the_command_line(tmp_path, capsys):
    (p,) = write_records(tmp_path, record("public", []))
    assert rc.main(["records", "--version", "0.36.0", "--commit", COMMIT, "--record", str(p)]) == 2


def web_stage(root, preview_id):
    (root / ".next" / "server").mkdir(parents=True)
    keys = {"previewModeId": preview_id, "previewModeSigningKey": preview_id, "previewModeEncryptionKey": preview_id}
    (root / ".next" / "prerender-manifest.json").write_text(json.dumps({"preview": keys}))
    # Next 16.4 writes the same three keys a second time, here.
    (root / ".next" / "server" / "preview-props.json").write_text(json.dumps(keys))
    (root / "index.mjs").write_text("export const handler = 1;\n")
    return root


def test_the_compare_command_end_to_end_with_a_private_dashboard(tmp_path, capsys):
    """A rebuilt web.zip and a published one that differ only in the named preview keys agree."""
    clone = make_clone(tmp_path)
    write_zip(web_stage(tmp_path / "built-stage", "one"), clone / "dist" / "release" / "dashboard" / "web.zip")
    write_zip(web_stage(tmp_path / "published-stage", "two"), tmp_path / "published-web.zip")
    web = dict(WEB, unsignedSha256=sha((tmp_path / "published-web.zip").read_bytes()))
    pub, priv = write_records(tmp_path, record("public", [A1, A2, F1, TEMPLATE]), record("private", [web, JOBS, ASSETS]))
    argv = ["compare", "--version", "v0.36.0", "--commit", COMMIT, "--clone", str(clone), "--record", str(pub), "--record", str(priv),
            "--base-url", "https://example.invalid", "--published-web", str(tmp_path / "published-web.zip")]
    assert rc.main(argv) == 0
    out = capsys.readouterr().out
    assert "OK   dashboard-web (after the named per-build fields)" in out and "reproduced 5 artifacts" in out
    (clone / "dist" / "release" / "agents" / "a2.zip").write_bytes(b"changed")
    assert rc.main(argv) == 1
    assert "FAIL a2" in capsys.readouterr().out


def test_the_compare_command_fetches_a_public_web_zip_from_the_base_url_from_v1_0_0(tmp_path, capsys):
    clone = make_clone(tmp_path)
    write_zip(web_stage(tmp_path / "built-stage", "one"), clone / "dist" / "release" / "dashboard" / "web.zip")
    bucket = tmp_path / "bucket"
    (bucket / "dashboard" / "v1.0.0").mkdir(parents=True)
    write_zip(web_stage(tmp_path / "published-stage", "two"), bucket / "dashboard" / "v1.0.0" / "web.unsigned.zip")
    web = dict(WEB, unsignedKey="dashboard/v1.0.0/web.unsigned.zip",
               unsignedSha256=sha((bucket / "dashboard" / "v1.0.0" / "web.unsigned.zip").read_bytes()))
    (rec,) = write_records(tmp_path, record("public", [A1, A2, F1, web, JOBS, TEMPLATE, ASSETS], version="v1.0.0"))
    argv = ["compare", "--version", "v1.0.0", "--commit", COMMIT, "--clone", str(clone), "--record", str(rec), "--base-url", bucket.as_uri()]
    assert rc.main(argv) == 0
    assert "reproduced 5 artifacts" in capsys.readouterr().out
    # the published zip is missing from the bucket: the run fails instead of passing on nothing
    (bucket / "dashboard" / "v1.0.0" / "web.unsigned.zip").rename(bucket / "dashboard" / "v1.0.0" / "moved.zip")
    assert rc.main(argv) == 1
    assert "FAIL dashboard-web: the web zip could not be compared" in capsys.readouterr().out


def built_pair(tmp_path, names, *, change=None):
    """Two build trees with the same zips under agents/ and dashboard/; `change` alters one file in the second."""
    for root in ("built", "ref"):
        for build_dir, file in names:
            p = tmp_path / root / build_dir / file
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(b"same bytes")
    if change:
        (tmp_path / "ref" / change[0] / change[1]).write_bytes(b"other bytes")
    return tmp_path / "built", tmp_path / "ref"


ARTS = [
    layout.Artifact("cost-watchdog", "agent", "agents", "cost-watchdog.zip", "agents", "cost-watchdog"),
    layout.Artifact("dashboard-jobs", "dashboard-jobs", "dashboard", "jobs.zip", "dashboard", "jobs"),
    layout.Artifact("dashboard-web", "dashboard-web", "dashboard", "web.zip", "dashboard", "web"),
]
NAMES = [(a.build_dir, a.build_file) for a in ARTS]


def test_identical_builds_compare_clean(tmp_path):
    built, ref = built_pair(tmp_path, NAMES)
    report = rc.compare_builds(ARTS, built, ref, lambda b, r: [])
    assert report.ok and report.compared == 3


def test_a_byte_difference_fails(tmp_path):
    built, ref = built_pair(tmp_path, NAMES, change=("agents", "cost-watchdog.zip"))
    report = rc.compare_builds(ARTS, built, ref, lambda b, r: [])
    assert not report.ok
    assert any("cost-watchdog" in line for line in report.lines)


def test_the_web_zip_goes_through_its_comparer(tmp_path):
    built, ref = built_pair(tmp_path, NAMES, change=("dashboard", "web.zip"))
    report = rc.compare_builds(ARTS, built, ref, lambda b, r: [] )
    assert report.ok, "the web zip is compared after its named fields, not byte for byte"


def test_a_web_difference_beyond_the_named_fields_fails(tmp_path):
    built, ref = built_pair(tmp_path, NAMES)
    report = rc.compare_builds(ARTS, built, ref, lambda b, r: ["BUILD_ID differs"])
    assert not report.ok


def test_a_missing_reference_fails(tmp_path):
    built, ref = built_pair(tmp_path, NAMES)
    (ref / "dashboard" / "jobs.zip").unlink()
    assert not rc.compare_builds(ARTS, built, ref, lambda b, r: []).ok


def test_nothing_compared_fails(tmp_path):
    assert not rc.compare_builds([], tmp_path, tmp_path, lambda b, r: []).ok


# against-build as the mirror's rebuild gate calls it: the CLI has to fail closed on every way a
# comparison can be vacuous or wrong, not only the function underneath it.


def against_build_clone(tmp_path):
    """A clone whose dist/release holds every file its layout says a build holds (a real web zip, the
    rest placeholders), and a reference tree that is a copy of it."""
    clone = make_clone(tmp_path)
    release = clone / "dist" / "release"
    write_zip(web_stage(tmp_path / "built-stage", "one"), release / "dashboard" / "web.zip")
    for build_dir, names in layout.expected_build_files(clone).items():
        for name in names:
            if not (release / build_dir / name).exists():
                (release / build_dir / name).parent.mkdir(parents=True, exist_ok=True)
                (release / build_dir / name).write_bytes(f"placeholder {name}".encode())
    reference = tmp_path / "reference"
    shutil.copytree(release, reference)
    return clone, reference


def against_build(clone, reference):
    return rc.main(["against-build", "--clone", str(clone), "--reference", str(reference)])


@pytest.mark.parametrize("side", ["rebuild", "reference"])
def test_against_build_refuses_a_missing_dashboard_build(tmp_path, capsys, side):
    clone, reference = against_build_clone(tmp_path)
    root = clone / "dist" / "release" if side == "rebuild" else reference
    shutil.rmtree(root / "dashboard")
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert "FAIL dashboard-web: no " in out and f"FAIL {side}: {root / 'dashboard'} is not a directory" in out


def test_against_build_refuses_agents_only_builds_on_both_sides(tmp_path, capsys):
    """A public tree that lost the dashboard would build none, and a release handed no dashboard build
    has none to compare: both missing is a failure naming the dashboard, never a shorter comparison."""
    clone, reference = against_build_clone(tmp_path)
    shutil.rmtree(clone / "dist" / "release" / "dashboard")
    shutil.rmtree(reference / "dashboard")
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert "FAIL dashboard-web: no rebuilt file" in out and "FAIL dashboard-jobs: no rebuilt file" in out


def test_against_build_accepts_an_identical_reference(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    assert against_build(clone, reference) == 0
    assert "rebuilt 5 artifacts the same" in capsys.readouterr().out


def test_against_build_accepts_a_web_zip_that_differs_only_in_the_named_fields(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    write_zip(web_stage(tmp_path / "other-stage", "two"), reference / "dashboard" / "web.zip")
    assert against_build(clone, reference) == 0
    assert "OK   dashboard-web (after the named per-build fields)" in capsys.readouterr().out


def test_against_build_refuses_a_one_byte_difference_in_any_zip(tmp_path, capsys):
    for rel in ("agents/a1.zip", "dashboard/jobs.zip", "agents/functions/f1.zip"):
        clone, reference = against_build_clone(tmp_path / rel.replace("/", "-"))
        target = reference / rel
        data = target.read_bytes()
        target.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        assert against_build(clone, reference) == 1, rel
        out = capsys.readouterr().out
        assert "FAIL " in out and "NOT the same: 1 problem(s)" in out, rel


def test_against_build_refuses_a_web_zip_that_differs_beyond_the_named_fields(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    stage = web_stage(tmp_path / "other-stage", "one")
    (stage / "index.mjs").write_text("export const handler = 2;\n")
    write_zip(stage, reference / "dashboard" / "web.zip")
    assert against_build(clone, reference) == 1
    assert "FAIL dashboard-web: differs from the release's build" in capsys.readouterr().out


def test_against_build_refuses_a_web_zip_that_is_not_a_zip(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    (reference / "dashboard" / "web.zip").write_bytes(b"not a zip")
    assert against_build(clone, reference) == 1
    assert "FAIL dashboard-web: the web zip could not be compared" in capsys.readouterr().out


def test_against_build_refuses_a_web_zip_without_the_file_the_rules_name(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    stage = tmp_path / "bare-stage"
    stage.mkdir()
    (stage / "index.mjs").write_text("export const handler = 1;\n")
    write_zip(stage, reference / "dashboard" / "web.zip")
    assert against_build(clone, reference) == 1
    assert "FAIL dashboard-web: the web zip could not be compared" in capsys.readouterr().out


@pytest.mark.parametrize("rel", ["agents/a2.zip", "dashboard/web.zip", "dashboard/jobs.zip", "agents/functions/f1.zip"])
def test_against_build_refuses_an_artifact_missing_from_the_reference(tmp_path, capsys, rel):
    clone, reference = against_build_clone(tmp_path)
    (reference / rel).unlink()
    assert against_build(clone, reference) == 1
    assert "no reference build at" in capsys.readouterr().out


@pytest.mark.parametrize("rel", ["agents/a2.zip", "dashboard/web.zip", "dashboard/jobs.zip", "agents/functions/f1.zip"])
def test_against_build_refuses_an_artifact_missing_from_the_rebuild(tmp_path, capsys, rel):
    clone, reference = against_build_clone(tmp_path)
    (clone / "dist" / "release" / rel).unlink()
    assert against_build(clone, reference) == 1
    assert "no rebuilt file at" in capsys.readouterr().out


def test_against_build_refuses_an_empty_pair_of_trees(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    shutil.rmtree(clone / "dist" / "release")
    (clone / "dist" / "release").mkdir()
    shutil.rmtree(reference)
    reference.mkdir()
    assert against_build(clone, reference) == 1
    assert "no artifact was compared" in capsys.readouterr().out


def test_against_build_refuses_a_path_that_does_not_exist(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    assert against_build(clone, tmp_path / "no-such-reference") == 2
    assert "FAIL --reference" in capsys.readouterr().out
    assert against_build(tmp_path / "no-such-clone", reference) == 2
    assert "FAIL --clone" in capsys.readouterr().out
    shutil.rmtree(clone / "dist")
    assert against_build(clone, reference) == 2
    assert "FAIL the clone's dist/release" in capsys.readouterr().out


def test_against_build_refuses_a_clone_whose_layout_cannot_be_read(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    (clone / "agents.manifest.json").unlink()
    assert against_build(clone, reference) == 2
    assert "FAIL the clone's layout could not be read" in capsys.readouterr().out


def test_against_build_refuses_to_compare_a_tree_with_itself(tmp_path, capsys):
    clone, _ = against_build_clone(tmp_path)
    assert against_build(clone, clone / "dist" / "release") == 2
    assert "would prove nothing" in capsys.readouterr().out


def test_against_build_requires_both_paths(tmp_path):
    with pytest.raises(SystemExit) as e:
        rc.main(["against-build", "--clone", str(tmp_path)])
    assert e.value.code == 2


# The set of files each side holds is the layout's, exactly: the rebuild gate must not pass on a
# tree that carries something the signing never saw, or that lacks something it did.


def test_against_build_ignores_only_a_top_level_build_manifest(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    (clone / "dist" / "release" / "agents" / "build-manifest.json").write_text("{}")
    (reference / "agents" / "build-manifest.json").write_text('{"files": {}}')
    (reference / "dashboard" / "build-manifest.json").write_text("{}")
    assert against_build(clone, reference) == 0
    capsys.readouterr()
    (reference / "agents" / "functions" / "build-manifest.json").write_text("{}")
    assert against_build(clone, reference) == 1
    assert "functions/build-manifest.json" in capsys.readouterr().out


@pytest.mark.parametrize("side", ["rebuild", "reference"])
@pytest.mark.parametrize("extra", ["agents/rogue.zip", "agents/a1.zip.extra", "dashboard/web-extra.zip", "agents/functions/f2.zip", "dashboard/stray/x"])
def test_against_build_refuses_a_file_the_layout_does_not_name_on_either_side(tmp_path, capsys, side, extra):
    clone, reference = against_build_clone(tmp_path)
    root = clone / "dist" / "release" if side == "rebuild" else reference
    (root / extra).parent.mkdir(parents=True, exist_ok=True)
    (root / extra).write_bytes(b"not in the signed set")
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert f"FAIL {side}: " in out and Path(extra).name in out and "which the layout does not name" in out


@pytest.mark.parametrize("side", ["rebuild", "reference"])
@pytest.mark.parametrize("rel", ["agents/a1.zip.sha256", "agents/a2.zip.cdx.json", "dashboard/web-assets.zip", "agents/functions/f1.zip.cdx.json"])
def test_against_build_refuses_a_file_the_layout_names_missing_from_either_side(tmp_path, capsys, side, rel):
    clone, reference = against_build_clone(tmp_path)
    root = clone / "dist" / "release" if side == "rebuild" else reference
    (root / rel).unlink()
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert f"FAIL {side}: " in out and Path(rel).name in out and "which the layout names" in out


@pytest.mark.parametrize("side", ["rebuild", "reference"])
def test_against_build_refuses_a_build_directory_that_is_missing(tmp_path, capsys, side):
    clone, reference = against_build_clone(tmp_path)
    root = clone / "dist" / "release" if side == "rebuild" else reference
    shutil.rmtree(root / "agents")
    assert against_build(clone, reference) == 1
    assert f"FAIL {side}: {root / 'agents'} is not a directory" in capsys.readouterr().out


# A symlink compares equal to whatever it points at: an artifact that is one, or one that sits in a
# symlinked directory, proves nothing about what the rebuild wrote.


def test_compare_builds_refuses_an_artifact_that_is_a_symlink_to_the_reference(tmp_path):
    built, ref = built_pair(tmp_path, NAMES)
    (built / "agents" / "cost-watchdog.zip").unlink()
    (built / "agents" / "cost-watchdog.zip").symlink_to(ref / "agents" / "cost-watchdog.zip")
    report = rc.compare_builds(ARTS, built, ref, lambda b, r: [])
    assert not report.ok
    assert any("cost-watchdog" in line and "symlink" in line for line in report.lines)


def test_compare_builds_refuses_a_symlinked_artifact_directory_on_either_side(tmp_path):
    for side in ("built", "ref"):
        built, ref = built_pair(tmp_path / side, NAMES)
        root = built if side == "built" else ref
        other = ref if side == "built" else built
        shutil.rmtree(root / "agents")
        (root / "agents").symlink_to(other / "agents", target_is_directory=True)
        report = rc.compare_builds(ARTS, built, ref, lambda b, r: [])
        assert not report.ok, side
        assert any("cost-watchdog" in line and "symlink" in line for line in report.lines), side


def test_against_build_refuses_a_symlinked_artifact(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    rebuilt = clone / "dist" / "release" / "agents" / "a1.zip"
    rebuilt.unlink()
    rebuilt.symlink_to(reference / "agents" / "a1.zip")
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert f"FAIL a1: {rebuilt} is a symlink" in out and f"FAIL rebuild: {rebuilt} is a symlink" in out


def test_against_build_refuses_a_symlinked_artifact_in_the_reference(tmp_path, capsys):
    clone, reference = against_build_clone(tmp_path)
    kept = tmp_path / "elsewhere.zip"
    kept.write_bytes((reference / "dashboard" / "jobs.zip").read_bytes())
    (reference / "dashboard" / "jobs.zip").unlink()
    (reference / "dashboard" / "jobs.zip").symlink_to(kept)
    assert against_build(clone, reference) == 1
    assert "FAIL dashboard-jobs: " in capsys.readouterr().out


@pytest.mark.parametrize("sub", ["agents", "dashboard", "agents/functions"])
def test_against_build_refuses_a_symlinked_artifact_directory(tmp_path, capsys, sub):
    clone, reference = against_build_clone(tmp_path)
    rebuilt = clone / "dist" / "release" / sub
    real = tmp_path / "real-copy"
    shutil.copytree(rebuilt, real)
    shutil.rmtree(rebuilt)
    rebuilt.symlink_to(real, target_is_directory=True)
    assert against_build(clone, reference) == 1
    out = capsys.readouterr().out
    assert f"FAIL rebuild: {rebuilt} is a symlink" in out


# An unreadable file is a failure for that artifact, and the run still reaches its summary.


@pytest.mark.skipif(hasattr(os, "geteuid") and os.geteuid() == 0, reason="root reads a mode 000 file")
@pytest.mark.parametrize("side", ["rebuild", "reference"])
def test_against_build_reports_an_unreadable_file_and_goes_on(tmp_path, capsys, side):
    clone, reference = against_build_clone(tmp_path)
    root = clone / "dist" / "release" if side == "rebuild" else reference
    target = root / "agents" / "a1.zip"
    target.chmod(0)
    try:
        assert against_build(clone, reference) == 1
    finally:
        target.chmod(0o644)
    out = capsys.readouterr().out
    assert "FAIL a1: a build file could not be read" in out
    assert "OK   a2:" in out and "OK   dashboard-jobs:" in out
    assert "NOT the same: 1 problem(s)" in out
