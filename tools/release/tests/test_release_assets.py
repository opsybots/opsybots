# SPDX-License-Identifier: BUSL-1.1
"""release_assets.py: what a public GitHub Release carries beside its notes (G spec 4.8 rule 4)."""

import hashlib
import json
import urllib.error
from pathlib import Path

import pytest

import record as release_record  # the test file's own `record` builds a fake record
import release_assets

BASE = "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com"
SBOM = b'{"bomFormat": "CycloneDX"}'


def sha(body):
    return hashlib.sha256(body).hexdigest()


def record(region, sboms, version="v1.0.0"):
    return {
        "version": version,
        "region": region,
        "artifacts": [
            {"name": name, "kind": "agent", "sbom": {"key": f"agents/{version}/{name}.zip.cdx.json", "sha256": digest}}
            for name, digest in sboms
        ]
        + [{"name": "onboarding", "kind": "template"}],
    }


def raw(rec):
    return json.dumps(rec).encode()


def good(version="v1.0.0"):
    """The us-east-1 record lists one SBOM; eu-west-1's has none (its signed zips differ, its SBOM list is not used)."""
    return {
        "us-east-1": raw(record("us-east-1", [("a1", sha(SBOM))], version)),
        "eu-west-1": raw(record("eu-west-1", [], version)),
    }


def serving(body=SBOM):
    return lambda url: body


def nothing_written(out: Path):
    return not out.exists() or not any(out.iterdir())


def test_every_regions_record_and_every_sbom_is_planned():
    plan = release_assets.plan_assets("v1.0.0", {"us-east-1": record("us-east-1", [("a1", "f" * 64)]), "eu-west-1": record("eu-west-1", [])})
    names = [n for n, _, _ in plan]
    assert names == ["v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json", "a1.cdx.json"]
    assert plan[-1] == ("a1.cdx.json", "agents/v1.0.0/a1.zip.cdx.json", "f" * 64)
    assert plan[0] == ("v1.0.0.eu-west-1.json", "releases/v1.0.0.json", None)


def art(name, kind, key=None, digest="f" * 64, version="v1.0.0"):
    """One record artifact with an SBOM of the layout's own key shape (a function's, a dashboard bundle's)."""
    where = {"agent": "agents", "function": "functions", "dashboard-web": "dashboard", "dashboard-jobs": "dashboard"}[kind]
    return {"name": name, "kind": kind, "sbom": {"key": key or f"{where}/{version}/{name}.zip.cdx.json", "sha256": digest}}


def mixed_record(region="us-east-1", version="v1.0.0"):
    """What a whole release lists: an agent, a function, both dashboard bundles, and the unsigned artifacts."""
    return {
        "version": version,
        "region": region,
        "artifacts": [
            art("a1", "agent", version=version),
            art("fn1", "function", version=version),
            art("dashboard-web", "dashboard-web", f"dashboard/{version}/web.zip.cdx.json", "e" * 64, version),
            art("dashboard-jobs", "dashboard-jobs", f"dashboard/{version}/jobs.zip.cdx.json", "d" * 64, version),
            {"name": "dashboard-assets", "kind": "dashboard-assets"},
            {"name": "onboarding", "kind": "template"},
        ],
    }


def test_sbom_entries_return_each_artifacts_kind_with_its_name_key_and_hash():
    entries = release_assets.sbom_entries("v1.0.0", mixed_record())
    assert entries == [
        ("a1", "agent", "agents/v1.0.0/a1.zip.cdx.json", "f" * 64),
        ("fn1", "function", "functions/v1.0.0/fn1.zip.cdx.json", "f" * 64),
        ("dashboard-web", "dashboard-web", "dashboard/v1.0.0/web.zip.cdx.json", "e" * 64),
        ("dashboard-jobs", "dashboard-jobs", "dashboard/v1.0.0/jobs.zip.cdx.json", "d" * 64),
    ]


def test_a_record_whose_artifacts_name_their_licences_is_read_as_before():
    """Each artifact entry carries a `license` string; nothing here reads it, and nothing may trip on it."""
    licensed = mixed_record()
    for a in licensed["artifacts"]:
        a["license"] = "LicenseRef-Opsybots-Commercial" if a["kind"].startswith("dashboard") else "BUSL-1.1"
    assert licensed != mixed_record()
    assert release_assets.sbom_entries("v1.0.0", licensed) == release_assets.sbom_entries("v1.0.0", mixed_record())
    assert release_assets.plan_assets("v1.0.0", {"us-east-1": licensed, "eu-west-1": mixed_record("eu-west-1")}) == release_assets.plan_assets(
        "v1.0.0", {"us-east-1": mixed_record(), "eu-west-1": mixed_record("eu-west-1")}
    )


def test_the_public_kinds_are_what_this_repository_builds():
    assert release_assets.PUBLIC_SOURCE_KINDS == ("agent", "function")


def test_the_dashboards_sboms_are_not_attached():
    """A9: the dashboard's source is not in the public repository, so its Release carries the SBOMs of the
    agents and the functions, and the region records (which describe the whole release)."""
    plan = release_assets.plan_assets("v1.0.0", {"us-east-1": mixed_record(), "eu-west-1": mixed_record("eu-west-1")})
    assert plan == [
        ("v1.0.0.eu-west-1.json", "releases/v1.0.0.json", None),
        ("v1.0.0.us-east-1.json", "releases/v1.0.0.json", None),
        ("a1.cdx.json", "agents/v1.0.0/a1.zip.cdx.json", "f" * 64),
        ("fn1.cdx.json", "functions/v1.0.0/fn1.zip.cdx.json", "f" * 64),
    ]
    assert not [n for n, _, _ in plan if n.startswith("dashboard-")]


def test_the_dashboards_sboms_are_not_fetched_or_written(tmp_path):
    body = {"agents/v1.0.0/a1.zip.cdx.json": SBOM, "functions/v1.0.0/fn1.zip.cdx.json": SBOM}
    rec = mixed_record()
    rec["artifacts"][0]["sbom"]["sha256"] = rec["artifacts"][1]["sbom"]["sha256"] = sha(SBOM)
    asked = []

    def fetch(url):
        asked.append(url)
        return body[url.removeprefix(BASE + "/")]

    written = release_assets.write_assets("v1.0.0", {"us-east-1": raw(rec), "eu-west-1": raw(mixed_record("eu-west-1"))}, tmp_path, fetch)
    assert sorted(p.name for p in written) == sorted(p.name for p in tmp_path.iterdir()) == ["a1.cdx.json", "fn1.cdx.json", "v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json"]
    assert asked == [f"{BASE}/agents/v1.0.0/a1.zip.cdx.json", f"{BASE}/functions/v1.0.0/fn1.zip.cdx.json"]
    assert (tmp_path / "v1.0.0.us-east-1.json").read_bytes() == raw(rec), "the record stays whole, dashboard entries included"


@pytest.mark.parametrize(
    "sbom, match",
    [
        ({"key": "dashboard/v0.9.0/web.zip.cdx.json", "sha256": "e" * 64}, "dashboard-web: its sbom key"),
        ({"key": "dashboard/../v1.0.0/web.zip.cdx.json", "sha256": "e" * 64}, "dashboard-web: its sbom key"),
        ({"key": "dashboard/v1.0.0/web.zip", "sha256": "e" * 64}, "dashboard-web: its sbom key"),
        ({"key": "dashboard/v1.0.0/web.zip.cdx.json", "sha256": "E" * 64}, "dashboard-web: its sbom sha256"),
        ({"key": "dashboard/v1.0.0/web.zip.cdx.json"}, "dashboard-web: its sbom is not an object"),
        (None, "dashboard-web: its sbom is not an object"),
    ],
)
def test_a_malformed_dashboard_sbom_entry_still_refuses(tmp_path, sbom, match):
    """The dashboard's SBOM is not attached, but the record is still checked whole: a bad entry is a bad record."""
    rec = mixed_record()
    rec["artifacts"][2]["sbom"] = sbom
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.write_assets("v1.0.0", {"us-east-1": raw(rec), "eu-west-1": raw(mixed_record("eu-west-1"))}, tmp_path, serving())
    assert nothing_written(tmp_path)


MISSING = object()


def kind_dropped(kind):
    """The us-east-1 record whose dashboard-web artifact carries its SBOM but this kind (absent when `kind` is MISSING)."""
    rec = mixed_record()
    if kind is MISSING:
        del rec["artifacts"][2]["kind"]
    else:
        rec["artifacts"][2]["kind"] = kind
    return rec


@pytest.mark.parametrize(
    "kind",
    [MISSING, None, "", "dashboard", "dashboard-web2", "template", "dashboard-assets", ["agent"]],
    ids=["missing", "null", "empty", "unknown", "unknown-lookalike", "template", "dashboard-assets", "list"],
)
def test_an_artifact_with_an_sbom_and_no_signed_kind_refuses(tmp_path, kind):
    """The filter must not drop an SBOM silently: an SBOM is only recorded for a signed artifact, so a missing,
    unknown or unsigned kind beside one is an anomaly, and the run stops."""
    rec = kind_dropped(kind)
    match = "dashboard-web: an artifact with an sbom has the kind .*, not a signed kind"
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.write_assets("v1.0.0", {"us-east-1": raw(rec), "eu-west-1": raw(mixed_record("eu-west-1"))}, tmp_path, serving())
    assert nothing_written(tmp_path)


def test_every_signed_kind_is_either_attached_or_deliberately_not():
    """A new signed kind must be decided here: attached to a Release (PUBLIC_SOURCE_KINDS) or kept in the buckets."""
    assert set(release_record.SIGNED_KINDS) == set(release_assets.PUBLIC_SOURCE_KINDS) | {"dashboard-web", "dashboard-jobs"}


def test_a_dashboard_name_that_cannot_be_a_file_name_still_refuses():
    rec = mixed_record()
    rec["artifacts"][3]["name"] = "../dashboard-jobs"
    with pytest.raises(release_assets.AssetError, match="cannot be a file name"):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})


def test_a_signed_dashboard_artifact_without_an_sbom_still_refuses():
    rec = mixed_record()
    del rec["artifacts"][2]["sbom"]
    with pytest.raises(release_assets.AssetError, match="dashboard-web: a signed artifact"):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})


def test_a_dashboard_artifact_listed_twice_still_refuses():
    rec = mixed_record()
    rec["artifacts"].append(rec["artifacts"][2])
    with pytest.raises(release_assets.AssetError, match="dashboard-web twice"):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})


def test_only_the_us_east_1_record_names_the_sboms():
    plan = release_assets.plan_assets("v1.0.0", {"us-east-1": record("us-east-1", []), "eu-west-1": record("eu-west-1", [("a1", "f" * 64)])})
    assert [n for n, _, _ in plan] == ["v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json"]


def test_a_sbom_with_the_wrong_hash_fails(tmp_path):
    records = {"us-east-1": raw(record("us-east-1", [("a1", "0" * 64)]))}
    with pytest.raises(release_assets.AssetError, match="a1"):
        release_assets.write_assets("v1.0.0", records, tmp_path, serving())
    assert nothing_written(tmp_path), "the record must not be left behind by a failed SBOM"


def test_good_assets_are_written(tmp_path):
    written = release_assets.write_assets("v1.0.0", good(), tmp_path, serving())
    assert (tmp_path / "a1.cdx.json").read_bytes() == SBOM
    assert (tmp_path / "v1.0.0.us-east-1.json").is_file()
    assert (tmp_path / "v1.0.0.eu-west-1.json").is_file()
    assert sorted(p.name for p in written) == sorted(p.name for p in tmp_path.iterdir()) == ["a1.cdx.json", "v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json"]


def test_the_sbom_is_fetched_from_the_us_east_1_bucket(tmp_path):
    seen = []

    def fetch(url):
        seen.append(url)
        return SBOM

    release_assets.write_assets("v1.0.0", good(), tmp_path, fetch)
    assert seen == [f"{BASE}/agents/v1.0.0/a1.zip.cdx.json"]


def test_a_record_is_written_with_the_bytes_its_bucket_served(tmp_path):
    """Row 19: a reader matches an asset's sha256 to the bucket object's, so the bytes must not be re-serialised."""
    odd = json.dumps(record("us-east-1", [("a1", sha(SBOM))]), indent=4, sort_keys=True).encode()
    odd = odd.replace(b'": ', b'" :  ') + b"\n\n\t "  # odd spacing and trailing whitespace
    assert odd != json.dumps(json.loads(odd), indent=2).encode() + b"\n"
    other = b'{"region":"eu-west-1",   "artifacts":[],"version":"v1.0.0"}'  # keys in another order, no spaces
    release_assets.write_assets("v1.0.0", {"us-east-1": odd, "eu-west-1": other}, tmp_path, serving())
    assert (tmp_path / "v1.0.0.us-east-1.json").read_bytes() == odd
    assert (tmp_path / "v1.0.0.eu-west-1.json").read_bytes() == other
    assert sha((tmp_path / "v1.0.0.us-east-1.json").read_bytes()) == sha(odd)


@pytest.mark.parametrize(
    "tamper, match",
    [
        (lambda rec: {**rec, "version": "v0.9.0"}, "names 'v0.9.0'"),
        (lambda rec: {k: v for k, v in rec.items() if k != "version"}, "names None"),
        (lambda rec: {**rec, "region": "eu-west-1"}, "names the region 'eu-west-1'"),
        (lambda rec: {k: v for k, v in rec.items() if k != "artifacts"}, "no artifacts list"),
        (lambda rec: {**rec, "artifacts": {"a1": {}}}, "no artifacts list"),
        (lambda rec: {**rec, "artifacts": ["a1"]}, "not an object with a name"),
        (lambda rec: {**rec, "artifacts": [{"kind": "agent"}]}, "not an object with a name"),
        (lambda rec: {**rec, "artifacts": rec["artifacts"] + rec["artifacts"][:1]}, "a1 twice"),
        (lambda rec: {**rec, "artifacts": [{"name": "a1", "kind": "agent"}]}, "a1: a signed artifact"),
        (lambda rec: {**rec, "artifacts": [{"name": "a1", "kind": "agent", "sbom": None}]}, "a1: its sbom is not an object"),
        (lambda rec: {**rec, "artifacts": [{"name": "a1", "kind": "agent", "sbom": {"key": "agents/v1.0.0/a1.zip.cdx.json"}}]}, "a1: its sbom is not an object"),
        (lambda rec: {**rec, "artifacts": [{"name": "a1", "kind": "agent", "sbom": {"key": "agents/v1.0.0/a1.zip.cdx.json", "sha256": "ABC"}}]}, "not a lowercase sha256"),
        (lambda rec: {**rec, "artifacts": [{"name": "a1", "kind": "agent", "sbom": {"key": "agents/v1.0.0/a1.zip.cdx.json", "sha256": "F" * 64}}]}, "not a lowercase sha256"),
        (lambda rec: {**rec, "artifacts": [{"name": "../a1", "kind": "agent", "sbom": {"key": "agents/v1.0.0/a1.zip.cdx.json", "sha256": "f" * 64}}]}, "cannot be a file name"),
        (lambda rec: {**rec, "artifacts": [{"name": "a/1", "kind": "agent", "sbom": {"key": "agents/v1.0.0/a1.zip.cdx.json", "sha256": "f" * 64}}]}, "cannot be a file name"),
    ],
)
def test_a_malformed_us_east_1_record_stops_the_run_and_writes_nothing(tmp_path, tamper, match):
    rec = tamper(record("us-east-1", [("a1", sha(SBOM))]))
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.write_assets("v1.0.0", {"us-east-1": raw(rec), "eu-west-1": raw(record("eu-west-1", []))}, tmp_path, serving())
    assert nothing_written(tmp_path)


@pytest.mark.parametrize(
    "key",
    [
        "../../agents/v1.0.0/a1.zip.cdx.json",
        "/agents/v1.0.0/a1.zip.cdx.json",
        "agents/v0.9.0/a1.zip.cdx.json",
        "agents/v1.0.0/a1.zip.cdx.json?x=1",
        "agents/v1.0.0/../v0.9.0/a1.zip.cdx.json",
        "agents/v1.0.0/a1.zip",
        "https://evil.example/agents/v1.0.0/a1.zip.cdx.json",
        "",
    ],
)
def test_an_sbom_key_that_is_not_a_key_of_this_release_is_refused_before_any_fetch(tmp_path, key):
    rec = record("us-east-1", [])
    rec["artifacts"][:0] = [{"name": "a1", "kind": "agent", "sbom": {"key": key, "sha256": sha(SBOM)}}]
    calls = []
    with pytest.raises(release_assets.AssetError, match="a1: its sbom key"):
        release_assets.write_assets("v1.0.0", {"us-east-1": raw(rec)}, tmp_path, lambda url: calls.append(url) or SBOM)
    assert calls == []
    assert nothing_written(tmp_path)


@pytest.mark.parametrize(
    "body, match",
    [
        (b"not json", "us-east-1: the record is not JSON"),
        (b"", "us-east-1: the record is not JSON"),
        (b"\xff\xfe", "us-east-1: the record is not JSON"),
        (b"[]", "us-east-1: the record is not a JSON object"),
        (b"null", "us-east-1: the record is not a JSON object"),
    ],
)
def test_a_record_that_is_not_a_json_object_stops_the_run(tmp_path, body, match):
    with pytest.raises(release_assets.AssetError, match=match):
        release_assets.write_assets("v1.0.0", {"us-east-1": body, "eu-west-1": raw(record("eu-west-1", []))}, tmp_path, serving())
    assert nothing_written(tmp_path)


@pytest.mark.parametrize("region", ["eu-west-1", "ap-northeast-1"])
def test_another_regions_record_for_a_different_version_stops_the_run(tmp_path, region):
    bad = good()
    bad[region] = raw(record(region, [], "v0.9.0"))
    with pytest.raises(release_assets.AssetError, match=f"{region}: the record names 'v0.9.0', not v1.0.0"):
        release_assets.write_assets("v1.0.0", bad, tmp_path, serving())
    assert nothing_written(tmp_path)


def test_a_missing_us_east_1_record_stops_the_run(tmp_path):
    with pytest.raises(release_assets.AssetError, match="no us-east-1 record"):
        release_assets.write_assets("v1.0.0", {"eu-west-1": raw(record("eu-west-1", []))}, tmp_path, serving())
    assert nothing_written(tmp_path)
    with pytest.raises(release_assets.AssetError, match="no us-east-1 record"):
        release_assets.write_assets("v1.0.0", {}, tmp_path, serving())


def test_an_sbom_that_cannot_be_fetched_stops_the_run_and_writes_nothing(tmp_path):
    def fetch(url):
        raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)

    with pytest.raises(release_assets.AssetError, match="a1.cdx.json: cannot fetch"):
        release_assets.write_assets("v1.0.0", good(), tmp_path, fetch)
    assert nothing_written(tmp_path)


def test_an_artifact_listed_twice_is_refused():
    rec = record("us-east-1", [("a1", "f" * 64)])
    rec["artifacts"].append({"name": "a1", "kind": "template"})  # the same artifact name twice, one without an SBOM
    with pytest.raises(release_assets.AssetError, match="a1 twice"):
        release_assets.plan_assets("v1.0.0", {"us-east-1": rec})


def test_two_sboms_whose_names_differ_only_in_case_are_refused():
    """On a case-insensitive filesystem the second would overwrite the first."""
    with pytest.raises(release_assets.AssetError, match="share a file name"):
        release_assets.plan_assets("v1.0.0", {"us-east-1": record("us-east-1", [("a1", "f" * 64), ("A1", "e" * 64)])})


def test_a_failed_run_leaves_no_directory_it_created(tmp_path):
    out = tmp_path / "new" / "assets"
    with pytest.raises(release_assets.AssetError):
        release_assets.write_assets("v1.0.0", {"us-east-1": raw(record("us-east-1", [("a1", "0" * 64)]))}, out, serving())
    assert not out.exists()


def test_an_output_directory_that_holds_files_is_refused(tmp_path):
    (tmp_path / "stale.json").write_text("{}")
    fetched = []
    with pytest.raises(release_assets.AssetError, match="empty directory"):
        release_assets.write_assets("v1.0.0", good(), tmp_path, lambda url: fetched.append(url) or SBOM)
    assert sorted(p.name for p in tmp_path.iterdir()) == ["stale.json"]


def test_an_output_path_that_is_a_file_is_refused(tmp_path):
    target = tmp_path / "assets"
    target.write_text("not a directory")
    with pytest.raises(release_assets.AssetError, match="empty directory"):
        release_assets.write_assets("v1.0.0", good(), target, serving())
    assert target.read_text() == "not a directory"


def test_a_write_that_fails_part_way_takes_back_what_it_wrote(tmp_path, monkeypatch):
    out = tmp_path / "assets"
    real = Path.write_bytes
    calls = []

    def flaky(self, data):
        calls.append(self.name)
        if len(calls) == 2:
            real(self, data[:3])  # a half-written file, then the disk fills
            raise OSError(28, "No space left on device")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", flaky)
    with pytest.raises(release_assets.AssetError, match="cannot write"):
        release_assets.write_assets("v1.0.0", good(), out, serving())
    assert len(calls) == 2
    assert not out.exists()


def test_a_failed_write_into_an_existing_empty_directory_leaves_it_empty(tmp_path, monkeypatch):
    real = Path.write_bytes
    calls = []

    def flaky(self, data):
        calls.append(self.name)
        if len(calls) == 3:
            raise OSError(28, "No space left on device")
        return real(self, data)

    monkeypatch.setattr(Path, "write_bytes", flaky)
    with pytest.raises(release_assets.AssetError, match="cannot write"):
        release_assets.write_assets("v1.0.0", good(), tmp_path, serving())
    assert tmp_path.is_dir() and list(tmp_path.iterdir()) == []


# main: the argument checks, the manifest's regions, and the exit codes


@pytest.fixture
def site(tmp_path, monkeypatch):
    """A fake bucket site and a repository whose manifest names two home regions; fetch_bytes is the fake."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "agents.manifest.json").write_text(json.dumps({"homeRegions": ["us-east-1", "eu-west-1"], "agents": []}))
    monkeypatch.setattr(release_assets, "REPO", repo)
    objects = {
        "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/releases/v1.0.0.json": good()["us-east-1"],
        "https://opsybots-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/releases/v1.0.0.json": good()["eu-west-1"],
        f"{BASE}/agents/v1.0.0/a1.zip.cdx.json": SBOM,
    }
    asked = []

    def fetch(url):
        asked.append(url)
        if url not in objects:
            raise urllib.error.HTTPError(url, 403, "Forbidden", {}, None)
        return objects[url]

    monkeypatch.setattr(release_assets, "fetch_bytes", fetch)
    return objects, asked


def test_main_writes_every_regions_record_and_the_sboms(site, tmp_path, capsys):
    objects, asked = site
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 0
    assert sorted(p.name for p in out.iterdir()) == ["a1.cdx.json", "v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json"]
    assert capsys.readouterr().out.split() == [str(out / n) for n in ("v1.0.0.eu-west-1.json", "v1.0.0.us-east-1.json", "a1.cdx.json")]
    assert len(asked) == 3
    for name, url in (("v1.0.0.us-east-1.json", asked[0]), ("v1.0.0.eu-west-1.json", asked[1])):
        assert (out / name).read_bytes() == objects[url]


def test_main_writes_the_bytes_the_buckets_served(site, tmp_path):
    objects, _ = site
    url = "https://opsybots-artifacts-us-east-1.s3.us-east-1.amazonaws.com/releases/v1.0.0.json"
    served = b"\n" + json.dumps(json.loads(objects[url]), indent=7, sort_keys=True).encode() + b"   \n"
    objects[url] = served
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 0
    assert (out / "v1.0.0.us-east-1.json").read_bytes() == served


def test_main_fails_when_a_regions_record_cannot_be_fetched(site, tmp_path, capsys):
    objects, _ = site
    del objects["https://opsybots-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/releases/v1.0.0.json"]
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "eu-west-1: cannot fetch the record" in capsys.readouterr().err
    assert nothing_written(out)


def test_main_fails_when_a_regions_record_is_for_another_version(site, tmp_path, capsys):
    objects, _ = site
    objects["https://opsybots-artifacts-eu-west-1.s3.eu-west-1.amazonaws.com/releases/v1.0.0.json"] = raw(record("eu-west-1", [], "v0.9.0"))
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "eu-west-1: the record names 'v0.9.0'" in capsys.readouterr().err
    assert nothing_written(out)


def test_main_fails_on_an_sbom_whose_hash_differs(site, tmp_path, capsys):
    objects, _ = site
    objects[f"{BASE}/agents/v1.0.0/a1.zip.cdx.json"] = SBOM + b" "
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "a1.cdx.json: fetched" in capsys.readouterr().err
    assert nothing_written(out)


def test_main_fails_when_an_sbom_is_missing(site, tmp_path, capsys):
    objects, _ = site
    del objects[f"{BASE}/agents/v1.0.0/a1.zip.cdx.json"]
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "a1.cdx.json: cannot fetch" in capsys.readouterr().err
    assert nothing_written(out)


def test_main_fails_when_the_manifest_names_no_us_east_1(site, tmp_path, capsys):
    (release_assets.REPO / "agents.manifest.json").write_text(json.dumps({"homeRegions": ["eu-west-1"]}))
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "no us-east-1 record" in capsys.readouterr().err
    assert nothing_written(out)


@pytest.mark.parametrize("manifest", ["{}", '{"homeRegions": []}', '{"homeRegions": [1]}', "not json"])
def test_main_fails_on_a_manifest_without_home_regions(site, tmp_path, capsys, manifest):
    (release_assets.REPO / "agents.manifest.json").write_text(manifest)
    out = tmp_path / "out"
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert capsys.readouterr().err.startswith("release_assets:")
    assert nothing_written(out)


@pytest.mark.parametrize("version", ["1.0.0", "v1.0", "v1.0.0-rc1", "v01.0.0", "latest", "../v1.0.0"])
def test_main_refuses_a_version_that_is_not_canonical_before_fetching(site, tmp_path, version):
    _, asked = site
    assert release_assets.main(["--version", version, "--out", str(tmp_path / "out")]) == 2
    assert asked == []
    assert nothing_written(tmp_path / "out")


def test_main_refuses_an_output_directory_that_holds_files(site, tmp_path, capsys):
    out = tmp_path / "out"
    out.mkdir()
    (out / "stale.json").write_text("{}")
    assert release_assets.main(["--version", "v1.0.0", "--out", str(out)]) == 1
    assert "empty directory" in capsys.readouterr().err
    assert sorted(p.name for p in out.iterdir()) == ["stale.json"]
