# SPDX-License-Identifier: BUSL-1.1
import copy

import pytest

import record

COMMIT = "a" * 40


DASHBOARD_LICENSE = "LicenseRef-Opsybots-Commercial"


def artifact(name="cost-watchdog", kind="agent", region_sha="s1", job="job-1"):
    a = {
        "name": name, "kind": kind, "key": f"agents/v1.0.0/{name}.zip", "bytes": 10, "unsignedSha256": "u1", "sha256": region_sha,
        "license": DASHBOARD_LICENSE if kind.startswith("dashboard") else "BUSL-1.1",
    }
    if kind in record.SIGNED_KINDS:
        a.update({"unsignedKey": f"agents/v1.0.0/{name}.unsigned.zip", "signingJobId": job, "sbom": {"key": "k", "sha256": "x"}})
    else:
        a["sha256"] = a["unsignedSha256"]
    return a


def rec(version="v1.0.0", released_at="2027-01-15T16:04:11Z", first="2027-01-15", kind="feature", advisories=(), region="us-east-1", sha="s1", job="job-1", attempt=1, **kw):
    return record.build_record(
        version=version, released_at=released_at, line_first_released_on=first, kind=kind,
        advisories=list(advisories), commit=COMMIT, run_id=37254000000, run_attempt=attempt,
        notes_markdown="notes\n", region=region, bucket="public",
        profile_version_arn=f"arn:aws:signer:{region}:111122223333:/signing-profiles/opsybots_release_1/v",
        artifacts=[artifact(region_sha=sha, job=job), artifact("onboarding.yaml", "template")], **kw,
    )


def test_a_record_carries_the_fields_of_spec_4_6():
    # Every record publish writes carries the licence, so the list is the one with `license` in it.
    r = rec(license={"spdx": "BUSL-1.1", "changeDate": "2029-01-15", "changeLicense": "Apache-2.0"})
    assert list(r) == [
        "schema", "version", "line", "lts", "lineFirstReleasedOn", "releasedOn", "releasedAt", "kind",
        "advisories", "commit", "license", "runId", "runAttempt", "notesMarkdown", "region", "bucket",
        "signingProfileVersionArn", "artifacts",
    ]
    assert r["line"] == "1.0" and r["lts"] is True and r["releasedOn"] == "2027-01-15"


def test_a_break_glass_record_has_no_run():
    r = record.build_record(
        version="v1.0.1", released_at="2027-02-01T00:00:00Z", line_first_released_on="2027-01-15", kind="maintenance",
        advisories=[], commit=COMMIT, run_id=None, run_attempt=None, notes_markdown="n\n", region="us-east-1",
        bucket="public", profile_version_arn="arn", artifacts=[],
    )
    assert "runId" not in r and "runAttempt" not in r


def test_a_line_start_must_carry_its_own_release_date():
    with pytest.raises(ValueError, match="must be its own release date"):
        rec(first="2027-01-14")


def test_unsigned_artifacts_carry_no_signing_fields_and_one_hash():
    bad = artifact("web-assets", "dashboard-assets")
    bad["signingJobId"] = "x"
    with pytest.raises(ValueError, match="carries signing fields"):
        record.build_record(version="v1.0.0", released_at="2027-01-15T00:00:00Z", line_first_released_on="2027-01-15", kind="feature", advisories=[], commit=COMMIT, run_id=1, run_attempt=1, notes_markdown="n", region="r", bucket="public", profile_version_arn="a", artifacts=[bad])


def test_regions_may_differ_only_in_their_own_fields():
    east, west = rec(region="us-east-1", sha="s1", job="j1"), rec(region="eu-west-1", sha="s2", job="j2", attempt=2)
    assert record.disagreements(east, [west]) == []
    other = rec(region="eu-west-1")
    other["notesMarkdown"] = "different\n"
    assert record.disagreements(east, [other]) == ["the eu-west-1 record of v1.0.0 differs from this one"]


def security_patch():
    return rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="security", advisories=["OPSYBOTS-2027-001"])


def _set(key, value):
    def change(r):
        r[key] = value

    return change


def _in_artifact(index, key, value):
    def change(r):
        r["artifacts"][index][key] = value

    return change


def _as_maintenance(r):
    r["kind"], r["advisories"] = "maintenance", []


def _unsigned_hash(index):
    def change(r):
        r["artifacts"][index]["unsignedSha256"] = "u2"
        r["artifacts"][index]["sha256"] = "u2"

    return change


# Fields every region must agree on: changing any one of them is exactly one disagreement.
AGREED = {
    "commit": _set("commit", "b" * 40),
    "kind and advisories": _as_maintenance,
    "advisory id": _set("advisories", ["OPSYBOTS-2027-002"]),
    "releasedAt": _set("releasedAt", "2027-03-01T11:00:00Z"),
    "runId": _set("runId", 1),
    "lineFirstReleasedOn": _set("lineFirstReleasedOn", "2027-01-16"),
    "notesMarkdown": _set("notesMarkdown", "different\n"),
    "artifact name": _in_artifact(0, "name", "iam-auditor"),
    "artifact kind": _in_artifact(0, "kind", "function"),
    "template name": _in_artifact(1, "name", "onboarding-2.yaml"),
    "artifact key": _in_artifact(0, "key", "agents/v1.0.1/cost-watchdog.zip"),
    "template key": _in_artifact(1, "key", "templates/onboarding-2.yaml"),
    "artifact unsignedKey": _in_artifact(0, "unsignedKey", "agents/v1.0.1/cost-watchdog.other.zip"),
    "artifact sbom": _in_artifact(0, "sbom", {"key": "other", "sha256": "x"}),
    "artifact license": _in_artifact(0, "license", DASHBOARD_LICENSE),
    "template license": _in_artifact(1, "license", "Apache-2.0"),
    "artifact unsignedSha256": _unsigned_hash(0),
    "template unsignedSha256": _unsigned_hash(1),
}

# Fields that may differ between regions: changing any one of them is no disagreement.
REGIONAL = {
    "region": _set("region", "eu-west-1"),
    "bucket": _set("bucket", "private"),
    "signingProfileVersionArn": _set("signingProfileVersionArn", "arn:aws:signer:eu-west-1:111122223333:/signing-profiles/opsybots_release_1/v"),
    "runAttempt": _set("runAttempt", 2),
    "artifact sha256": _in_artifact(0, "sha256", "s2"),
    "artifact bytes": _in_artifact(0, "bytes", 11),
    "template bytes": _in_artifact(1, "bytes", 11),
    "artifact signingJobId": _in_artifact(0, "signingJobId", "job-2"),
}


@pytest.mark.parametrize("name", list(AGREED))
def test_a_region_that_differs_in_an_agreed_field_is_one_disagreement(name):
    base = security_patch()
    other = copy.deepcopy(base)
    AGREED[name](other)
    assert record.disagreements(base, [other]) == ["the us-east-1 record of v1.0.1 differs from this one"]


@pytest.mark.parametrize("name", list(REGIONAL))
def test_a_region_may_differ_in_its_own_field(name):
    base = security_patch()
    other = copy.deepcopy(base)
    REGIONAL[name](other)
    assert record.disagreements(base, [other]) == []


def test_a_region_may_differ_in_all_its_own_fields_at_once():
    base = security_patch()
    other = copy.deepcopy(base)
    for change in REGIONAL.values():
        change(other)
    assert record.disagreements(base, [other]) == []


def test_released_on_is_the_utc_day_of_released_at():
    r = rec(released_at="2027-01-15T23:59:59Z")
    assert r["releasedOn"] == "2027-01-15"


def test_lts_is_false_for_a_0_x_line_and_for_an_interim_line():
    assert rec("v0.36.0", "2026-10-08T10:00:00Z", "2026-10-08")["lts"] is False
    assert rec("v1.1.0", "2027-04-01T10:00:00Z", "2027-04-01")["lts"] is False


def index_of(records):
    return record.build_index(records, "2028-01-01T00:00:00Z")


def test_the_index_is_rebuilt_from_records_alone():
    recs = [
        rec("v1.0.0", "2027-01-15T10:00:00Z", "2027-01-15"),
        rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="security", advisories=["OPSYBOTS-2027-001"]),
        rec("v1.1.0", "2027-04-01T10:00:00Z", "2027-04-01"),
        rec("v1.2.0", "2027-07-01T10:00:00Z", "2027-07-01"),
        rec("v1.1.1", "2027-07-01T12:00:00Z", "2027-04-01", kind="maintenance"),
    ]
    idx = index_of(recs)
    assert [l["line"] for l in idx["lines"]] == ["1.2", "1.1", "1.0"]
    lines = {l["line"]: l for l in idx["lines"]}
    assert lines["1.0"] == {"line": "1.0", "lts": True, "firstReleasedOn": "2027-01-15", "supportEndsOn": "2030-01-15", "latest": "v1.0.1"}
    assert lines["1.1"]["supportEndsOn"] == "2027-07-01"  # closed by 1.2, the patch that day is inside
    assert lines["1.2"]["supportEndsOn"] is None
    assert [r["version"] for r in idx["releases"]] == ["v1.2.0", "v1.1.1", "v1.1.0", "v1.0.1", "v1.0.0"]
    assert idx["releases"][3]["advisories"] == ["OPSYBOTS-2027-001"]


def test_a_0_x_line_has_no_support_end_at_all():
    idx = index_of([rec("v0.36.0", "2026-10-08T10:00:00Z", "2026-10-08")])
    assert "supportEndsOn" not in idx["lines"][0]
    assert idx["lines"][0]["lts"] is False


def test_latest_never_moves_backwards_for_a_patch_to_an_older_line():
    recs = [
        rec("v1.0.0", "2027-01-15T10:00:00Z", "2027-01-15"),
        rec("v1.1.0", "2027-04-01T10:00:00Z", "2027-04-01"),
        rec("v1.0.1", "2027-05-01T10:00:00Z", "2027-01-15", kind="maintenance"),
    ]
    assert record.latest_version(index_of(recs)) == "v1.1.0"
    assert record.latest_version({"releases": []}) is None


def test_a_line_without_its_x_y_0_record_cannot_be_indexed():
    with pytest.raises(ValueError, match="no 1.0.0 record"):
        index_of([rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="maintenance")])


def test_versions_order_by_number_not_by_text():
    recs = [
        rec("v0.9.0", "2026-10-08T10:00:00Z", "2026-10-08"),
        rec("v0.10.0", "2026-11-01T10:00:00Z", "2026-11-01"),
        rec("v0.10.9", "2026-11-02T10:00:00Z", "2026-11-01", kind="maintenance"),
        rec("v0.10.10", "2026-11-03T10:00:00Z", "2026-11-01", kind="maintenance"),
    ]
    idx = index_of(recs)
    assert [l["line"] for l in idx["lines"]] == ["0.10", "0.9"]
    assert {l["line"]: l["latest"] for l in idx["lines"]} == {"0.10": "v0.10.10", "0.9": "v0.9.0"}
    assert [r["version"] for r in idx["releases"]] == ["v0.10.10", "v0.10.9", "v0.10.0", "v0.9.0"]
    assert record.latest_version(idx) == "v0.10.10"


def args(**overrides):
    base = dict(
        version="v1.0.0", released_at="2027-01-15T16:04:11Z", line_first_released_on="2027-01-15", kind="feature",
        advisories=[], commit=COMMIT, run_id=37254000000, run_attempt=1, notes_markdown="notes\n", region="us-east-1",
        bucket="public", profile_version_arn="arn", artifacts=[artifact(), artifact("onboarding.yaml", "template")],
    )
    base.update(overrides)
    return base


def _without(field):
    a = artifact()
    del a[field]
    return a


def _unsigned_mismatch():
    t = artifact("onboarding.yaml", "template")
    t["unsignedSha256"] = "u2"
    return t


def _unsigned_with(field):
    t = artifact("onboarding.yaml", "template")
    t[field] = "x"
    return t


REFUSED = {
    "a commit of 39 characters": (dict(commit="a" * 39), "commit must be"),
    "a commit that is not hex": (dict(commit="g" * 40), "commit must be"),
    "a commit in uppercase hex": (dict(commit="A" * 40), "commit must be"),
    "a duplicate artifact name": (dict(artifacts=[artifact(), artifact()]), "artifact names repeat"),
    "an unknown artifact kind": (dict(artifacts=[artifact(kind="mystery")]), "unknown kind"),
    "a signed artifact without unsignedKey": (dict(artifacts=[_without("unsignedKey")]), "missing unsignedKey"),
    "a signed artifact without signingJobId": (dict(artifacts=[_without("signingJobId")]), "missing signingJobId"),
    "a signed artifact without sbom": (dict(artifacts=[_without("sbom")]), "missing sbom"),
    "an artifact without its key": (dict(artifacts=[_without("key")]), "missing key"),
    "an unsigned artifact whose unsignedSha256 differs": (dict(artifacts=[_unsigned_mismatch()]), "must equal sha256"),
    "an unsigned artifact with an unsignedKey": (dict(artifacts=[_unsigned_with("unsignedKey")]), "carries signing fields"),
    "an unsigned artifact with a signingJobId": (dict(artifacts=[_unsigned_with("signingJobId")]), "carries signing fields"),
    "run_id without run_attempt": (dict(run_attempt=None), "run_id and run_attempt"),
    "run_attempt without run_id": (dict(run_id=None), "run_id and run_attempt"),
    "a bucket that is neither public nor private": (dict(bucket="other"), "bucket must be public or private"),
    "a released_at without zero padding": (dict(released_at="2027-3-5T1:2:3Z"), "released_at must be"),
    "a released_at on no real day": (dict(released_at="2027-02-30T00:00:00Z"), "released_at is not a real UTC time"),
    "a line_first_released_on in basic format": (dict(line_first_released_on="20270115"), "line_first_released_on must be an ISO date"),
    "a line_first_released_on on no real day": (dict(line_first_released_on="2027-02-30"), "line_first_released_on must be an ISO date"),
    "a kind outside the three": (dict(kind="bogus"), "kind must be one of feature, security, maintenance"),
    "a .0 of kind security": (dict(kind="security", advisories=["OPSYBOTS-2027-001"]), "does not fit v1.0.0"),
    "a patch of kind feature": (dict(version="v1.0.1", kind="feature"), "does not fit v1.0.1"),
    "a security patch with no advisory": (dict(version="v1.0.1", kind="security", advisories=[]), "does not fit v1.0.1"),
    "a maintenance patch with an advisory": (dict(version="v1.0.1", kind="maintenance", advisories=["OPSYBOTS-2027-001"]), "does not fit v1.0.1"),
    "an advisory that is no advisory id": (dict(version="v1.0.1", kind="security", advisories=["CVE-27-1"]), "advisories must be advisory ids"),
}


@pytest.mark.parametrize("case", list(REFUSED))
def test_build_record_refuses_what_it_cannot_hold(case):
    overrides, match = REFUSED[case]
    with pytest.raises(ValueError, match=match):
        record.build_record(**args(**overrides))


def test_the_index_refuses_a_version_that_appears_twice():
    with pytest.raises(ValueError, match="v1.0.0 appears twice"):
        index_of([rec(), rec()])


def test_the_index_refuses_a_record_whose_line_is_not_its_versions():
    r = rec()
    r["line"] = "1.1"
    with pytest.raises(ValueError, match="is on line 1.0, but its record says 1.1"):
        index_of([r])


def test_the_index_refuses_records_from_two_regions():
    other = rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="maintenance", region="eu-west-1")
    with pytest.raises(ValueError, match="more than one region and bucket"):
        index_of([rec(), other])


def test_disagreements_reports_a_record_of_another_version():
    other = rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="maintenance", region="eu-west-1")
    assert record.disagreements(rec(), [other]) == ["the eu-west-1 record names v1.0.1, not v1.0.0"]


@pytest.mark.parametrize("key", ["name", "kind", "key", "bytes", "unsignedSha256", "sha256", "license"])
def test_build_record_refuses_an_artifact_missing_any_one_required_key(key):
    with pytest.raises(ValueError, match=f"missing {key}$"):
        record.build_record(**args(artifacts=[_without(key)]))


@pytest.mark.parametrize("kind", ["agent", "template", "web-assets"])
@pytest.mark.parametrize("value", ["", None, 5, ["BUSL-1.1"], {"spdx": "BUSL-1.1"}])
def test_build_record_refuses_an_artifact_whose_license_is_not_a_non_empty_string(kind, value):
    a = artifact("x", {"web-assets": "dashboard-assets"}.get(kind, kind))
    a["license"] = value
    with pytest.raises(ValueError, match=r"artifact x: license must be an SPDX expression, got "):
        record.build_record(**args(artifacts=[a]))


def test_every_kind_of_artifact_keeps_the_license_it_is_given():
    kinds = ("agent", "function", "dashboard-web", "dashboard-jobs", "dashboard-assets", "template")
    r = record.build_record(**args(artifacts=[artifact(f"a-{k}", k) for k in kinds]))
    assert {a["kind"]: a["license"] for a in r["artifacts"]} == {
        "agent": "BUSL-1.1", "function": "BUSL-1.1", "template": "BUSL-1.1",
        "dashboard-web": DASHBOARD_LICENSE, "dashboard-jobs": DASHBOARD_LICENSE, "dashboard-assets": DASHBOARD_LICENSE,
    }


def test_the_top_level_license_object_is_not_the_artifacts_license():
    """The website's Change Date column reads the object; an artifact's `license` is a separate string."""
    lic = {"spdx": "BUSL-1.1", "changeDate": "2029-01-15", "changeLicense": "Apache-2.0"}
    r = rec(license=lic)
    assert r["license"] == lic
    assert [a["license"] for a in r["artifacts"]] == ["BUSL-1.1", "BUSL-1.1"]


def test_the_index_refuses_records_from_two_buckets_in_one_region():
    private = rec("v1.0.1", "2027-03-01T10:00:00Z", "2027-01-15", kind="maintenance")
    private["bucket"] = "private"
    with pytest.raises(ValueError, match="more than one region and bucket"):
        index_of([rec(), private])


def test_build_record_lists_artifacts_by_kind_then_name():
    given = [
        artifact("onboarding.yaml", "template"), artifact("dashboard-web", "dashboard-web"), artifact("iam-auditor"),
        artifact("function-f1", "function"), artifact("cost-watchdog"), artifact("dashboard-assets", "dashboard-assets"),
    ]
    r = record.build_record(**args(artifacts=given))
    assert [(a["kind"], a["name"]) for a in r["artifacts"]] == [
        ("agent", "cost-watchdog"), ("agent", "iam-auditor"), ("dashboard-assets", "dashboard-assets"),
        ("dashboard-web", "dashboard-web"), ("function", "function-f1"), ("template", "onboarding.yaml"),
    ]


def test_a_record_carries_the_licence_it_is_given():
    lic = {"spdx": "BUSL-1.1", "changeDate": "2029-01-15", "changeLicense": "Apache-2.0"}
    r = rec(license=lic)
    assert r["license"] == lic
    assert list(r).index("license") == list(r).index("commit") + 1


def test_a_record_without_a_licence_has_no_license_key():
    assert "license" not in rec()
