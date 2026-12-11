# SPDX-License-Identifier: BUSL-1.1
"""publish.py's leg against an in-memory S3 and Signer (tests/fake_aws.py)."""

import calendar
import copy
import hashlib
import io
import json
import subprocess
import time
import zipfile
from pathlib import Path

import pytest

import layout
import publish
import signing
from awscli import AwsError
from fake_aws import FORMAT, FakeAws, sign_entries
from zipwriter import write_zip

PINNED = {"profileVersion": "AbCdEf1234", "profileVersionArn": "arn:aws:signer:us-east-1:111122223333:/signing-profiles/opsybots_release_1/AbCdEf1234"}
ARTS = [
    layout.Artifact("cost-watchdog", "agent", "agents", "cost-watchdog.zip", "agents", "cost-watchdog"),
    layout.Artifact("iam-auditor", "agent", "agents", "iam-auditor.zip", "agents", "iam-auditor"),
    layout.Artifact("dashboard-web", "dashboard-web", "dashboard", "web.zip", "dashboard", "web"),
    layout.Artifact("dashboard-jobs", "dashboard-jobs", "dashboard", "jobs.zip", "dashboard", "jobs"),
]
# A public tree holds no dashboard, so the dashboard entries' licence is read from a fixture file.
pytestmark = pytest.mark.usefixtures("example_dashboard_license")

PUB = "opsybots-artifacts-us-east-1"
STAGING = "release-signing-opsybots-staging-us-east-1"
PRIVATE = "release-signing-opsybots-private-releases"


def make_zip(path: Path, marker: str) -> None:
    src = path.parent.parent / "_src" / path.parent.name / path.stem
    src.mkdir(parents=True)
    (src / "index.py").write_text(f"# {marker}\n")
    write_zip(src, path)


@pytest.fixture
def builds(tmp_path):
    agents, dash = tmp_path / "agents", tmp_path / "dashboard"
    agents.mkdir()
    dash.mkdir()
    for a in ("cost-watchdog", "iam-auditor"):
        make_zip(agents / f"{a}.zip", a)
        (agents / f"{a}.zip.cdx.json").write_text('{"bomFormat": "CycloneDX"}\n')
        (agents / f"{a}.zip.deps.txt").write_text("boto3==1.43.64\n")
    for d in ("web", "jobs"):
        make_zip(dash / f"{d}.zip", d)
        (dash / f"{d}.zip.cdx.json").write_text('{"bomFormat": "CycloneDX"}\n')
    make_zip(dash / "web-assets.zip", "assets")
    return {"agents": agents, "dashboard": dash}


def leg(builds, version="v0.36.0", region="us-east-1", **kw):
    args = dict(
        version=version, region=region, regions=["us-east-1", "eu-west-1"], commit="c" * 40,
        released_at="2026-10-08T15:04:11Z", line_first_released_on="2026-10-08", kind="feature",
        advisories=[], notes_markdown="The first release through release.yml.\n", run_id=37254000000, run_attempt=1,
        profile_name="opsybots_release_1", pinned=PINNED, artifacts=ARTS, builds=builds,
        templates={"cloudformation/opsybots-onboarding.yaml": "Parameters: {}\n"}, fmt=FORMAT,
        public_bucket=f"opsybots-artifacts-{region}", staging_bucket=f"release-signing-opsybots-staging-{region}",
        private_bucket="release-signing-opsybots-private-releases",
    )
    args.update(kw)
    return publish.Leg(**args)


def with_buckets(aws, skip=()):
    """The buckets a leg writes to exist before a release; a test of a missing one names it in `skip`."""
    names = []
    for region in ("us-east-1", "eu-west-1"):
        names += [f"opsybots-artifacts-{region}", f"release-signing-opsybots-staging-{region}"]
    names.append("release-signing-opsybots-private-releases")
    for name in names:
        if name not in skip:
            aws.create_bucket(name)
    return aws


def fake(skip=()):
    return with_buckets(FakeAws({"opsybots_release_1": {"status": "Active", **PINNED}}), skip)


def test_a_fresh_0_x_leg_publishes_agents_publicly_and_the_dashboard_privately(builds):
    aws = fake()
    rec = publish.publish_leg(aws, leg(builds))
    pub = aws.buckets["opsybots-artifacts-us-east-1"]
    for key in ("agents/v0.36.0/cost-watchdog.zip", "agents/v0.36.0/cost-watchdog.unsigned.zip", "agents/v0.36.0/cost-watchdog.zip.sha256",
                "agents/v0.36.0/cost-watchdog.zip.deps.txt", "agents/v0.36.0/cost-watchdog.zip.cdx.json",
                "cloudformation/v0.36.0/opsybots-onboarding.yaml", "releases/v0.36.0.json", "releases/index.json", "agents/latest"):
        assert key in pub, key
    assert not any(k.startswith("dashboard/") for k in pub)
    assert [a["kind"] for a in rec["artifacts"]] == ["agent", "agent", "template"]
    private = aws.buckets["release-signing-opsybots-private-releases"]
    assert {"dashboard/v0.36.0/web.zip", "dashboard/v0.36.0/jobs.zip", "dashboard/v0.36.0/web-assets.zip", "releases/v0.36.0.json"} <= set(private)
    assert json.loads(aws.body("release-signing-opsybots-private-releases", "releases/v0.36.0.json"))["bucket"] == "private"
    assert aws.body("opsybots-artifacts-us-east-1", "agents/latest") == b"v0.36.0\n"


def test_the_record_is_written_after_every_artifact_and_before_the_index(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    pub_writes = [k for b, k in aws.writes if b == "opsybots-artifacts-us-east-1"]
    assert pub_writes.index("releases/v0.36.0.json") > max(i for i, k in enumerate(pub_writes) if k.startswith(("agents/v", "cloudformation/")))
    assert pub_writes.index("releases/index.json") > pub_writes.index("releases/v0.36.0.json")


def test_another_region_carries_no_dashboard_in_0_x(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds, region="eu-west-1"))
    assert "release-signing-opsybots-private-releases" not in aws.buckets
    assert not any(k.startswith("dashboard/") for k in aws.buckets["opsybots-artifacts-eu-west-1"])


def test_from_1_0_0_the_dashboard_is_public_in_every_region(builds):
    aws = fake()
    rec = publish.publish_leg(aws, leg(builds, version="v1.0.0", region="eu-west-1", released_at="2027-01-15T00:00:00Z", line_first_released_on="2027-01-15"))
    assert {"dashboard-web", "dashboard-jobs", "dashboard-assets"} <= {a["name"] for a in rec["artifacts"]}
    assert "dashboard/v1.0.0/web.zip" in aws.buckets["opsybots-artifacts-eu-west-1"]


TWO_TEMPLATES = {
    "cloudformation/opsybots-dashboard.yaml": "Mappings: {}\n",
    "cloudformation/opsybots-onboarding.yaml": "Parameters: {}\n",
}


def test_before_1_0_0_the_dashboard_template_goes_to_the_private_bucket_only(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds, templates=TWO_TEMPLATES))
    pub = aws.buckets["opsybots-artifacts-us-east-1"]
    private = aws.buckets["release-signing-opsybots-private-releases"]
    assert "cloudformation/v0.36.0/opsybots-onboarding.yaml" in pub
    assert "cloudformation/v0.36.0/opsybots-dashboard.yaml" not in pub
    assert "cloudformation/v0.36.0/opsybots-dashboard.yaml" in private
    public_record = json.loads(aws.body("opsybots-artifacts-us-east-1", "releases/v0.36.0.json"))
    private_record = json.loads(aws.body("release-signing-opsybots-private-releases", "releases/v0.36.0.json"))
    assert [a["name"] for a in public_record["artifacts"] if a["kind"] == "template"] == ["opsybots-onboarding.yaml"]
    assert [a["name"] for a in private_record["artifacts"] if a["kind"] == "template"] == ["opsybots-dashboard.yaml"]


def test_another_region_publishes_no_dashboard_template_before_1_0_0(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds, region="eu-west-1", templates=TWO_TEMPLATES))
    assert "cloudformation/v0.36.0/opsybots-dashboard.yaml" not in aws.buckets["opsybots-artifacts-eu-west-1"]


def test_from_1_0_0_both_templates_are_public(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds, version="v1.0.0", region="eu-west-1", released_at="2027-01-15T00:00:00Z",
                                 line_first_released_on="2027-01-15", templates=TWO_TEMPLATES))
    pub = aws.buckets["opsybots-artifacts-eu-west-1"]
    assert {"cloudformation/v1.0.0/opsybots-dashboard.yaml", "cloudformation/v1.0.0/opsybots-onboarding.yaml"} <= set(pub)


def test_a_rerun_with_both_templates_rewrites_nothing_but_the_index(builds):
    """Each record is planned from its own set's templates, so the stored private and public records
    both still match what a second run would write."""
    aws = fake()
    first = publish.publish_leg(aws, leg(builds, templates=TWO_TEMPLATES))
    versions = lambda: {(b, k): len(v) for b, objs in aws.buckets.items() for k, v in objs.items()}
    before = versions()
    again = publish.publish_leg(aws, leg(builds, run_attempt=2, templates=TWO_TEMPLATES))
    after = versions()
    assert again == first
    assert {k for k in after if after[k] != before.get(k)} == {("opsybots-artifacts-us-east-1", "releases/index.json"), ("opsybots-artifacts-us-east-1", "agents/latest")}


def test_the_sidecar_is_the_signed_zips_hash_and_metadata_names_the_unsigned_one(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    signed = aws.body("opsybots-artifacts-us-east-1", "agents/v0.36.0/cost-watchdog.zip")
    sidecar = aws.body("opsybots-artifacts-us-east-1", "agents/v0.36.0/cost-watchdog.zip.sha256").decode()
    assert sidecar == f"{hashlib.sha256(signed).hexdigest()}  cost-watchdog.zip\n"
    meta = aws.head("opsybots-artifacts-us-east-1", "agents/v0.36.0/cost-watchdog.zip")["Metadata"]
    assert meta["unsigned-sha256"] == hashlib.sha256((builds["agents"] / "cost-watchdog.zip").read_bytes()).hexdigest()


def test_a_rerun_of_a_complete_leg_rewrites_nothing_but_the_index(builds):
    aws = fake()
    first = publish.publish_leg(aws, leg(builds))
    before = dict((k, len(v)) for k, v in aws.buckets["opsybots-artifacts-us-east-1"].items())
    again = publish.publish_leg(aws, leg(builds, run_attempt=2))
    after = dict((k, len(v)) for k, v in aws.buckets["opsybots-artifacts-us-east-1"].items())
    assert again == first
    assert {k for k in after if after[k] != before.get(k)} == {"releases/index.json", "agents/latest"}


@pytest.fixture(params=["LOC+12", "LOC-14"], ids=["utc-minus-12", "utc-plus-14"])
def far_from_utc(request, monkeypatch):
    """The local zone 12 hours behind UTC or 14 ahead, so a stamp read in local time differs from UTC's
    even on a host that runs in UTC, as CI does. POSIX zone strings (their sign is reversed: +12 is
    UTC-12), so no zoneinfo files are needed."""
    monkeypatch.setenv("TZ", request.param)
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_the_signing_token_is_the_version_the_dispatch_the_artifact_and_its_build(far_from_utc):
    stamp = calendar.timegm(time.strptime("2026-10-08T15:04:11Z", "%Y-%m-%dT%H:%M:%SZ"))
    assert stamp == 1791471851
    assert time.mktime(time.strptime("2026-10-08T15:04:11Z", "%Y-%m-%dT%H:%M:%SZ")) != stamp, "the zone must be off UTC here"
    assert publish.signing_token("v0.36.0", "2026-10-08T15:04:11Z", "cost-watchdog", "ab" * 32) == (
        f"v0.36.0-{stamp}-cost-watchdog-abababababababab"
    )


def test_every_real_token_stays_within_64_characters_and_a_longer_one_is_refused():
    longest = max((a.name for a in layout.artifacts(publish.REPO)), key=len)
    assert len(publish.signing_token("v10.10.10", "2099-12-31T23:59:59Z", longest, "f" * 64)) <= 64
    with pytest.raises(publish.PublishError, match="64 characters"):
        publish.signing_token("v0.36.0", "2026-10-08T15:04:11Z", "x" * 40, "f" * 64)


def test_a_token_of_exactly_64_characters_is_accepted_and_one_of_65_refused():
    """v0.36.0-1791471851- is 19 characters and -<16 hex> another 17, so the name is the rest."""
    assert len(publish.signing_token("v0.36.0", "2026-10-08T15:04:11Z", "n" * 28, "f" * 64)) == 64
    with pytest.raises(publish.PublishError, match="is longer than 64 characters"):
        publish.signing_token("v0.36.0", "2026-10-08T15:04:11Z", "n" * 29, "f" * 64)


def test_an_over_long_token_stops_the_leg_before_anything_is_staged_or_signed(builds):
    """The long-named artifact comes last, so a check made only as each artifact is signed would already
    have staged, signed and placed the ones ahead of it."""
    long_name = "n" * 29  # a 65-character token at v0.36.0
    arts = ARTS + [layout.Artifact(long_name, "agent", "agents", "iam-auditor.zip", "agents", long_name)]
    aws = fake()
    with pytest.raises(publish.PublishError, match="is longer than 64 characters"):
        publish.publish_leg(aws, leg(builds, artifacts=arts))
    assert aws.writes == [] and aws.jobs == {}


def test_a_released_at_that_is_not_preflights_format_is_refused():
    with pytest.raises(ValueError):
        publish.signing_token("v0.36.0", "2026-10-08 15:04:11", "cost-watchdog", "f" * 64)


def test_a_resumed_leg_gets_its_own_jobs_back_and_a_new_dispatch_asks_for_new_ones(builds, tmp_path):
    aws = fake()
    first = publish.publish_leg(aws, leg(builds))
    jobs = set(aws.jobs)
    # "Re-run failed jobs" keeps preflight's releasedAt: the same tokens, the same jobs.
    assert publish.publish_leg(aws, leg(builds, run_attempt=2)) == first
    assert set(aws.jobs) == jobs
    # The runbook revokes an aborted run's jobs. Its releasedAt would ask Signer for them back, and the
    # leg refuses a revoked job.
    for job_id in jobs:
        aws.revoke(job_id, "aborted run")
    for bucket in ("again-public", "again-private", "fresh-public", "fresh-private"):
        aws.create_bucket(bucket)
    with pytest.raises(publish.PublishError, match="revoked"):
        publish.publish_leg(aws, leg(builds, public_bucket="again-public", private_bucket="again-private"))
    # A fresh dispatch of the version has its own releasedAt, so Signer is asked for new jobs, and the
    # leg signs and places every artifact.
    fresh = publish.publish_leg(aws, leg(builds, released_at="2026-10-08T21:30:00Z", public_bucket="fresh-public", private_bucket="fresh-private"))
    private = json.loads(aws.body("fresh-private", "releases/v0.36.0.json"))
    placed = {a["signingJobId"] for rec in (fresh, private) for a in rec["artifacts"] if a.get("signingJobId")}
    assert len(placed) == len(ARTS) and not placed & jobs
    assert all("revocationRecord" not in aws.jobs[j] for j in placed)


def test_a_rerun_after_a_partial_publish_reuses_what_is_there(builds):
    aws = fake()
    aws.tamper = False
    # A first attempt that died after the staging put and the first signature.
    l = leg(builds)
    publish.check_profile(aws, l)
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:
        publish.sign_and_place(aws, l, ARTS[0], l.public_bucket, Path(tmp))
    rec = publish.publish_leg(aws, leg(builds, run_attempt=2))
    assert len(aws.buckets["opsybots-artifacts-us-east-1"]["agents/v0.36.0/cost-watchdog.zip"]) == 1
    assert rec["runAttempt"] == 2


def test_an_existing_object_from_another_build_is_refused(builds):
    aws = fake()
    aws._put("opsybots-artifacts-us-east-1", "agents/v0.36.0/cost-watchdog.unsigned.zip", b"someone else's build")
    with pytest.raises(publish.PublishError, match="already exists with different content"):
        publish.publish_leg(aws, leg(builds))


def test_a_leg_whose_destination_bucket_does_not_exist_stops_before_any_signing_or_write(builds):
    aws = fake(skip={"opsybots-artifacts-us-east-1"})
    with pytest.raises(AwsError, match="NoSuchBucket"):
        publish.publish_leg(aws, leg(builds))
    assert aws.jobs == {}
    assert aws.writes == []


def test_a_signed_zip_already_at_the_destination_is_checked_against_this_build(builds):
    aws = fake()
    other = io.BytesIO()
    with zipfile.ZipFile(other, "w") as z:
        z.writestr("index.py", "# someone else's code\n")
        sign_entries(z, b"signed by anyone")
    aws._put("opsybots-artifacts-us-east-1", "agents/v0.36.0/cost-watchdog.zip", other.getvalue(), "application/zip")
    with pytest.raises(publish.PublishError, match="already exists and is not this build signed"):
        publish.publish_leg(aws, leg(builds))


def test_an_existing_record_that_differs_is_refused_before_any_write(builds):
    aws = fake()
    aws._put("opsybots-artifacts-us-east-1", "releases/v0.36.0.json", json.dumps({"schema": 1, "version": "v0.36.0", "commit": "x"}).encode())
    writes = len(aws.writes)
    with pytest.raises(publish.PublishError, match="refusing before any write"):
        publish.publish_leg(aws, leg(builds))
    assert len(aws.writes) == writes


def test_a_profile_at_another_version_is_refused(builds):
    aws = with_buckets(FakeAws({"opsybots_release_1": {"status": "Active", "profileVersion": "Other", "profileVersionArn": "arn:other"}}))
    with pytest.raises(publish.PublishError, match="pins"):
        publish.publish_leg(aws, leg(builds))


def test_a_signing_job_with_the_wrong_profile_version_is_refused(builds):
    aws = fake()
    aws.job_overrides = {"profileVersion": "Unpinned"}
    with pytest.raises(publish.PublishError, match="not the pinned"):
        publish.publish_leg(aws, leg(builds))


def test_a_signed_zip_that_is_not_the_build_plus_a_signature_is_refused(builds):
    aws = fake()
    aws.tamper = True
    with pytest.raises(publish.PublishError, match="not this build plus a signature"):
        publish.publish_leg(aws, leg(builds))
    # R33: the signed zip is checked before it is put at any destination, so only staging was written
    # (the unsigned build, and the signed zip Signer wrote beside it).
    assert PUB not in aws.buckets and PRIVATE not in aws.buckets
    assert aws.writes and {bucket for bucket, _ in aws.writes} == {STAGING}


def test_stage_and_sign_refuses_a_tampered_signed_zip_having_written_only_staging(builds, tmp_path):
    aws = FakeAws({"opsybots_release_1": {"status": "Active", **PINNED}})
    aws.create_bucket(STAGING)
    aws.tamper = True
    art = ARTS[0]
    with pytest.raises(signing.ReleaseError, match="cost-watchdog: the signed zip is not this build plus a signature"):
        signing.stage_and_sign(
            aws, profile="opsybots_release_1", pinned_version=PINNED["profileVersion"], bucket=STAGING,
            staging_key=art.staging_key("v0.36.0"), unsigned=builds["agents"] / art.build_file,
            dest_prefix=art.signed_prefix("v0.36.0"), token="v0.36.0-cost-watchdog-0", fmt=FORMAT, work=tmp_path,
            label=art.name,
        )
    (job_id,) = aws.jobs
    assert aws.writes == [
        (STAGING, "staging/v0.36.0/agent/cost-watchdog.zip"),
        (STAGING, f"signed/v0.36.0/agent/cost-watchdog-{job_id}.zip"),
    ]


def test_a_patch_to_an_older_line_never_moves_latest_backwards(builds):
    aws = fake()
    for v, day in (("v1.0.0", "2027-01-15"), ("v1.1.0", "2027-04-01")):
        publish.publish_leg(aws, leg(builds, version=v, released_at=f"{day}T00:00:00Z", line_first_released_on=day))
    publish.publish_leg(aws, leg(builds, version="v1.0.1", kind="maintenance", released_at="2027-05-01T00:00:00Z", line_first_released_on="2027-01-15"))
    assert aws.body("opsybots-artifacts-us-east-1", "agents/latest") == b"v1.1.0\n"
    index = json.loads(aws.body("opsybots-artifacts-us-east-1", "releases/index.json"))
    assert [r["version"] for r in index["releases"]] == ["v1.1.0", "v1.0.1", "v1.0.0"]


def test_a_record_that_disagrees_with_another_region_is_refused(builds):
    aws = fake()
    other = publish.make_record(leg(builds, region="eu-west-1", notes_markdown="different\n"), [], "public")
    writes = list(aws.writes)
    with pytest.raises(publish.PublishError, match="differs"):
        publish.publish_leg(aws, leg(builds), [other])
    assert aws.writes == writes  # refused before staging, signing or any write
    assert aws.jobs == {}


def test_check_build_compares_the_digest_and_the_file_list(builds, tmp_path):
    d = builds["agents"]
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir())}
    (d / "build-manifest.json").write_text(json.dumps({"files": files}))
    digest = hashlib.sha256((d / "build-manifest.json").read_bytes()).hexdigest()
    publish.check_build(d, digest, sorted(files))
    with pytest.raises(publish.PublishError, match="digest"):
        publish.check_build(d, "0" * 64, sorted(files))
    with pytest.raises(publish.PublishError, match=r"\['extra.zip'\] beyond or short of layout.expected_build_files at this commit"):
        publish.check_build(d, digest, sorted(files) + ["extra.zip"])
    (d / "iam-auditor.zip").write_bytes(b"changed")
    with pytest.raises(publish.PublishError, match="does not match its build manifest"):
        publish.check_build(d, digest, sorted(files))


# ---- fix round 1: every check before the first write, the record last ----


def sign_by_hand(unsigned: Path, note: bytes = b"a signature") -> bytes:
    """The unsigned build plus one signature entry: what a valid signed zip looks like."""
    out = io.BytesIO()
    with zipfile.ZipFile(unsigned) as src, zipfile.ZipFile(out, "w") as dst:
        for info in src.infolist():
            dst.writestr(info, src.read(info))
        sign_entries(dst, note)
    return out.getvalue()


def retarget_source(aws, **change):
    """Make every signing job report a source that differs from the staging object in one field."""
    start = aws.start_signing_job

    def retargeted(*args):
        job_id = start(*args)
        aws.jobs[job_id]["source"]["s3"].update(change)
        return job_id

    aws.start_signing_job = retargeted


def published_record(builds, bucket="public"):
    """A record this leg would itself have written, to plant in a fresh bucket and then damage."""
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    name = PUB if bucket == "public" else PRIVATE
    return json.loads(aws.body(name, "releases/v0.36.0.json"))


def set_first_signed(field, value):
    """Damage one field of the record's first signed artifact, and nothing else."""

    def mutate(rec):
        next(a for a in rec["artifacts"] if "signingJobId" in a)[field] = value

    return mutate


# Found before anything is staged, signed or written: the record names another region, bucket,
# profile or commit.
STORED_FAULTS = [
    pytest.param(lambda r: r.update(region="eu-west-1"), "region", id="another-region"),
    pytest.param(lambda r: r.update(bucket="private"), "bucket", id="another-bucket"),
    pytest.param(
        lambda r: r.update(signingProfileVersionArn="arn:aws:signer:us-east-1:111122223333:/signing-profiles/opsybots_release_1/Other"),
        "signingProfileVersionArn", id="another-profile-arn"),
    pytest.param(lambda r: r.update(commit="d" * 40), "differs", id="another-commit"),
    pytest.param(lambda r: r["artifacts"][0].update(license="LicenseRef-Opsybots-Commercial"), "differs", id="another-artifact-licence"),
    pytest.param(lambda r: r["artifacts"][0].pop("license"), "differs", id="an-artifact-with-no-licence"),
]


@pytest.mark.parametrize("damage,match", STORED_FAULTS)
def test_a_stored_record_that_is_not_this_legs_is_refused(builds, damage, match):
    stored = published_record(builds)
    damage(stored)
    aws = fake()
    aws._put(PUB, "releases/v0.36.0.json", json.dumps(stored).encode(), "application/json")
    planted = list(aws.writes)
    with pytest.raises(publish.PublishError, match=match):
        publish.publish_leg(aws, leg(builds))
    assert aws.writes == planted and aws.jobs == {}


def placed_record(aws, l):
    """The public record this leg writes, built in `aws` itself once the leg's public set is placed
    there (so its signed hashes, sizes and job ids are exactly the ones this leg will find), and not
    written. A test damages one field of it and plants it as the stored record."""
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        entries = publish.place_set(aws, l, publish.publish_sets(l)[0], Path(tmp))
    return publish.make_record(l, entries, "public")


# Found only once the artifacts are placed, since a signed hash, a size and a job id exist only after
# signing. Each case damages one field of a record that otherwise matches what the leg placed.
PLACED_FAULTS = [
    pytest.param(set_first_signed("sha256", "0" * 64), id="wrong-signed-hash"),
    pytest.param(set_first_signed("signingJobId", "never-checked"), id="wrong-job-id"),
    pytest.param(set_first_signed("bytes", 1), id="wrong-size"),
]


def plant(aws, stored):
    aws._put(PUB, "releases/v0.36.0.json", json.dumps(stored).encode(), "application/json")
    return len(aws.writes)


@pytest.mark.parametrize("damage", PLACED_FAULTS)
def test_a_stored_record_wrong_in_one_signed_field_is_refused_and_no_record_is_written(builds, damage):
    aws = fake()
    stored = placed_record(aws, leg(builds))
    damage(stored)
    planted = plant(aws, stored)
    with pytest.raises(publish.PublishError, match="does not describe what this leg placed"):
        publish.publish_leg(aws, leg(builds))
    after = aws.writes[planted:]
    assert not [k for _, k in after if k.startswith("releases/") or k == "agents/latest"]
    assert "releases/v0.36.0.json" not in aws.buckets.get(PRIVATE, {})


def test_the_same_stored_record_undamaged_is_accepted(builds):
    """The control for the faults above: built the same way and left alone, the stored record is the
    one the leg would write, so each fault is refused for its own field and nothing else."""
    aws = fake()
    stored = placed_record(aws, leg(builds))
    plant(aws, stored)
    assert publish.publish_leg(aws, leg(builds)) == json.loads(json.dumps(stored))


def test_a_stored_private_record_that_differs_stops_the_leg_before_the_public_set_writes(builds):
    stored = published_record(builds, "private")
    stored["commit"] = "d" * 40
    aws = fake()
    aws._put(PRIVATE, "releases/v0.36.0.json", json.dumps(stored).encode(), "application/json")
    planted = list(aws.writes)
    with pytest.raises(publish.PublishError, match="refusing before any write"):
        publish.publish_leg(aws, leg(builds))
    assert aws.writes == planted and aws.jobs == {}
    assert PUB not in aws.buckets


@pytest.mark.parametrize(
    "fault,match",
    [
        pytest.param(lambda aws: aws.job_overrides.update(status="Failed", statusReason="boom"), "status Failed", id="failed"),
        pytest.param(lambda aws: aws.job_overrides.update(revocationRecord={"reason": "key compromise"}), "revoked", id="revoked"),
        pytest.param(lambda aws: aws.job_overrides.update(profileName="opsybots_prerelease_1"), "used profile opsybots_prerelease_1", id="another-profile"),
        pytest.param(lambda aws: retarget_source(aws, bucketName="elsewhere"), "not this run's staging object", id="source-bucket"),
        pytest.param(lambda aws: retarget_source(aws, key="staging/other.zip"), "not this run's staging object", id="source-key"),
        pytest.param(lambda aws: retarget_source(aws, version="other-version"), "not this run's staging object", id="source-version"),
    ],
)
def test_a_signing_job_that_is_not_this_runs_pinned_success_is_refused(builds, fault, match):
    aws = fake()
    fault(aws)
    with pytest.raises(publish.PublishError, match=match):
        publish.publish_leg(aws, leg(builds))
    assert PUB not in aws.buckets  # nothing was published


@pytest.mark.parametrize("meta", [{"signing-job-id": "rogue-job"}, {}], ids=["another-job", "no-job-recorded"])
def test_a_signed_zip_already_at_the_destination_must_name_the_job_this_run_checked(builds, meta):
    aws = fake()
    aws._put(PUB, "agents/v0.36.0/cost-watchdog.zip", sign_by_hand(builds["agents"] / "cost-watchdog.zip"), "application/zip", meta)
    planted = list(aws.writes)
    with pytest.raises(publish.PublishError, match="not by job"):
        publish.publish_leg(aws, leg(builds))
    assert not [k for _, k in aws.writes[len(planted):] if k.startswith("releases/") or k == "agents/latest"]


def test_a_missing_private_bucket_stops_the_leg_before_any_write(builds):
    aws = fake(skip={PRIVATE})
    with pytest.raises(AwsError, match="NoSuchBucket"):
        publish.publish_leg(aws, leg(builds))
    assert aws.writes == [] and aws.jobs == {}


@pytest.mark.parametrize(
    "kw,expected",
    [
        pytest.param({}, {PUB, PRIVATE, STAGING}, id="0.x-us-east-1"),
        pytest.param({"region": "eu-west-1"}, {"opsybots-artifacts-eu-west-1", "release-signing-opsybots-staging-eu-west-1"}, id="0.x-eu-west-1"),
        pytest.param(
            {"version": "v1.0.0", "region": "eu-west-1", "released_at": "2027-01-15T00:00:00Z", "line_first_released_on": "2027-01-15"},
            {"opsybots-artifacts-eu-west-1", "release-signing-opsybots-staging-eu-west-1"}, id="1.0.0-eu-west-1"),
    ],
)
def test_the_leg_lists_every_bucket_it_writes_before_its_first_write(builds, kw, expected):
    aws = fake()
    calls = []
    listed = aws.list_keys

    def spy(bucket, prefix):
        calls.append((bucket, len(aws.writes)))
        return listed(bucket, prefix)

    aws.list_keys = spy
    publish.publish_leg(aws, leg(builds, **kw))
    assert {bucket for bucket, writes in calls if writes == 0} == expected


def test_the_records_are_written_last_private_then_public_then_the_index(builds):
    aws = fake()
    publish.publish_leg(aws, leg(builds))
    keys = aws.writes
    placed = [i for i, (_, k) in enumerate(keys) if k.startswith(("agents/v", "cloudformation/v", "dashboard/v"))]
    private_record = keys.index((PRIVATE, "releases/v0.36.0.json"))
    public_record = keys.index((PUB, "releases/v0.36.0.json"))
    index = keys.index((PUB, "releases/index.json"))
    latest = keys.index((PUB, "agents/latest"))
    assert placed and max(placed) < private_record < public_record < index < latest


def test_templates_are_written_as_utf_8(builds, monkeypatch):
    text = "Description: caf" + chr(0xE9) + " " + chr(0xFC) + " a template\n"
    l = leg(builds, templates={"cloudformation/opsybots-onboarding.yaml": text})
    aws = fake()
    original = Path.write_text
    # A machine whose default encoding is not UTF-8: any write that does not name one fails.
    monkeypatch.setattr(Path, "write_text", lambda self, data, encoding=None, **kw: original(self, data, encoding=encoding or "ascii", **kw))
    rec = publish.publish_leg(aws, l)
    body = aws.body(PUB, "cloudformation/v0.36.0/opsybots-onboarding.yaml")
    assert body == text.encode("utf-8")
    template = [a for a in rec["artifacts"] if a["kind"] == "template"][0]
    assert template["sha256"] == hashlib.sha256(body).hexdigest() and template["bytes"] == len(body)


MISSING = object()  # an output preflight did not write at all


def preflight_file(tmp_path, **over):
    pre = {
        "version": "v0.36.0", "regions": ["us-east-1", "eu-west-1"], "kind": "feature", "advisories": [],
        "released_at": "2026-10-08T15:04:11Z", "line_first_released_on": "2026-10-08", "dry_run": False,
    }
    pre.update(over)
    pre = {k: v for k, v in pre.items() if v is not MISSING}
    path = tmp_path / "preflight.json"
    path.write_text(json.dumps(pre))
    return path


def run_main(tmp_path, region, **over):
    return publish.main([
        "--region", region, "--preflight", str(preflight_file(tmp_path, **over)),
        "--agents-dir", str(tmp_path), "--agents-digest", "0" * 64,
        "--dashboard-dir", str(tmp_path), "--dashboard-digest", "0" * 64,
    ])


@pytest.mark.parametrize(
    "region,over,match",
    [
        pytest.param("us-east-1", {"dry_run": True}, "a dry-run preflight cannot be published", id="dry-run"),
        # Only an explicit false publishes: anything else could be a dry run read the wrong way.
        pytest.param("us-east-1", {"dry_run": MISSING}, "dry_run is <missing>, not false", id="dry-run-missing"),
        pytest.param("us-east-1", {"dry_run": None}, "dry_run is None, not false", id="dry-run-null"),
        pytest.param("us-east-1", {"dry_run": "false"}, "dry_run is 'false', not false", id="dry-run-string"),
        pytest.param("us-east-1", {"dry_run": 0}, "dry_run is 0, not false", id="dry-run-zero"),
        pytest.param("ap-northeast-1", {}, "is not one of this release's regions", id="unlisted-region"),
    ],
)
def test_main_refuses_a_preflight_it_must_not_publish_before_touching_anything(tmp_path, monkeypatch, region, over, match):
    made = []
    monkeypatch.setattr(publish, "Aws", lambda r, profile=None: made.append(r) or FakeAws())
    with pytest.raises(publish.PublishError, match=match):
        run_main(tmp_path, region, **over)
    assert made == []


def test_another_regions_record_is_read_only_after_its_bucket_is_listed(builds):
    here = leg(builds)
    stored = published_record(builds)
    stored_elsewhere = copy.deepcopy(stored)
    stored_elsewhere["region"] = "eu-west-1"
    stored_elsewhere["bucket"] = "public"
    made = {}

    def make_aws(region):
        made[region] = FakeAws()
        return made[region]

    # A mistyped or absent bucket is an error, not "no record yet".
    with pytest.raises(AwsError, match="NoSuchBucket"):
        publish.other_records(make_aws, here.regions, "us-east-1", "opsybots-artifacts", "v0.36.0")
    assert list(made) == ["eu-west-1"]  # this region is not read

    def make_ready(region):
        aws = FakeAws()
        aws.create_bucket(f"opsybots-artifacts-{region}")
        return aws

    assert publish.other_records(make_ready, here.regions, "us-east-1", "opsybots-artifacts", "v0.36.0") == []

    def make_published(region):
        aws = make_ready(region)
        aws._put(f"opsybots-artifacts-{region}", "releases/v0.36.0.json", json.dumps(stored_elsewhere).encode(), "application/json")
        return aws

    assert publish.other_records(make_published, here.regions, "us-east-1", "opsybots-artifacts", "v0.36.0") == [stored_elsewhere]


def test_git_show_reads_the_commit_as_utf_8_whatever_the_locale(monkeypatch):
    """Templates and notes are UTF-8; text=True alone decodes with the machine's locale."""
    seen = {}

    def run(cmd, **kw):
        seen.update(cmd=cmd, **kw)
        return subprocess.CompletedProcess(cmd, 0, stdout="caf" + chr(0xE9) + "\n", stderr="")

    monkeypatch.setattr(publish.subprocess, "run", run)
    assert publish.git_show("c" * 40, "cloudformation/opsybots-onboarding.yaml") == "caf" + chr(0xE9) + "\n"
    assert seen["cmd"][-1] == "c" * 40 + ":cloudformation/opsybots-onboarding.yaml"
    assert seen.get("encoding") == "utf-8" and seen.get("text") is True and seen.get("check") is True


# ---- the would-be index, and the build's files, before the first write ----


def another_regions_record(builds):
    return json.dumps(publish.make_record(
        leg(builds, version="v0.35.0", region="eu-west-1", released_at="2026-09-15T00:00:00Z", line_first_released_on="2026-09-15"),
        [], "public")).encode()


@pytest.mark.parametrize(
    "key,body,match",
    [
        pytest.param("releases/vjunk.json", b"not a record", "Expecting value", id="not-json"),
        pytest.param("releases/v0.35.0.json", b"{}", "'region'", id="not-a-record"),
        pytest.param("releases/v0.35.0.json", None, "more than one region and bucket", id="another-regions-record"),
    ],
)
def test_an_index_that_cannot_be_built_stops_the_leg_before_any_write(builds, key, body, match):
    aws = fake()
    aws._put(PUB, key, another_regions_record(builds) if body is None else body, "application/json")
    planted = list(aws.writes)
    with pytest.raises(publish.PublishError, match=f"releases/index.json cannot be built.*{match}"):
        publish.publish_leg(aws, leg(builds))
    assert aws.writes == planted and aws.jobs == {}


def manifest_for(d):
    files = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(d.iterdir()) if p.name != "build-manifest.json"}
    (d / "build-manifest.json").write_text(json.dumps({"files": files}))
    return hashlib.sha256((d / "build-manifest.json").read_bytes()).hexdigest(), sorted(files)


def swap_for_a_link(d, name, tmp_path):
    """The same bytes, reached through a symlink: the hash still matches."""
    outside = tmp_path / "outside"
    outside.mkdir(exist_ok=True)
    (outside / name).write_bytes((d / name).read_bytes())
    (d / name).unlink()
    (d / name).symlink_to(outside / name)


def test_check_build_refuses_a_file_reached_through_a_symlink(builds, tmp_path):
    d = builds["agents"]
    digest, files = manifest_for(d)
    swap_for_a_link(d, "iam-auditor.zip", tmp_path)
    with pytest.raises(publish.PublishError, match="iam-auditor.zip is not a regular file"):
        publish.check_build(d, digest, files)


def test_check_build_refuses_a_directory_named_like_a_file(builds):
    d = builds["agents"]
    digest, files = manifest_for(d)
    (d / "cost-watchdog.zip.deps.txt").unlink()
    (d / "cost-watchdog.zip.deps.txt").mkdir()
    with pytest.raises(publish.PublishError, match="cost-watchdog.zip.deps.txt is not a regular file"):
        publish.check_build(d, digest, files)


def test_check_build_refuses_a_build_manifest_reached_through_a_symlink(builds, tmp_path):
    d = builds["agents"]
    digest, files = manifest_for(d)
    swap_for_a_link(d, "build-manifest.json", tmp_path)
    with pytest.raises(publish.PublishError, match="build-manifest.json is not a regular file"):
        publish.check_build(d, digest, files)


def test_the_record_a_leg_writes_carries_the_licence_and_its_change_date(builds):
    # leg() releases on 2026-10-08; the Change Date is two years on.
    rec = publish.publish_leg(fake(), leg(builds))
    assert rec["license"] == {"spdx": "BUSL-1.1", "changeDate": "2028-10-08", "changeLicense": "Apache-2.0"}


# ---- each artifact of a record names its own licence ----

DASHBOARD_LICENSE = "LicenseRef-Opsybots-Commercial"


def licences(rec):
    return {a["name"]: a["license"] for a in rec["artifacts"]}


def test_each_artifact_of_a_record_names_its_own_licence(builds):
    """The dashboard's three zips are proprietary; the agents and every template, the dashboard's own
    included (it ships public under the BSL), are BSL."""
    aws = fake()
    rec = publish.publish_leg(
        aws, leg(builds, version="v1.0.0", released_at="2027-01-15T00:00:00Z", line_first_released_on="2027-01-15", templates=TWO_TEMPLATES)
    )
    assert licences(rec) == {
        "cost-watchdog": "BUSL-1.1",
        "iam-auditor": "BUSL-1.1",
        "dashboard-web": DASHBOARD_LICENSE,
        "dashboard-jobs": DASHBOARD_LICENSE,
        "dashboard-assets": DASHBOARD_LICENSE,
        "opsybots-dashboard.yaml": "BUSL-1.1",
        "opsybots-onboarding.yaml": "BUSL-1.1",
    }
    stored = json.loads(aws.body(PUB, "releases/v1.0.0.json"))
    assert licences(stored) == licences(rec)


def test_before_1_0_0_the_private_record_names_the_dashboards_licence_and_the_public_one_the_agents(builds):
    aws = fake()
    public = publish.publish_leg(aws, leg(builds, templates=TWO_TEMPLATES))
    private = json.loads(aws.body(PRIVATE, "releases/v0.36.0.json"))
    assert licences(public) == {"cost-watchdog": "BUSL-1.1", "iam-auditor": "BUSL-1.1", "opsybots-onboarding.yaml": "BUSL-1.1"}
    assert licences(private) == {
        "dashboard-web": DASHBOARD_LICENSE,
        "dashboard-jobs": DASHBOARD_LICENSE,
        "dashboard-assets": DASHBOARD_LICENSE,
        "opsybots-dashboard.yaml": "BUSL-1.1",
    }


def test_the_records_top_level_license_object_is_unchanged_beside_the_artifacts_licences(builds):
    """The website reads the object's changeDate; the shared fixture's 29 February line is the hard case."""
    fixture = Path(__file__).resolve().parent / "fixtures" / "support-dates.json"
    (leap,) = [c for c in json.loads(fixture.read_text())["cases"] if c["firstReleasedOn"].endswith("-02-29")]
    day = leap["firstReleasedOn"]
    rec = publish.publish_leg(fake(), leg(builds, version=f"v{leap['line']}.0", released_at=f"{day}T10:00:00Z", line_first_released_on=day))
    assert rec["license"] == {"spdx": "BUSL-1.1", "changeDate": f"{int(day[:4]) + 2}-02-28", "changeLicense": "Apache-2.0"}
    assert set(rec["license"]) == {"spdx", "changeDate", "changeLicense"}
    assert set(licences(rec).values()) == {"BUSL-1.1", DASHBOARD_LICENSE}
