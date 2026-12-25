# SPDX-License-Identifier: Apache-2.0
"""vouch.main on fakes (spec 4.3): while GitHub still has a release's run, what GitHub reports about it
and the signing jobs its records name are recorded in signing-vouched.json, for the audit to read from
main once GitHub has deleted the run. Every test writes a temporary file that starts empty, never the committed one."""

import base64
import json
import time
from datetime import date, datetime, timezone

import pytest

import audit_signing
import vouch
from fake_aws import FakeAws
from ghapi import GitHubError

COMMIT = "c" * 40
RUN = 37254000000
RELEASER = 1034048
VERSION = "v0.36.0"
PRIVATE = "release-signing-opsybots-private-releases"
PROFILE = "opsybots_release_1"
ROLE = "opsybots-github-actions-release"
OWNER = "111122223333"
REGIONS = json.loads((audit_signing.REPO / "agents.manifest.json").read_text())["homeRegions"]
COMMITTED = audit_signing.HERE / "signing-vouched.json"
RUN_PATH = f"/repos/{{repo}}/actions/runs/{RUN}"
JOBS_PATH = f"{RUN_PATH}/jobs"
MANIFEST_PATH = "/repos/{repo}/contents/agents.manifest.json"
ENV = {"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "tok"}
TODAY = date(2026, 10, 9)
RECORDED = (
    f"recorded run {RUN} ({VERSION}): 4 signing jobs in 2 regions; "
    "open a pull request to main with tools/release/signing-vouched.json"
)


def record(region="us-east-1", jobs=("use1-a",), bucket="public", version=VERSION, run_id=RUN, commit=COMMIT, line="0.36"):
    """A release record naming `jobs`, beside an artifact that is not signed (a template)."""
    kind = "dashboard-web" if bucket == "private" else "agent"
    rec = {
        "version": version, "line": line, "commit": commit, "region": region, "bucket": bucket,
        "artifacts": [{"name": "onboarding", "kind": "template", "key": f"cloudformation/{version}/onboarding.yaml"}]
        + [{"name": f"art-{i}", "kind": kind, "key": f"x/{version}/art-{i}.zip", "signingJobId": j} for i, j in enumerate(jobs)],
    }
    if run_id is not None:
        rec["runId"], rec["runAttempt"] = run_id, 1
    return rec


def released_records():
    """v0.36.0 in two regions and the private bucket, and v0.35.0, another release, beside it."""
    return [
        record("us-east-1", ("use1-b", "use1-a")),
        record("eu-west-1", ("euw1-a",)),
        record("us-east-1", ("dash-1",), bucket="private"),
        record("us-east-1", ("old-1",), version="v0.35.0", run_id=RUN - 1, line="0.35"),
    ]


def github_run(**over):
    """GitHub's answer for the release run once its latest attempt has succeeded."""
    r = {
        "id": RUN, "path": ".github/workflows/release.yml", "event": "workflow_dispatch", "head_branch": "main",
        "head_sha": COMMIT, "actor": {"id": RELEASER, "login": "example-owner"}, "triggering_actor": {"id": RELEASER, "login": "example-owner"},
        "status": "completed", "conclusion": "success", "run_attempt": 1,
    }
    r.update(over)
    return r


JOBS = [
    {"region": "eu-west-1", "jobId": "euw1-a"},
    {"region": "us-east-1", "jobId": "dash-1"},
    {"region": "us-east-1", "jobId": "use1-a"},
    {"region": "us-east-1", "jobId": "use1-b"},
]
EXPECTED = {
    "runId": RUN, "version": VERSION, "line": "0.36", "commit": COMMIT, "headBranch": "main",
    "event": "workflow_dispatch", "path": ".github/workflows/release.yml", "actorId": RELEASER,
    "triggeringActorId": RELEASER, "conclusion": "success", "vouchedOn": "2026-10-09", "jobs": JOBS,
}


LEGS = [{"name": f"publish ({r})", "conclusion": "success"} for r in REGIONS] + [{"name": "verify-signing", "conclusion": "success"}]


class Estate:
    """What vouch.main talks to, all of it fake: a FakeAws per home region, and GitHub's runs, each
    run's jobs (`legs`) and agents.manifest.json's artifactVersion at each commit (`manifests`)."""

    def __init__(self, records=(), runs=None, legs=None, manifests=None):
        self.aws = {r: FakeAws() for r in REGIONS}
        for region, a in self.aws.items():
            a.create_bucket(f"opsybots-artifacts-{region}")
        self.aws["us-east-1"].create_bucket(PRIVATE)
        self.runs = {RUN: github_run()} if runs is None else runs
        self.legs = {RUN: LEGS} if legs is None else legs
        self.manifests = {COMMIT: VERSION} if manifests is None else manifests
        self.run_error = None
        self.jobs_error = None
        self.calls, self.profiles, self.gh_args = [], [], []
        for rec in records:
            self.publish(rec)

    def publish(self, rec):
        bucket = PRIVATE if rec["bucket"] == "private" else f"opsybots-artifacts-{rec['region']}"
        self.aws[rec["region"]]._put(bucket, f"releases/{rec['version']}.json", json.dumps(rec).encode(), "application/json")

    def make_aws(self, region, profile):
        self.profiles.append(profile)
        return self.aws[region]

    def make_gh(self, repo, token):
        self.gh_args.append((repo, token))
        return self

    def get(self, path, params=None):
        self.calls.append((path, params))
        if path == MANIFEST_PATH:
            ref = (params or {}).get("ref")
            if ref not in self.manifests:
                raise GitHubError(f"GET {path}: HTTP 404: Not Found (no such ref {ref})", status=404)
            text = json.dumps({"artifactVersion": self.manifests[ref]})
            return {"type": "file", "encoding": "base64", "content": base64.b64encode(text.encode()).decode()}
        assert path.startswith("/repos/{repo}/actions/runs/"), f"vouch reads only the run and its commit's manifest from GitHub, not {path}"
        if self.run_error:
            raise self.run_error
        run_id = int(path.rsplit("/", 1)[1])
        if run_id in self.runs:
            return self.runs[run_id]
        raise GitHubError(f"GET {path}: HTTP 404: Not Found", status=404)

    def paged(self, path, key=None, params=None, limit=20):
        self.calls.append((path, params))
        assert path == JOBS_PATH and key == "jobs", f"vouch pages only its run's jobs, not {path}"
        if self.jobs_error:
            raise self.jobs_error
        return self.legs.get(RUN, [])


@pytest.fixture
def vouched(tmp_path):
    """An empty record in a temporary directory: the committed signing-vouched.json's header (its schema
    and _comment) with no runs, in the form vouch.py writes. The committed file gains an entry with every
    release, so a test must not start from it."""
    path = tmp_path / "signing-vouched.json"
    with_runs(path)
    return path


def vouch_main(estate, path, *argv, env=ENV, today=TODAY, version=VERSION):
    clock = None if today is None else (lambda: today)
    return vouch.main(["--version", version, *argv], make_aws=estate.make_aws, make_gh=estate.make_gh, env=env, vouched_path=path, today=clock)


def attempt(estate, path, capsys, *argv, **kw):
    """vouch.main's exit status and output, asserting the file is byte for byte what it was."""
    before = path.read_bytes()
    capsys.readouterr()
    rc = vouch_main(estate, path, *argv, **kw)
    out = capsys.readouterr()
    assert path.read_bytes() == before
    return rc, out


def other_entry(run_id=RUN + 5, jobs=(("ap-southeast-2", "apse2-z"),), version="v0.37.0", line="0.37"):
    """Another run's entry. `jobs` is (region, job id) pairs only: a dict would unpack to its keys."""
    for pair in jobs:
        assert type(pair) is tuple and len(pair) == 2 and all(isinstance(x, str) for x in pair), f"not a (region, job id) pair: {pair!r}"
    return {**EXPECTED, "runId": run_id, "version": version, "line": line, "commit": "e" * 40, "vouchedOn": "2026-11-02",
            "jobs": [{"region": r, "jobId": j} for r, j in jobs]}


def with_runs(path, *entries):
    """Write `entries` (none: an empty record) under the committed file's header, in the form vouch.py writes."""
    doc = json.loads(COMMITTED.read_text())
    doc["runs"] = list(entries)
    path.write_text(json.dumps(doc, indent=2) + "\n")


# ---- a run GitHub vouches for becomes one entry ----


def test_a_successful_runs_records_in_two_regions_and_the_private_bucket_become_one_entry(vouched, capsys):
    estate = Estate(released_records())
    assert vouch_main(estate, vouched, "--profile", "example-profile") == 0
    text = vouched.read_text()
    doc = json.loads(text)
    assert doc["runs"] == [EXPECTED]
    assert audit_signing.validate_vouched(doc) == [EXPECTED]
    assert text == json.dumps(doc, indent=2) + "\n"
    committed = json.loads(COMMITTED.read_text())
    assert list(doc) == list(committed) and doc["schema"] == 1 and doc["_comment"] == committed["_comment"]
    out = capsys.readouterr()
    assert out.out == RECORDED + "\n" and out.err == ""
    assert set(estate.profiles) == {"example-profile"} and len(estate.profiles) == len(REGIONS)
    assert estate.calls == [(RUN_PATH, None), (JOBS_PATH, {"filter": "all"}), (MANIFEST_PATH, {"ref": COMMIT})]
    assert estate.gh_args == [("example-owner/example-repo", "tok")]


@pytest.fixture
def far_from_utc(monkeypatch):
    """The local zone 12 hours behind UTC or 14 ahead, whichever is on another date right now, so a clock
    that reads local time gives a different day from UTC (CI runs in UTC, where the two never differ).
    POSIX zone strings, so no zoneinfo files are needed; their sign is reversed: +12 is UTC-12."""
    monkeypatch.setenv("TZ", "LOC+12" if datetime.now(timezone.utc).hour < 12 else "LOC-14")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def test_vouched_on_is_today_in_utc_not_in_local_time(vouched, far_from_utc):
    estate = Estate(released_records())
    before = datetime.now(timezone.utc).date().isoformat()
    local = datetime.now().date().isoformat()
    assert vouch_main(estate, vouched, today=None) == 0
    after = datetime.now(timezone.utc).date().isoformat()
    assert local not in {before, after}, "the local zone must be on another date than UTC, or this test proves nothing"
    assert json.loads(vouched.read_text())["runs"][0]["vouchedOn"] in {before, after}


def test_a_run_triggered_by_nobody_else_records_a_null_triggering_actor(vouched):
    run = github_run()
    del run["triggering_actor"]
    assert vouch_main(Estate(released_records(), runs={RUN: run}), vouched) == 0
    assert json.loads(vouched.read_text())["runs"] == [{**EXPECTED, "triggeringActorId": None}]


def test_a_run_on_the_records_release_branch_is_recorded_with_that_branch(vouched):
    assert vouch_main(Estate(released_records(), runs={RUN: github_run(head_branch="release/0.36")}), vouched) == 0
    assert json.loads(vouched.read_text())["runs"] == [{**EXPECTED, "headBranch": "release/0.36"}]


def test_vouching_again_leaves_the_file_byte_for_byte_and_exits_0(vouched, capsys):
    estate = Estate(released_records())
    assert vouch_main(estate, vouched) == 0
    first = vouched.read_bytes()
    vouched.chmod(0o444)  # any write now fails loudly
    try:
        rc, out = attempt(estate, vouched, capsys, today=date(2026, 12, 1))
    finally:
        vouched.chmod(0o644)
    assert rc == 0 and vouched.read_bytes() == first
    assert out.out == f"run {RUN} ({VERSION}) is already recorded\n"


def test_the_entry_joins_the_others_in_run_id_order_and_they_are_kept_as_they_were(vouched):
    earlier = other_entry(run_id=RUN - 7, jobs=(("eu-central-1", "euc1-q"),), version="v0.35.0", line="0.35")
    later = other_entry()
    with_runs(vouched, later, earlier)
    assert vouch_main(Estate(released_records()), vouched) == 0
    text = vouched.read_text()
    assert json.loads(text)["runs"] == [earlier, EXPECTED, later]
    assert text == json.dumps(json.loads(text), indent=2) + "\n"


def test_what_vouch_records_explains_the_jobs_once_github_has_deleted_the_run(vouched):
    estate = Estate(released_records())
    assert vouch_main(estate, vouched) == 0
    entries = audit_signing.validate_vouched(json.loads(vouched.read_text()))
    records = [r for r in audit_signing.collect_records(estate.aws, "opsybots-artifacts", estate.aws["us-east-1"], PRIVATE)
               if r["version"] == VERSION]
    named = {(r["region"], a["signingJobId"]): (r, a) for r in records for a in r["artifacts"] if a.get("signingJobId")}
    jobs_by_region: dict = {}
    for region, job_id in named:
        jobs_by_region.setdefault(region, []).append({"jobId": job_id, "profileName": PROFILE, "isRevoked": False})

    def describe(region, job_id):
        rec, art = named[(region, job_id)]
        return {
            "requestedBy": f"arn:aws:sts::{OWNER}:assumed-role/{ROLE}/gha-release", "jobOwner": OWNER, "jobInvoker": OWNER,
            "source": {"s3": {"bucketName": audit_signing.staging_bucket_of("opsybots", region), "key": audit_signing.staging_key_of(rec, art)}},
        }

    # Once GitHub has deleted the run, and while it still has it (when the entry must agree with it).
    for runs in ({}, {RUN: github_run()}):
        assert audit_signing.audit(
            jobs_by_region=jobs_by_region, describe=describe, records=records, exceptions=[], run_lookup=runs.get,
            run_proof=lambda run: {"publishJobs": [(f"publish ({r})", "success") for r in REGIONS], "manifestVersion": VERSION},
            profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER, vouched=entries,
        ) == ([], 4)
    listed = set(named)
    assert audit_signing.unvouched_runs(records, entries, None, listed=listed, exceptions=[]) == []
    assert audit_signing.unvouched_runs(records, [], None, listed=listed, exceptions=[]) == [
        f"run {RUN} ({VERSION}) is not in tools/release/signing-vouched.json; GitHub deletes it after the repository's retention: "
        f"python3 tools/release/vouch.py --version {VERSION}"
    ]


# ---- refusals: exit 1, nothing written ----


REFUSALS = [
    pytest.param([record(version="v0.35.0", line="0.35", run_id=RUN - 1, jobs=("old-1",))], None,
                 ["no release record of v0.36.0"], id="no-record"),
    pytest.param([record(), record("eu-west-1", ("euw1-a",), run_id=None)], None,
                 ["eu-west-1", "has no runId", "break-glass", "signing-exceptions.json"], id="a-record-without-a-run"),
    pytest.param([record(), record("eu-west-1", ("euw1-a",), run_id=RUN + 1)], None,
                 ["disagree on runId", str(RUN), str(RUN + 1)], id="records-disagree-on-the-run"),
    pytest.param([record(), record("eu-west-1", ("euw1-a",), commit="d" * 40)], None,
                 ["disagree on commit", "d" * 40], id="records-disagree-on-the-commit"),
    pytest.param([record(), record("eu-west-1", ("euw1-a",), line="0.35")], None,
                 ["disagree on line"], id="records-disagree-on-the-line"),
    pytest.param([record(jobs=()), record("us-east-1", (), bucket="private")], None,
                 ["no artifact", "signing job"], id="no-signing-job"),
    pytest.param(released_records(), {}, ["GitHub no longer has run", "retention", "signing-exceptions.json"], id="github-404"),
    pytest.param(released_records(), {RUN: github_run(conclusion="failure")}, ["concluded failure"], id="failed"),
    pytest.param(released_records(), {RUN: github_run(conclusion="cancelled")}, ["concluded cancelled"], id="cancelled"),
    pytest.param(released_records(), {RUN: github_run(status="in_progress", conclusion=None)},
                 [f"run {RUN} (v0.36.0) is still in_progress", "once it has concluded success"], id="still-running"),
    pytest.param(released_records(), {RUN: github_run(status="queued", conclusion=None)}, ["is still queued"], id="re-run-queued"),
    pytest.param(released_records(), {RUN: github_run(head_branch="feature/x")}, ["ran on feature/x"], id="another-branch"),
    pytest.param(released_records(), {RUN: github_run(head_branch="release/0.35")}, ["ran on release/0.35"], id="another-lines-branch"),
    pytest.param(released_records(), {RUN: github_run(actor={"id": 1, "login": "someone"})}, ["dispatched by someone"], id="another-actor"),
    pytest.param(released_records(), {RUN: github_run(triggering_actor={"id": 1, "login": "rerunner"})}, ["triggered by rerunner"], id="another-triggering-actor"),
    pytest.param(released_records(), {RUN: github_run(head_sha="d" * 40)}, ["built " + "d" * 40], id="another-commit"),
    pytest.param(released_records(), {RUN: github_run(event="push")}, ["was a push"], id="another-event"),
    pytest.param(released_records(), {RUN: github_run(path=".github/workflows/agents-canary.yml")}, ["not .github/workflows/release.yml"], id="another-workflow"),
]


@pytest.mark.parametrize(
    ("legs", "manifests", "said"),
    [
        ({RUN: [{"name": "publish", "conclusion": "skipped"}, {"name": "verify-signing", "conclusion": "success"}]}, None,
         [f"run {RUN} published nothing", "publish skipped", "as in a dry run"]),
        ({RUN: [{"name": "publish (us-east-1)", "conclusion": "failure"}]}, None, ["published nothing", "publish (us-east-1) failure"]),
        ({}, None, ["published nothing", "no publish job at all"]),
        (None, {COMMIT: "v0.35.0"}, [f"run {RUN} released v0.35.0 (agents.manifest.json at {COMMIT}), the record says {VERSION}"]),
    ],
    ids=["a-dry-run", "every-publish-job-failed", "no-publish-job", "the-commits-manifest-names-another-version"],
)
def test_a_run_github_does_not_show_released_the_version_is_refused(vouched, capsys, legs, manifests, said):
    rc, out = attempt(Estate(released_records(), legs=legs, manifests=manifests), vouched, capsys)
    assert rc == 1 and out.out == "" and out.err.startswith("REFUSED GitHub does not vouch for v0.36.0's run: ")
    for part in said:
        assert part in out.err


def test_the_releaser_is_the_identity_files_not_a_constant(vouched, release_identity, capsys):
    release_identity.write_text(
        json.dumps({"schema": 1, "repository": "example-owner/example-repo", "releaserId": 42, "operatorProfile": "example-profile"})
    )
    rc, out = attempt(Estate(released_records()), vouched, capsys)
    assert rc == 1 and out.out == "" and "dispatched by example-owner" in out.err


def test_a_missing_identity_file_exits_2_before_any_call(vouched, release_identity, capsys):
    """With no .github/release/identity.json (the public tree, or a checkout of another repository) there is
    no repository or releaser to compare with: could not vouch, and nothing read or written."""
    release_identity.unlink()
    estate = Estate(released_records())
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and out.out == ""
    assert out.err.startswith("ERROR could not vouch: ") and "only in the repository that releases" in out.err
    assert estate.calls == [] and estate.profiles == [] and estate.gh_args == []


PUBLISHED_TO_TWO = {RUN: [{"name": f"publish ({r})", "conclusion": "success"} for r in ("us-east-1", "eu-west-1")]}


def test_a_record_in_a_region_the_run_did_not_publish_to_is_refused_and_its_job_is_never_folded_in(vouched, capsys):
    """The run published to us-east-1 and eu-west-1; ap-northeast-1 joined the home regions later, so a
    record of the version written in its bucket sits at the version's own key, citing the real run."""
    rogue = record("ap-northeast-1", ("rogue-9",))
    rc, out = attempt(Estate([*released_records(), rogue], legs=PUBLISHED_TO_TWO), vouched, capsys)
    assert rc == 1 and out.out == ""
    assert out.err == (
        f"REFUSED GitHub does not vouch for v0.36.0's run: run {RUN} published nothing in ap-northeast-1: "
        "no attempt of publish (ap-northeast-1) succeeded (no such job)\n"
    )
    # Those two legs are all the release's own records need.
    assert vouch_main(Estate(released_records(), legs=PUBLISHED_TO_TWO), vouched) == 0
    assert json.loads(vouched.read_text())["runs"] == [EXPECTED]


@pytest.mark.parametrize(
    ("bucket", "key", "rogue", "said"),
    [
        ("opsybots-artifacts-eu-west-1", "releases/v0.36.0-b.json", record("eu-west-1", ("rogue-9",)),
         "s3://opsybots-artifacts-eu-west-1/releases/v0.36.0-b.json: holds a record of v0.36.0"),
        ("opsybots-artifacts-ap-northeast-1", "releases/v0.36.0.json", record("us-east-1", ("rogue-9",)),
         "s3://opsybots-artifacts-ap-northeast-1/releases/v0.36.0.json: says it is us-east-1's public record"),
        (PRIVATE, "releases/v0.36.0-b.json", record("us-east-1", ("rogue-9",), bucket="private"),
         f"s3://{PRIVATE}/releases/v0.36.0-b.json: holds a record of v0.36.0"),
    ],
    ids=["beside-its-key", "in-another-regions-bucket", "beside-the-private-record"],
)
def test_a_second_record_of_the_version_out_of_its_place_exits_2_and_writes_nothing(vouched, capsys, bucket, key, rogue, said):
    estate = Estate(released_records())
    region = "us-east-1" if bucket == PRIVATE else bucket.removeprefix("opsybots-artifacts-")
    estate.aws[region]._put(bucket, key, json.dumps(rogue).encode(), "application/json")
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and out.out == "" and out.err.startswith(f"ERROR could not vouch: {said}")
    assert estate.calls == []


def test_two_records_of_the_version_for_one_region_and_bucket_are_never_folded_into_one_entry():
    """collect_records cannot return such a pair; entry_for refuses it from any caller."""

    def proof(run):
        return {"publishJobs": [(f"publish ({r})", "success") for r in REGIONS], "manifestVersion": VERSION}

    with pytest.raises(audit_signing.AuditError) as exc:
        vouch.entry_for(VERSION, [record(), record(jobs=("rogue-9",))], {RUN: github_run()}.get, "2026-10-09", proof, RELEASER)
    assert str(exc.value) == (
        "two records of v0.36.0 for us-east-1's public bucket: a release writes one, so the other was written outside it"
    )


def test_what_the_run_released_is_read_only_once_its_facts_vouch(vouched, capsys):
    estate = Estate(released_records(), runs={RUN: github_run(conclusion="failure")})
    rc, _ = attempt(estate, vouched, capsys)
    assert rc == 1 and estate.calls == [(RUN_PATH, None)]


@pytest.mark.parametrize(("records", "runs", "said"), REFUSALS)
def test_a_refusal_exits_1_and_writes_nothing(vouched, capsys, records, runs, said):
    rc, out = attempt(Estate(records, runs=runs), vouched, capsys)
    assert rc == 1 and out.out == ""
    assert out.err.startswith("REFUSED ")
    for part in said:
        assert part in out.err


def test_a_differing_entry_already_there_is_refused(vouched, capsys):
    stale = {**EXPECTED, "jobs": JOBS[1:], "vouchedOn": "2026-10-08"}
    with_runs(vouched, stale)
    rc, out = attempt(Estate(released_records()), vouched, capsys)
    assert rc == 1 and out.out == ""
    assert f"already records run {RUN}" in out.err and "jobs" in out.err


@pytest.mark.parametrize(
    ("field", "over"),
    [
        ("conclusion", {"conclusion": "failure"}),
        ("headBranch", {"headBranch": "release/0.36"}),
        ("actorId", {"actorId": 7}),
        ("triggeringActorId", {"triggeringActorId": None}),
        ("commit", {"commit": "d" * 40}),
        ("version", {"version": "v0.37.0", "line": "0.37"}),
        ("path", {"path": ".github/workflows/x.yml"}),
        ("event", {"event": "push"}),
    ],
)
def test_an_entry_already_there_that_differs_in_any_recorded_fact_is_refused(vouched, capsys, field, over):
    with_runs(vouched, {**EXPECTED, **over})
    rc, out = attempt(Estate(released_records()), vouched, capsys)
    assert rc == 1 and out.out == ""
    assert f"already records run {RUN}" in out.err and field in out.err


def test_a_job_already_listed_under_another_run_is_refused(vouched, capsys):
    with_runs(vouched, other_entry(jobs=(("us-east-1", "use1-a"),)))
    rc, out = attempt(Estate(released_records()), vouched, capsys)
    assert rc == 1 and out.out == ""
    assert "us-east-1 use1-a" in out.err and f"run {RUN + 5}" in out.err


def test_the_same_job_id_under_another_run_in_another_region_is_no_conflict(vouched):
    with_runs(vouched, other_entry(jobs=(("ap-southeast-2", "use1-a"),)))
    assert vouch_main(Estate(released_records()), vouched) == 0


# ---- exit 2: it could not read ----


def test_a_github_error_other_than_404_exits_2(vouched, capsys):
    estate = Estate(released_records())
    estate.run_error = GitHubError(f"GET {RUN_PATH}: HTTP 500: oops", status=500)
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and "HTTP 500" in out.err and out.out == ""


@pytest.mark.parametrize("status", [404, 500])
def test_a_jobs_listing_github_refuses_exits_2(vouched, capsys, status):
    estate = Estate(released_records())
    estate.jobs_error = GitHubError(f"GET {JOBS_PATH}: HTTP {status}: x", status=status)
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and f"HTTP {status}" in out.err and out.out == ""


def test_a_manifest_github_does_not_have_at_the_runs_commit_exits_2(vouched, capsys):
    rc, out = attempt(Estate(released_records(), manifests={}), vouched, capsys)
    assert rc == 2 and "agents.manifest.json" in out.err and "HTTP 404" in out.err and out.out == ""


def test_a_github_answer_for_another_run_exits_2(vouched, capsys):
    rc, out = attempt(Estate(released_records(), runs={RUN: github_run(id=RUN + 1)}), vouched, capsys)
    assert rc == 2 and out.out == ""


@pytest.mark.parametrize(
    "text",
    [
        "{not json",
        json.dumps({"schema": 2, "runs": []}),
        json.dumps({"schema": 1, "runs": [{**EXPECTED, "vouchedOn": "2026-02-30"}]}),
        json.dumps({"schema": 1, "runs": [EXPECTED, EXPECTED]}),
    ],
    ids=["not-json", "another-schema", "a-bad-date", "a-run-twice"],
)
def test_an_invalid_vouched_file_exits_2_before_any_read(vouched, capsys, text):
    vouched.write_text(text)
    estate = Estate(released_records())
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and "signing-vouched.json" in out.err and out.out == ""
    assert estate.profiles == [] and estate.calls == []


def test_a_missing_vouched_file_exits_2(tmp_path, capsys):
    estate = Estate(released_records())
    assert vouch_main(estate, tmp_path / "signing-vouched.json") == 2
    assert "signing-vouched.json" in capsys.readouterr().err
    assert not (tmp_path / "signing-vouched.json").exists()


def test_an_aws_error_exits_2(vouched, capsys):
    estate = Estate(released_records())
    estate.aws["eu-west-1"].bucket_names.discard("opsybots-artifacts-eu-west-1")
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and "NoSuchBucket" in out.err and estate.calls == []


def test_a_malformed_record_of_any_version_exits_2(vouched, capsys):
    estate = Estate(released_records())
    estate.aws["eu-west-1"]._put("opsybots-artifacts-eu-west-1", "releases/v0.34.0.json", b"[]", "application/json")
    rc, out = attempt(estate, vouched, capsys)
    assert rc == 2 and "s3://opsybots-artifacts-eu-west-1/releases/v0.34.0.json: not a JSON object" in out.err


@pytest.mark.parametrize(
    "env",
    [{}, {"GH_TOKEN": "tok"}, {"GITHUB_REPOSITORY": "example-owner/example-repo"}, {"GITHUB_REPOSITORY": "someone/example-repo", "GH_TOKEN": "tok"},
     {"GITHUB_REPOSITORY": "example-owner/example-repo-fork", "GH_TOKEN": "tok"}],
    ids=["neither", "no-repository", "no-token", "another-owner", "another-repository"],
)
def test_the_environment_is_checked_before_any_call(vouched, capsys, env):
    estate = Estate(released_records())
    rc, out = attempt(estate, vouched, capsys, env=env)
    assert rc == 2 and out.out == ""
    assert estate.calls == [] and estate.profiles == [] and estate.gh_args == []


@pytest.mark.parametrize("version", ["0.36.0", "v0.36", "v0.36.0-rc1", "v00.36.0"])
def test_a_version_that_is_not_canonical_exits_2_before_any_call(vouched, capsys, version):
    estate = Estate(released_records())
    rc, out = attempt(estate, vouched, capsys, version=version)
    assert rc == 2 and "canonical" in out.err
    assert estate.calls == [] and estate.profiles == []
