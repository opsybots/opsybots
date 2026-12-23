# SPDX-License-Identifier: BUSL-1.1
"""audit_signing.audit on fakes (spec 6.1): every way a job is explained, and every way it is not."""

import base64
import collections
import copy
import io
import json
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

import audit_signing
import publish
import repo_identity
from awscli import THROTTLE_PAUSES, Aws, AwsError
from fake_aws import FakeAws
from ghapi import GitHub, GitHubError
from test_publish import PRIVATE, builds, fake, leg  # noqa: F401  (builds is a fixture)
from versions import Version

# A leg it publishes names the dashboard zips' licence, which a public tree reads from a fixture file.
pytestmark = pytest.mark.usefixtures("example_dashboard_license")

COMMIT = "c" * 40
RUN = 37254000000
RELEASER = 1034048
OWNER = "111122223333"
ROLE = "opsybots-github-actions-release"
ROLE_SESSION = f"arn:aws:sts::{OWNER}:assumed-role/{ROLE}/gha-release-1"
PROFILE = "opsybots_release_1"
STAGING = "release-signing-opsybots-staging-us-east-1"
REGIONS = json.loads((audit_signing.REPO / "agents.manifest.json").read_text())["homeRegions"]


def record(region="us-east-1", job="job-1", run_id=RUN, version="v0.36.0", bucket="public"):
    rec = {
        "version": version, "line": "0.36", "commit": COMMIT, "region": region, "bucket": bucket,
        "artifacts": [{"name": "cost-watchdog", "kind": "agent", "key": f"agents/{version}/cost-watchdog.zip", "signingJobId": job}],
    }
    if run_id is not None:
        rec["runId"], rec["runAttempt"] = run_id, 1
    return rec


def job(job_id="job-1", profile=PROFILE, revoked=False):
    return {"jobId": job_id, "profileName": profile, "isRevoked": revoked}


def described(key="staging/v0.36.0/agent/cost-watchdog.zip", requested_by=ROLE_SESSION, bucket=STAGING, **over):
    """What DescribeSigningJob returns for a job the release role signed from its staging bucket."""
    d = {"requestedBy": requested_by, "jobOwner": OWNER, "jobInvoker": OWNER, "source": {"s3": {"bucketName": bucket, "key": key}}}
    d.update(over)
    return d


def describe_ok(region, job_id):
    return described()


def run(**over):
    r = {"id": RUN, "path": ".github/workflows/release.yml", "event": "workflow_dispatch", "head_branch": "main",
         "head_sha": COMMIT, "actor": {"id": 1034048, "login": "example-owner"}, "status": "completed", "conclusion": "success"}
    r.update(over)
    return r


def in_progress():
    return {RUN: run(status="in_progress", conclusion=None)}


LEGS = (("publish (us-east-1)", "success"), ("publish (eu-west-1)", "success"))


def proof(version="v0.36.0", legs=LEGS):
    """run_proof_of()'s answer for a run that released `version`: its publish jobs as (name, conclusion)
    and the artifactVersion of agents.manifest.json at its commit."""
    return {"publishJobs": list(legs), "manifestVersion": version}


def proof_of(proofs):
    """A run_proof for audit() answering from `proofs` (run id: proof), recording each run it is asked for."""

    def answer(run_):
        answer.asked.append(run_["id"])
        return proofs[run_["id"]]

    answer.asked = []
    return answer


def go(jobs, records=None, exceptions=(), runs=None, describe=describe_ok, current=None, proofs=None, **extra):
    runs = {RUN: run()} if runs is None else runs
    proofs = {RUN: proof()} if proofs is None else proofs
    return audit_signing.audit(
        jobs_by_region={"us-east-1": jobs}, describe=describe, records=records if records is not None else [record()],
        exceptions=list(exceptions), run_lookup=runs.get, run_proof=proof_of(proofs), profile_name=PROFILE,
        release_role=ROLE, releaser_id=RELEASER, current_run_id=current, **extra,
    )


def test_a_job_a_successful_run_vouches_for_passes():
    assert go([job()]) == ([], 1)


def test_jobs_of_other_profiles_and_revoked_jobs_are_out_of_scope():
    assert go([job("p", "opsybots_prerelease_1"), job("q", "opsybots_probe"), job("r", revoked=True)], records=[]) == ([], 0)


def test_an_unrecorded_job_fails():
    problems, _ = go([job("rogue")])
    assert problems == ["us-east-1 rogue: signed with opsybots_release_1 but in no release record and no exception"]


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"head_sha": "d" * 40}, "built"),
        ({"conclusion": "failure"}, "concluded failure"),
        ({"actor": {"id": 1, "login": "someone"}}, "dispatched by someone"),
        ({"triggering_actor": {"id": 1, "login": "rerunner"}}, "triggered by rerunner"),
        ({"event": "push"}, "was a push"),
        ({"path": ".github/workflows/agents-canary.yml"}, "not .github/workflows/release.yml"),
        ({"head_branch": "feature/x"}, "ran on feature/x"),
    ],
)
def test_a_record_github_does_not_vouch_for_fails(over, why):
    problems, _ = go([job()], runs={RUN: run(**over)})
    assert len(problems) == 1 and why in problems[0]


def test_a_run_triggered_again_by_the_releaser_still_vouches():
    assert go([job()], runs={RUN: run(triggering_actor={"id": 1034048, "login": "example-owner"})}) == ([], 1)


GONE = (
    f"us-east-1 job-1: GitHub does not vouch for v0.36.0: GitHub has no run {RUN} "
    "(deleted after the repository's Actions retention period, or never existed), "
    "and tools/release/signing-vouched.json on main does not record it"
)


def test_a_record_naming_a_run_github_does_not_have_fails():
    problems, _ = go([job()], runs={})
    assert problems == [GONE]


def test_a_run_on_the_records_release_branch_vouches():
    assert go([job()], runs={RUN: run(head_branch="release/0.36")}) == ([], 1)


def test_a_run_on_another_lines_release_branch_does_not():
    problems, _ = go([job()], runs={RUN: run(head_branch="release/0.35")})
    assert len(problems) == 1 and "ran on release/0.35" in problems[0]


def test_the_auditing_run_itself_vouches_while_it_is_still_in_progress():
    assert go([job()], runs=in_progress(), current=RUN) == ([], 1)
    problems, _ = go([job()], runs=in_progress(), current=RUN + 1)
    assert "concluded None" in problems[0]


def test_the_auditing_run_does_not_vouch_for_itself_once_it_completed_unsuccessfully():
    failed = {RUN: run(status="completed", conclusion="failure")}
    problems, _ = go([job()], runs=failed, current=RUN)
    assert len(problems) == 1 and "concluded failure" in problems[0]


def test_a_resumed_run_vouches_once_its_latest_attempt_succeeded():
    """Attempts are not compared: the record of attempt 1 is vouched for by the run's latest attempt."""
    rec = record()
    rec["runAttempt"] = 1
    assert go([job()], records=[rec], runs={RUN: run(run_attempt=2, conclusion="success")}) == ([], 1)


# ---- GitHub must also show that the run released the record's version ----

DRY_RUN = (("publish", "skipped"),)  # GitHub skips a dry run's publish job before expanding its matrix


def forged(version="v0.37.0", job_id="rogue-1", run_id=RUN):
    """A record anyone who can write one could forge: a version nobody released, naming a rogue job and
    citing the id and commit of a run GitHub vouches for on every other count."""
    rec = record(job=job_id, version=version, run_id=run_id)
    rec["line"] = str(Version.parse(version).line)
    return rec


def describe_by_version(region, job_id):
    """DescribeSigningJob for record()'s job (v0.36.0) and forged()'s (v0.37.0): each from its own version's staging key."""
    version = "v0.37.0" if job_id.startswith("rogue") else "v0.36.0"
    return described(key=f"staging/{version}/agent/cost-watchdog.zip")


def test_a_forged_record_citing_a_dry_runs_id_and_commit_is_unexplained():
    """A dry run of v0.37.0 on main concluded success at the commit whose manifest names v0.37.0, so only
    its publish jobs (all skipped) tell it apart from the release."""
    problems, checked = go([job("rogue-1")], records=[forged()], describe=describe_by_version, proofs={RUN: proof("v0.37.0", DRY_RUN)})
    assert checked == 1
    assert problems == [
        f"us-east-1 rogue-1: GitHub does not vouch for v0.37.0: run {RUN} published nothing: "
        "no publish job of any attempt succeeded (publish skipped), as in a dry run"
    ]


def test_a_forged_record_citing_another_versions_real_run_is_unexplained_and_that_versions_record_still_passes():
    problems, checked = go([job(), job("rogue-1")], records=[record(), forged()], describe=describe_by_version)
    assert checked == 2
    assert problems == [
        f"us-east-1 rogue-1: GitHub does not vouch for v0.37.0: run {RUN} released v0.36.0 "
        f"(agents.manifest.json at {COMMIT}), the record says v0.37.0"
    ]


@pytest.mark.parametrize(
    "legs",
    [(), DRY_RUN, (("publish (us-east-1)", "failure"), ("publish (eu-west-1)", "cancelled")), (("publish (us-east-1)", None),)],
    ids=["no-publish-job", "skipped", "failed-and-cancelled", "still-running"],
)
def test_a_run_none_of_whose_publish_jobs_succeeded_does_not_vouch(legs):
    problems, _ = go([job()], proofs={RUN: proof(legs=legs)})
    assert len(problems) == 1 and f"run {RUN} published nothing: no publish job of any attempt succeeded" in problems[0]


def test_a_run_whose_commits_manifest_names_another_version_does_not_vouch():
    problems, _ = go([job()], proofs={RUN: proof("v0.36.1")})
    assert problems == [
        f"us-east-1 job-1: GitHub does not vouch for v0.36.0: run {RUN} released v0.36.1 (agents.manifest.json at {COMMIT}), the record says v0.36.0"
    ]


@pytest.mark.parametrize("manifest_version", ["V0.36.0", "0.36.0", "v0.36.0 ", " v0.36.0", "v0.36"])
def test_the_manifest_must_name_the_records_version_exactly(manifest_version):
    """No other check pins the comparison: a compare that ignored case, a leading v or whitespace would
    let a run whose commit names another spelling vouch for the record."""
    assert audit_signing.released_reason(run(), record(), proof(manifest_version)) == (
        f"run {RUN} released {manifest_version} (agents.manifest.json at {COMMIT}), the record says v0.36.0"
    )


def test_the_records_regions_leg_that_succeeded_in_any_attempt_is_enough():
    """A resumed release: attempt 1's us-east-1 leg failed, attempt 2's succeeded (filter=all lists both)."""
    legs = (("publish (us-east-1)", "failure"), ("publish (eu-west-1)", "success"), ("publish (us-east-1)", "success"))
    assert go([job()], proofs={RUN: proof(legs=legs)}) == ([], 1)


@pytest.mark.parametrize(
    ("legs", "seen"),
    [
        (LEGS, "no such job"),
        ((("publish (us-east-1)", "success"), ("publish (ap-northeast-1)", "failure")), "publish (ap-northeast-1) failure"),
        ((("publish (us-east-1)", "success"), ("publish (ap-northeast-1)", "cancelled"), ("publish (ap-northeast-1)", None)),
         "publish (ap-northeast-1) cancelled, publish (ap-northeast-1) None"),
    ],
    ids=["a-region-the-run-never-published-to", "its-leg-failed", "its-leg-cancelled-then-still-running"],
)
def test_a_record_of_a_region_whose_leg_did_not_succeed_is_not_vouched_for(legs, seen):
    """Another region's leg succeeding is not enough: ap-northeast-1 joined the home regions after v0.36.0,
    so its bucket has no v0.36.0 record, and one written there sits at the version's own key, citing the
    real run. Only the run's legs show the run never published there."""
    rec = record(region="ap-northeast-1", job="rogue-1")
    assert audit_signing.released_reason(run(), rec, proof(legs=legs)) == (
        f"run {RUN} published nothing in ap-northeast-1: no attempt of publish (ap-northeast-1) succeeded ({seen})"
    )


def test_a_record_written_in_a_region_added_after_the_release_is_unexplained_and_the_real_record_still_passes():
    rogue = record(region="ap-northeast-1", job="rogue-1")
    jobs = {"us-east-1": [job()], "ap-northeast-1": [job("rogue-1")]}

    def describe(region, job_id):
        return described(bucket=audit_signing.staging_bucket_of("opsybots", region))

    problems, checked = audit_signing.audit(
        jobs_by_region=jobs, describe=describe, records=[record(), rogue], exceptions=[], run_lookup={RUN: run()}.get,
        run_proof=proof_of({RUN: proof()}), profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER,
    )
    assert checked == 2
    assert problems == [
        f"ap-northeast-1 rogue-1: GitHub does not vouch for v0.36.0: run {RUN} published nothing in ap-northeast-1: "
        "no attempt of publish (ap-northeast-1) succeeded (no such job)"
    ]


def rogue_beside(rec=None, job_id="rogue-9"):
    """A second record of v0.36.0 for the same region and bucket as `rec` (record() by default), citing its
    real run and commit and naming a rogue job: the re-review's same-version probe."""
    rogue = copy.deepcopy(rec or record())
    rogue["artifacts"] = [{"name": "evil", "kind": "agent", "key": "agents/v0.36.0/evil.zip", "signingJobId": job_id}]
    return rogue


@pytest.mark.parametrize("with_entry", [False, True], ids=["no-entry-yet", "an-entry-for-the-real-job"])
def test_a_second_record_of_one_version_region_and_bucket_stops_the_audit(with_entry):
    """collect_records reads one record per version at the version's own key, so it cannot return this pair;
    audit() refuses it from any caller rather than explain the rogue job by the real run."""

    def describe(region, job_id):
        return described(key="staging/v0.36.0/agent/evil.zip" if job_id == "rogue-9" else "staging/v0.36.0/agent/cost-watchdog.zip")

    with pytest.raises(audit_signing.AuditError) as exc:
        go([job(), job("rogue-9")], records=[record(), rogue_beside()], describe=describe, vouched=[entry()] if with_entry else [])
    assert str(exc.value) == (
        "two records of v0.36.0 for us-east-1's public bucket: a release writes one, so the other was written outside it"
    )


def test_records_of_one_version_in_other_regions_and_buckets_are_no_second_record():
    records = [record(), record(region="eu-west-1", job="job-2"), record(job="dash-1", bucket="private"), record(job="job-3", version="v0.35.0")]
    audit_signing.one_record_per_place(records)


def test_the_auditing_run_vouches_in_progress_once_its_publish_legs_succeeded():
    """verify-signing needs every publish leg's success, so the in-run audit sees them and its own version."""
    assert go([job()], runs=in_progress(), current=RUN) == ([], 1)
    problems, _ = go([job()], runs=in_progress(), current=RUN, proofs={RUN: proof("v0.37.0")})
    assert len(problems) == 1 and f"run {RUN} released v0.37.0" in problems[0]


def test_what_a_run_released_is_read_once_per_run_and_only_once_its_facts_vouch():
    rec, eu = record(), record(region="eu-west-1", job="job-2")
    jobs = {"us-east-1": [job()], "eu-west-1": [job("job-2")]}

    def describe(region, job_id):
        return described(bucket=audit_signing.staging_bucket_of("opsybots", region))

    def audit_with(runs, vouched=()):
        asked = proof_of({RUN: proof()})
        result = audit_signing.audit(
            jobs_by_region=jobs, describe=describe, records=[rec, eu], exceptions=[], run_lookup=runs.get, run_proof=asked,
            profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER, vouched=list(vouched),
        )
        return result, asked.asked

    assert audit_with({RUN: run()}) == (([], 2), [RUN])
    (problems, _), asked = audit_with({RUN: run(conclusion="failure")})
    assert len(problems) == 2 and asked == []
    # A run GitHub no longer has is explained by its entry alone: there is nothing left to read.
    both = entry(jobs=(("eu-west-1", "job-2"), ("us-east-1", "job-1")))
    assert audit_with({}, vouched=[both]) == (([], 2), [])


def test_a_dashboard_job_is_explained_by_the_private_record():
    rec = record(job="dash-1", bucket="private")
    rec["artifacts"] = [{"name": "dashboard-web", "kind": "dashboard-web", "key": "dashboard/v0.36.0/web.zip", "signingJobId": "dash-1"}]

    def describe(region, job_id):
        return described(key="staging/v0.36.0/dashboard-web/web.zip")

    assert go([job("dash-1")], records=[rec], describe=describe) == ([], 1)


def test_a_break_glass_job_is_explained_only_by_an_exception():
    rec = record(run_id=None)
    problems, _ = go([job()], records=[rec])
    assert "has no run" in problems[0]
    assert go([job()], records=[rec], exceptions=[{"jobId": "job-1", "region": "us-east-1", "reason": "break-glass v0.36.1"}]) == ([], 1)


def test_an_exception_for_another_region_does_not_explain_the_job():
    elsewhere = [{"jobId": "job-1", "region": "eu-west-1", "reason": "break-glass v0.36.1"}]
    problems, _ = go([job()], records=[record(run_id=None)], exceptions=elsewhere)
    assert "has no run" in problems[0]
    problems, _ = go([job("rogue")], exceptions=[{"jobId": "rogue", "region": "eu-west-1", "reason": "r"}])
    assert problems == ["us-east-1 rogue: signed with opsybots_release_1 but in no release record and no exception"]


def test_a_record_of_another_region_does_not_explain_the_job():
    problems, _ = go([job()], records=[record(region="eu-west-1")])
    assert problems == ["us-east-1 job-1: the record that names it is eu-west-1's"]


def test_a_job_requested_by_another_principal_fails_even_with_a_record():
    sso = f"arn:aws:sts::{OWNER}:assumed-role/AWSReservedSSO_AdministratorAccess_x/me"

    def describe(region, job_id):
        return described(requested_by=sso)

    problems, _ = go([job()], describe=describe)
    assert len(problems) == 1 and "not the release role" in problems[0]


def test_a_role_of_the_same_name_in_another_account_fails():
    other = "arn:aws:sts::999999999999:assumed-role/opsybots-github-actions-release/gha-release-1"

    def describe(region, job_id):
        return described(requested_by=other)

    problems, _ = go([job()], describe=describe)
    assert problems == [f"us-east-1 job-1: requested by account 999999999999, but the job's owner is {OWNER}"]


def test_a_job_without_an_owner_fails():
    def describe(region, job_id):
        d = described()
        del d["jobOwner"]
        return d

    problems, _ = go([job()], describe=describe)
    assert any(f"requested by account {OWNER}, but the job's owner is None" in p for p in problems)


def test_a_job_invoked_from_another_account_fails():
    def describe(region, job_id):
        return described(jobInvoker="999999999999")

    problems, _ = go([job()], describe=describe)
    assert problems == [f"us-east-1 job-1: invoked by account 999999999999, not the job's owner {OWNER}"]


def test_a_job_with_no_invoker_field_is_judged_on_its_owner():
    def describe(region, job_id):
        d = described()
        del d["jobInvoker"]
        return d

    assert go([job()], describe=describe) == ([], 1)


def test_a_job_that_signed_another_object_fails():
    def describe(region, job_id):
        return described(key="staging/v0.36.0/agent/other.zip")

    problems, _ = go([job()], describe=describe)
    assert "not staging/v0.36.0/agent/cost-watchdog.zip" in problems[0]


def test_a_job_that_signed_from_another_bucket_fails():
    def describe(region, job_id):
        return described(bucket="some-other-bucket")

    problems, _ = go([job()], describe=describe)
    assert problems == [f"us-east-1 job-1: signed from bucket some-other-bucket, not {STAGING}"]


def test_the_staging_bucket_follows_the_resource_prefix():
    problems, _ = go([job()], resource_prefix="other")
    assert problems == [f"us-east-1 job-1: signed from bucket {STAGING}, not release-signing-other-staging-us-east-1"]


def test_a_job_is_checked_against_its_own_regions_staging_bucket():
    eu_staging = "release-signing-opsybots-staging-eu-west-1"

    def audit_in_eu(bucket):
        return audit_signing.audit(
            jobs_by_region={"eu-west-1": [job()]}, describe=lambda r, j: described(bucket=bucket),
            records=[record(region="eu-west-1")], exceptions=[], run_lookup={RUN: run()}.get,
            run_proof=proof_of({RUN: proof()}), profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER,
        )

    assert audit_in_eu(eu_staging) == ([], 1)
    problems, _ = audit_in_eu(STAGING)
    assert problems == [f"eu-west-1 job-1: signed from bucket {STAGING}, not {eu_staging}"]


def test_a_job_the_current_runs_record_names_must_be_in_the_listing():
    rec = record()
    rec["artifacts"].append({"name": "iam-auditor", "kind": "agent", "key": "agents/v0.36.0/iam-auditor.zip", "signingJobId": "job-2"})
    problems, checked = go([job()], records=[rec], runs=in_progress(), current=RUN)
    assert problems == ["us-east-1 job-2: named by the current run's record but not listed as a succeeded, unrevoked job"]
    assert checked == 1


def test_a_revoked_job_the_current_runs_record_names_is_not_listed():
    problems, _ = go([job(revoked=True)], runs=in_progress(), current=RUN)
    assert problems == ["us-east-1 job-1: named by the current run's record but not listed as a succeeded, unrevoked job"]


def test_a_job_the_current_runs_record_names_must_be_listed_in_the_records_own_region():
    problems, _ = audit_signing.audit(
        jobs_by_region={"eu-west-1": [job()]}, describe=describe_ok, records=[record()], exceptions=[],
        run_lookup=in_progress().get, run_proof=proof_of({RUN: proof()}), profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER,
        current_run_id=RUN,
    )
    assert "us-east-1 job-1: named by the current run's record but not listed as a succeeded, unrevoked job" in problems


def test_without_a_current_run_a_record_naming_an_unlisted_job_is_no_problem():
    assert go([], records=[record()]) == ([], 0)


def test_another_runs_record_naming_an_unlisted_job_is_no_problem():
    assert go([], records=[record()], current=RUN + 1) == ([], 0)


def test_paging_past_25_is_the_listings_job_and_every_job_is_checked():
    jobs = [job(f"job-{i}") for i in range(60)]
    rec = record()
    rec["artifacts"] = [{**rec["artifacts"][0], "signingJobId": f"job-{i}"} for i in range(60)]
    assert go(jobs, records=[rec]) == ([], 60)


@pytest.mark.parametrize(
    ("requested_by", "role"),
    [
        (ROLE_SESSION, "opsybots-github-actions-release"),
        ("arn:aws:iam::111122223333:role/opsybots-github-actions-release", "opsybots-github-actions-release"),
        ("arn:aws:iam::111122223333:user/someone", None),
    ],
)
def test_role_of(requested_by, role):
    assert audit_signing.role_of(requested_by) == role


@pytest.mark.parametrize(
    ("arn", "account"),
    [
        (ROLE_SESSION, OWNER),
        ("arn:aws:iam::111122223333:role/opsybots-github-actions-release", OWNER),
        ("not-an-arn", None),
        ("", None),
    ],
)
def test_account_of(arn, account):
    assert audit_signing.account_of(arn) == account


# ---- a run GitHub no longer has, as recorded on main (signing-vouched.json) ----

WORKFLOW = ".github/workflows/release.yml"
VOUCHED = "tools/release/signing-vouched.json"


def job_pairs(jobs) -> list[dict]:
    """The jobs field from (region, job id) pairs. Anything else is refused: a dict passed here would
    unpack to its keys and build {"region": "region", "jobId": "jobId"}, a test that cannot fail."""
    for pair in jobs:
        assert type(pair) is tuple and len(pair) == 2 and all(isinstance(x, str) for x in pair), f"not a (region, job id) pair: {pair!r}"
    return [{"region": r, "jobId": j} for r, j in jobs]


def entry(jobs=(("us-east-1", "job-1"),), **over):
    """A signing-vouched.json entry recording run() as GitHub reported it, and record()'s job. `jobs` is
    (region, job id) pairs; a test that needs a malformed jobs field sets it after (see bad())."""
    e = {
        "runId": RUN, "version": "v0.36.0", "line": "0.36", "commit": COMMIT, "headBranch": "main",
        "event": "workflow_dispatch", "path": WORKFLOW, "actorId": 1034048, "triggeringActorId": None,
        "conclusion": "success", "vouchedOn": "2026-10-08", "jobs": job_pairs(jobs),
    }
    e.update(over)
    return e


def test_a_run_github_no_longer_has_is_explained_by_its_entry_on_main():
    assert go([job()], runs={}, vouched=[entry()]) == ([], 1)


def test_an_entry_explains_every_job_it_lists_and_a_triggering_actor_of_the_releaser():
    rec = record()
    rec["artifacts"].append({"name": "iam-auditor", "kind": "agent", "key": "agents/v0.36.0/iam-auditor.zip", "signingJobId": "job-2"})

    def describe(region, job_id):
        return described(key=f"staging/v0.36.0/agent/{'cost-watchdog' if job_id == 'job-1' else 'iam-auditor'}.zip")

    both = entry(jobs=(("us-east-1", "job-1"), ("us-east-1", "job-2")), triggeringActorId=1034048)
    assert go([job(), job("job-2")], records=[rec], runs={}, describe=describe, vouched=[both]) == ([], 2)


def test_a_gone_run_whose_run_has_no_entry_names_the_vouched_file():
    problems, _ = go([job()], runs={}, vouched=[entry(runId=RUN + 1)])
    assert problems == [GONE]


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"jobs": (("us-east-1", "job-2"),)}, f"its entry for run {RUN} does not list us-east-1 job-1"),
        ({"jobs": (("eu-west-1", "job-1"),)}, f"its entry for run {RUN} does not list us-east-1 job-1"),
        ({"commit": "c" * 39 + "d"}, f"its entry names commit {'c' * 39 + 'd'}, the record {COMMIT}"),
        ({"commit": COMMIT.upper()}, f"its entry names commit {COMMIT.upper()}, the record {COMMIT}"),
        ({"version": "v0.36.1"}, "its entry names version v0.36.1, the record v0.36.0"),
        ({"line": "0.35"}, "its entry names line 0.35, the record 0.36"),
        ({"conclusion": "failure"}, f"run {RUN} concluded failure"),
        ({"conclusion": "cancelled"}, f"run {RUN} concluded cancelled"),
        ({"actorId": 1}, f"run {RUN} was dispatched by user id 1"),
        ({"triggeringActorId": 1}, f"run {RUN} was triggered by user id 1"),
        ({"headBranch": "feature/x"}, f"run {RUN} ran on feature/x"),
        ({"headBranch": "release/0.35"}, f"run {RUN} ran on release/0.35"),
        ({"event": "push"}, f"run {RUN} was a push, not a workflow_dispatch"),
        ({"path": ".github/workflows/agents-canary.yml"}, f"run {RUN} is .github/workflows/agents-canary.yml, not .github/workflows/release.yml"),
    ],
    ids=["lacks-the-job", "the-job-in-another-region", "another-commit", "the-commit-in-capitals", "another-version",
         "another-line", "failed", "cancelled", "another-actor", "another-triggering-actor", "another-branch",
         "another-lines-branch", "another-event", "another-workflow"],
)
def test_a_gone_run_is_not_explained_by_an_entry_that_does_not_match(over, why):
    problems, _ = go([job()], runs={}, vouched=[entry(**over)])
    assert problems == [f"us-east-1 job-1: GitHub has no run {RUN} and {VOUCHED} on main does not vouch for v0.36.0: {why}"]


def test_an_entry_is_never_the_auditing_run_still_in_progress():
    """The in-progress exception is GitHub's to grant: a recorded run must have concluded success."""
    problems, _ = go([job()], runs={}, vouched=[entry(conclusion="in_progress")], current=RUN)
    assert len(problems) == 1 and problems[0].endswith(f"run {RUN} concluded in_progress")


def test_an_entry_never_explains_a_job_no_record_names():
    listed = entry(jobs=(("us-east-1", "job-1"), ("us-east-1", "rogue")))
    problems, _ = go([job(), job("rogue")], runs={}, vouched=[listed])
    assert problems == ["us-east-1 rogue: signed with opsybots_release_1 but in no release record and no exception"]


def test_an_entry_never_explains_a_job_whose_record_names_another_run():
    problems, _ = go([job()], records=[record(run_id=RUN + 1)], runs={}, vouched=[entry()])
    assert problems == [GONE.replace(str(RUN), str(RUN + 1))]


def test_an_entry_never_explains_a_break_glass_record():
    problems, _ = go([job()], records=[record(run_id=None)], runs={}, vouched=[entry()])
    assert problems == ["us-east-1 job-1: v0.36.0's record has no run (a break-glass release needs an exception)"]


def test_an_entry_never_explains_a_job_whose_record_is_another_regions():
    problems, _ = go([job()], records=[record(region="eu-west-1")], runs={}, vouched=[entry(jobs=(("eu-west-1", "job-1"),))])
    assert problems[0] == "us-east-1 job-1: the record that names it is eu-west-1's"
    assert len(problems) == 2 and "does not vouch for v0.36.0" in problems[1]


def test_a_vouched_job_still_has_to_be_the_release_roles_from_staging():
    def describe(region, job_id):
        return described(requested_by=f"arn:aws:sts::{OWNER}:assumed-role/AWSReservedSSO_AdministratorAccess_x/me", key="staging/v0.36.0/agent/other.zip")

    problems, _ = go([job()], runs={}, vouched=[entry()], describe=describe)
    assert len(problems) == 2
    assert "not the release role" in problems[0] and "not staging/v0.36.0/agent/cost-watchdog.zip" in problems[1]


def test_vouched_reason_never_explains_a_job_the_record_does_not_name_whoever_calls_it():
    """The match lives in vouched_reason itself, not only in audit()'s loop: an entry listing a job is
    no use without a record naming that job in that region."""
    listed = entry(jobs=(("us-east-1", "job-1"), ("us-east-1", "job-9")))
    assert audit_signing.vouched_reason(listed, record(), "us-east-1", "job-1", None, RELEASER) is None
    assert audit_signing.vouched_reason(listed, record(), "us-east-1", "job-9", None, RELEASER) == (
        "the us-east-1 record of v0.36.0 does not name us-east-1 job-9"
    )
    assert audit_signing.vouched_reason(listed, record(region="eu-west-1"), "us-east-1", "job-1", None, RELEASER) == (
        "the eu-west-1 record of v0.36.0 does not name us-east-1 job-1"
    )
    assert audit_signing.vouched_reason(entry(runId=RUN + 1), record(), "us-east-1", "job-1", None, RELEASER) == (
        f"its entry names runId {RUN + 1}, the record {RUN}"
    )


def test_run_from_vouched_is_the_run_shape_vouches_reads_and_round_trips():
    e = entry(triggeringActorId=1034048)
    run_shape = audit_signing.run_from_vouched(e)
    assert run_shape == {
        "id": RUN, "path": WORKFLOW, "event": "workflow_dispatch", "head_branch": "main", "head_sha": COMMIT,
        "actor": {"id": 1034048}, "triggering_actor": {"id": 1034048}, "conclusion": "success", "status": "completed",
    }
    assert audit_signing.run_from_vouched(entry())["triggering_actor"] is None
    facts = audit_signing.run_facts(run_shape)
    assert facts == {k: e[k] for k in facts}


# ---- while GitHub still has the run, GitHub decides and an entry must agree with it ----


def test_while_github_has_the_run_an_entry_that_agrees_passes():
    assert go([job()], vouched=[entry()]) == ([], 1)
    releaser = {"id": 1034048, "login": "example-owner"}
    assert go([job()], runs={RUN: run(triggering_actor=releaser)}, vouched=[entry(triggeringActorId=1034048)]) == ([], 1)


@pytest.mark.parametrize(
    ("over", "said"),
    [
        ({"commit": "d" * 40}, f"says head_sha {'d' * 40!r}, GitHub (which still has the run) says {COMMIT!r}"),
        ({"conclusion": "failure"}, "says conclusion 'failure', GitHub (which still has the run) says 'success'"),
        ({"path": ".github/workflows/agents-canary.yml"},
         "says path '.github/workflows/agents-canary.yml', GitHub (which still has the run) says '.github/workflows/release.yml'"),
        ({"event": "push"}, "says event 'push', GitHub (which still has the run) says 'workflow_dispatch'"),
        ({"headBranch": "release/0.36"}, "says head_branch 'release/0.36', GitHub (which still has the run) says 'main'"),
        ({"actorId": 1}, "says actor id 1, GitHub (which still has the run) says 1034048"),
        ({"triggeringActorId": 1034048}, "says triggering actor id 1034048, GitHub (which still has the run) says None"),
        ({"version": "v0.36.1"}, "says version 'v0.36.1', the record says 'v0.36.0'"),
        ({"line": "0.35"}, "says line '0.35', the record says '0.36'"),
    ],
    ids=["head-sha", "conclusion", "path", "event", "head-branch", "actor", "triggering-actor", "version", "line"],
)
def test_while_github_has_the_run_an_entry_that_disagrees_is_a_problem(over, said):
    problems, checked = go([job()], vouched=[entry(**over)])
    assert checked == 1
    assert problems == [f"run {RUN} (v0.36.0): {VOUCHED} on main {said}"]


@pytest.mark.parametrize(
    "jobs",
    [(("us-east-1", "job-2"),), (("eu-west-1", "job-1"),), (("eu-west-1", "job-1"), ("us-east-1", "job-2"))],
    ids=["another-job", "the-job-in-another-region", "both"],
)
def test_while_github_has_the_run_an_entry_must_list_every_job_the_record_names_in_its_region(jobs):
    problems, _ = go([job()], vouched=[entry(jobs=jobs)])
    assert problems == [f"us-east-1 job-1: named by v0.36.0's record of run {RUN}, but its entry in {VOUCHED} on main does not list it"]


def test_the_entry_helper_refuses_a_dict_for_a_job():
    with pytest.raises(AssertionError, match="not a .region, job id. pair"):
        entry(jobs=[{"region": "eu-west-1", "jobId": "job-1"}])


def test_github_still_decides_when_an_entry_would_vouch():
    """An entry recording success does not outvote GitHub reporting failure: both are problems."""
    problems, _ = go([job()], runs={RUN: run(conclusion="failure")}, vouched=[entry()])
    assert problems == [
        f"us-east-1 job-1: GitHub does not vouch for v0.36.0: run {RUN} concluded failure",
        f"run {RUN} (v0.36.0): {VOUCHED} on main says conclusion 'success', GitHub (which still has the run) says 'failure'",
    ]


def test_a_disagreement_about_the_run_is_reported_once_and_a_missing_job_once_per_job():
    rec = record()
    rec["artifacts"] += [
        {"name": f"agent-{i}", "kind": "agent", "key": f"agents/v0.36.0/agent-{i}.zip", "signingJobId": f"job-{i}"} for i in (2, 3)
    ]

    def describe(region, job_id):
        name = "cost-watchdog" if job_id == "job-1" else f"agent-{job_id.split('-')[1]}"
        return described(key=f"staging/v0.36.0/agent/{name}.zip")

    lacking = entry(jobs=(("us-east-1", "job-1"),), conclusion="failure")
    problems, checked = go([job(), job("job-2"), job("job-3")], records=[rec], describe=describe, vouched=[lacking])
    assert checked == 3
    assert problems == [
        f"run {RUN} (v0.36.0): {VOUCHED} on main says conclusion 'failure', GitHub (which still has the run) says 'success'",
        f"us-east-1 job-2: named by v0.36.0's record of run {RUN}, but its entry in {VOUCHED} on main does not list it",
        f"us-east-1 job-3: named by v0.36.0's record of run {RUN}, but its entry in {VOUCHED} on main does not list it",
    ]


# ---- the runs a vouch pull request is still owed for ----


def owed(run_id, version):
    return (
        f"run {run_id} ({version}) is not in {VOUCHED}; GitHub deletes it after the repository's retention: "
        f"python3 tools/release/vouch.py --version {version}"
    )


def with_jobs(*job_ids, **kw):
    """record() naming each of `job_ids`, all in its region."""
    rec = record(job=job_ids[0], **kw)
    rec["artifacts"] += [
        {"name": f"agent-{j}", "kind": "agent", "key": f"agents/{rec['version']}/agent-{j}.zip", "signingJobId": j} for j in job_ids[1:]
    ]
    return rec


def excepting(*pairs):
    return [{"region": r, "jobId": j, "reason": "break-glass"} for r, j in pairs]


def test_unvouched_runs_names_each_run_still_needing_an_entry_once():
    records = [
        record(), record(region="eu-west-1"), record(bucket="private"),
        record(run_id=RUN + 1, version="v0.36.1", job="job-9"),
        record(run_id=None, version="v0.36.2", job="bg-1"),
        record(run_id=RUN + 2, version="v0.37.0", job="v-1"),
        record(run_id=RUN + 3, version="v0.37.1", job="cur-1"),
    ]
    listed = {("us-east-1", j) for j in ("job-1", "job-9", "bg-1", "v-1", "cur-1")} | {("eu-west-1", "job-1")}
    vouched = [entry(runId=RUN + 2, version="v0.37.0", line="0.37", jobs=(("us-east-1", "v-1"),))]
    assert audit_signing.unvouched_runs(records, vouched, RUN + 3, listed=listed, exceptions=[]) == [
        owed(RUN, "v0.36.0"), owed(RUN + 1, "v0.36.1"),
    ]
    assert audit_signing.unvouched_runs([], vouched, None, listed=listed, exceptions=[]) == []


def test_a_run_whose_only_jobs_are_excepted_is_not_owed_an_entry():
    rec = with_jobs("job-1", "job-2")
    listed = {("us-east-1", "job-1"), ("us-east-1", "job-2")}
    both = excepting(("us-east-1", "job-1"), ("us-east-1", "job-2"))
    assert audit_signing.unvouched_runs([rec], [], None, listed=listed, exceptions=both) == []
    # An exception names a job in one region: the same ids excepted in another region explain nothing here.
    elsewhere = excepting(("eu-west-1", "job-1"), ("eu-west-1", "job-2"))
    assert audit_signing.unvouched_runs([rec], [], None, listed=listed, exceptions=elsewhere) == [owed(RUN, "v0.36.0")]


def test_a_run_whose_jobs_are_all_revoked_or_unlisted_is_not_owed_an_entry():
    rec = with_jobs("job-1", "job-2")
    # job-1 is listed only in another region (its record's job is gone here), job-2 not at all.
    listed = {("eu-west-1", "job-1"), ("us-east-1", "job-3")}
    assert audit_signing.unvouched_runs([rec], [], None, listed=listed, exceptions=[]) == []
    assert audit_signing.unvouched_runs([rec], [], None, listed=set(), exceptions=[]) == []


def test_one_listed_unexcepted_job_is_enough_to_owe_an_entry():
    rec = with_jobs("job-1", "job-2", "job-3")
    listed = {("us-east-1", "job-1"), ("us-east-1", "job-3")}
    exceptions = excepting(("us-east-1", "job-1"))
    assert audit_signing.unvouched_runs([rec], [], None, listed=listed, exceptions=exceptions) == [owed(RUN, "v0.36.0")]


def test_the_auditing_run_is_never_owed_an_entry_whatever_its_jobs():
    listed = {("us-east-1", "job-1")}
    assert audit_signing.unvouched_runs([record()], [], RUN, listed=listed, exceptions=[]) == []
    assert audit_signing.unvouched_runs([record()], [], RUN + 1, listed=listed, exceptions=[]) == [owed(RUN, "v0.36.0")]


# ---- the exceptions, read at the main branch's commit ----

GOOD = {"jobId": "job-1", "region": "us-east-1", "reason": "break-glass v0.36.1"}


def exceptions_text(*entries, schema=1):
    return json.dumps({"schema": schema, "_comment": "c", "exceptions": list(entries)})


def contents_of(text):
    """The contents API's answer: the file base64 encoded, wrapped every 60 characters as GitHub does."""
    return {"type": "file", "encoding": "base64", "content": base64.encodebytes(text.encode()).decode()}


SHA = "a1" * 20
REF_PATH = "/repos/{repo}/git/ref/heads/main"
FILE_PATH = "/repos/{repo}/contents/tools/release/signing-exceptions.json"


def ref_of(sha=SHA, type="commit"):
    """The git ref API's answer for refs/heads/main."""
    return {"ref": "refs/heads/main", "object": {"type": type, "sha": sha, "url": "u"}}


REF_OK = ref_of()


class ContentsGitHub:
    """GitHub as the exceptions loader sees it: the main branch's ref, and the exceptions file at the
    refs it is asked for. `answer` is the file at the branch's commit (or an error to raise); `elsewhere`
    maps any other ref (a name a tag could shadow) to the file it would serve; any other ref is a 404."""

    def __init__(self, answer, ref=REF_OK, elsewhere=None):
        self.answer = answer
        self.ref = ref
        self.elsewhere = elsewhere or {}
        self.calls = []

    def get(self, path, params=None):
        self.calls.append((path, params))
        if path == REF_PATH:
            if isinstance(self.ref, Exception):
                raise self.ref
            return self.ref
        assert path == FILE_PATH, path
        at = (params or {}).get("ref")
        answer = self.answer if at == SHA else self.elsewhere.get(at, GitHubError(f"GET {path}: HTTP 404: Not Found", status=404))
        if isinstance(answer, Exception):
            raise answer
        return answer


def test_exceptions_are_read_at_the_main_branchs_commit_never_at_a_name():
    shadow = contents_of(exceptions_text({"jobId": "shadow", "region": "us-east-1", "reason": "served for a tag named main"}))
    gh = ContentsGitHub(contents_of(exceptions_text(GOOD)), elsewhere={"main": shadow})
    assert audit_signing.load_exceptions(gh) == [GOOD]
    assert gh.calls == [(REF_PATH, None), (FILE_PATH, {"ref": SHA})]


def test_no_exceptions_is_an_empty_list():
    assert audit_signing.load_exceptions(ContentsGitHub(contents_of(exceptions_text()))) == []


def test_exceptions_that_cannot_be_read_are_an_error():
    error = GitHubError("GET x: HTTP 404: Not Found", status=404)
    with pytest.raises(audit_signing.AuditError, match="HTTP 404"):
        audit_signing.load_exceptions(ContentsGitHub(error))


def test_a_main_branch_that_cannot_be_resolved_is_an_error_and_the_file_is_never_fetched():
    gh = ContentsGitHub(contents_of(exceptions_text()), ref=GitHubError("GET x: HTTP 503: down", status=503))
    with pytest.raises(audit_signing.AuditError, match="HTTP 503"):
        audit_signing.load_exceptions(gh)
    assert gh.calls == [(REF_PATH, None)]


@pytest.mark.parametrize(
    "ref",
    [
        None,
        [],
        {},
        {"object": None},
        {"object": {"type": "commit"}},
        {"object": {"type": "commit", "sha": "main"}},
        {"object": {"type": "commit", "sha": SHA.upper()}},
        {"object": {"type": "commit", "sha": SHA[:39]}},
        {"object": {"type": "commit", "sha": 7}},
        {"object": {"type": "tag", "sha": SHA}},
    ],
    ids=["empty-body", "a-list", "no-object", "null-object", "no-sha", "a-name", "uppercase", "39-hex", "not-a-string", "a-tag-object"],
)
def test_a_main_ref_that_is_not_a_commit_sha_is_an_error_and_the_file_is_never_fetched(ref):
    gh = ContentsGitHub(contents_of(exceptions_text()), ref=ref)
    with pytest.raises(audit_signing.AuditError):
        audit_signing.load_exceptions(gh)
    assert [path for path, _ in gh.calls] == [REF_PATH]


@pytest.mark.parametrize(
    "answer",
    [
        None,
        {"type": "file", "encoding": "none", "content": ""},
        {"type": "file", "encoding": "base64"},
        {"type": "dir"},
        {"type": "file", "encoding": "base64", "content": base64.b64encode(b"{not json").decode()},
        {"type": "file", "encoding": "base64", "content": base64.b64encode(b"\xff\xfe").decode()},
        {"type": "file", "encoding": "base64", "content": "!"},
    ],
    ids=["empty-body", "encoding-none", "no-content", "a-directory", "not-json", "not-utf8", "not-base64"],
)
def test_exceptions_in_an_unreadable_shape_are_an_error(answer):
    with pytest.raises(audit_signing.AuditError):
        audit_signing.load_exceptions(ContentsGitHub(answer))


@pytest.mark.parametrize(
    ("doc", "why"),
    [
        ({"schema": 2, "exceptions": []}, "schema must be 1"),
        ({"exceptions": []}, "schema must be 1"),
        ([], "schema must be 1"),
        ({"schema": 1}, "exceptions must be a list"),
        ({"schema": 1, "exceptions": {}}, "exceptions must be a list"),
        ({"schema": 1, "exceptions": ["job-1"]}, "exception 0 is not an object"),
        ({"schema": 1, "exceptions": [{**GOOD, "jobId": ""}]}, "exception 0 has no jobId"),
        ({"schema": 1, "exceptions": [{k: v for k, v in GOOD.items() if k != "region"}]}, "exception 0 has no region"),
        ({"schema": 1, "exceptions": [{**GOOD, "reason": "  "}]}, "exception 0 has no reason"),
        ({"schema": 1, "exceptions": [{**GOOD, "reason": None}]}, "exception 0 has no reason"),
        ({"schema": 1, "exceptions": [GOOD, {**GOOD, "reason": "again"}]}, "lists us-east-1 job-1 twice"),
    ],
)
def test_invalid_exceptions_raise(doc, why):
    with pytest.raises(audit_signing.AuditError, match=why):
        audit_signing.validate_exceptions(doc)


def test_the_same_job_in_two_regions_is_not_a_duplicate():
    both = [GOOD, {**GOOD, "region": "eu-west-1"}]
    assert audit_signing.validate_exceptions({"schema": 1, "exceptions": both}) == both


def test_the_committed_exceptions_file_is_valid():
    """Valid whatever it holds: a break-glass release adds an entry, so it is not assumed empty."""
    doc = json.loads((audit_signing.HERE / "signing-exceptions.json").read_text())
    exceptions = audit_signing.validate_exceptions(doc)
    assert isinstance(exceptions, list) and exceptions == doc["exceptions"]


# ---- signing-vouched.json's shape ----

FIELDS = ("runId", "version", "line", "commit", "headBranch", "event", "path", "actorId", "triggeringActorId", "conclusion", "vouchedOn", "jobs")


def vdoc(*runs, schema=1):
    return {"schema": schema, "_comment": "c", "runs": list(runs)}


def test_the_committed_vouched_file_is_valid_and_in_the_form_vouch_writes():
    """Valid whatever it holds: it gains an entry with every release, so it is not assumed empty."""
    text = (audit_signing.HERE / "signing-vouched.json").read_text()
    doc = json.loads(text)
    entries = audit_signing.validate_vouched(doc)  # raises on a malformed entry
    assert isinstance(entries, list) and entries == doc["runs"]
    assert text == json.dumps(doc, indent=2) + "\n"
    assert audit_signing.VOUCHED_PATH == "tools/release/signing-vouched.json"


def test_a_valid_vouched_file_gives_its_entries():
    first = entry(jobs=(("us-east-1", "job-1"), ("eu-west-1", "job-1")))
    second = entry(runId=RUN + 1, version="v0.36.1", triggeringActorId=1034048, jobs=(("us-east-1", "job-2"),))
    assert audit_signing.validate_vouched(vdoc(first, second)) == [first, second]
    assert audit_signing.validate_vouched({"schema": 1, "runs": []}) == []


def bad(field, value):
    return vdoc({**entry(), field: value})


@pytest.mark.parametrize(
    ("doc", "why"),
    [
        (vdoc(schema=2), "schema must be 1"),
        (vdoc(schema=True), "schema must be 1"),
        (vdoc(schema="1"), "schema must be 1"),
        ({"runs": []}, "schema must be 1"),
        ([], "schema must be 1"),
        (None, "schema must be 1"),
        ({"schema": 1}, "runs must be a list"),
        ({"schema": 1, "runs": {}}, "runs must be a list"),
        ({"schema": 1, "runs": None}, "runs must be a list"),
        ({"schema": 1, "runs": [], "exceptions": []}, "unknown field exceptions"),
        ({"schema": 1, "_comment": 5, "runs": []}, "_comment must be a string"),
        (vdoc("run"), "run 0 is not an object"),
        *[(vdoc({k: v for k, v in entry().items() if k != f}), f"run 0 has no {f}") for f in FIELDS],
        (vdoc({**entry(), "runAttempt": 1}), "run 0 has an unknown field runAttempt"),
        (bad("runId", str(RUN)), "run 0: runId must be a positive integer"),
        (bad("runId", True), "run 0: runId must be a positive integer"),
        (bad("runId", float(RUN)), "run 0: runId must be a positive integer"),
        (bad("runId", 0), "run 0: runId must be a positive integer"),
        (bad("runId", -1), "run 0: runId must be a positive integer"),
        (bad("runId", None), "run 0: runId must be a positive integer"),
        (bad("version", 36), "run 0: version must be a canonical version"),
        (bad("version", "0.36.0"), "run 0: version must be a canonical version"),
        (bad("version", "v0.36"), "run 0: version must be a canonical version"),
        (bad("version", "v0.36.0-rc1"), "run 0: version must be a canonical version"),
        (bad("version", "v00.36.0"), "run 0: version must be a canonical version"),
        (bad("line", 0.36), "run 0: line must be v0.36.0's line, 0.36"),
        (bad("line", "0.35"), "run 0: line must be v0.36.0's line, 0.36"),
        (bad("line", ""), "run 0: line must be v0.36.0's line, 0.36"),
        (bad("commit", COMMIT.upper()), "run 0: commit must be 40 lowercase hex characters"),
        (bad("commit", COMMIT[:39]), "run 0: commit must be 40 lowercase hex characters"),
        (bad("commit", COMMIT + "c"), "run 0: commit must be 40 lowercase hex characters"),
        (bad("commit", 7), "run 0: commit must be 40 lowercase hex characters"),
        (bad("headBranch", ""), "run 0: headBranch must be a non-empty string"),
        (bad("headBranch", None), "run 0: headBranch must be a non-empty string"),
        (bad("event", 5), "run 0: event must be a non-empty string"),
        (bad("path", ""), "run 0: path must be a non-empty string"),
        (bad("conclusion", None), "run 0: conclusion must be a non-empty string"),
        (bad("conclusion", ["success"]), "run 0: conclusion must be a non-empty string"),
        (bad("actorId", "1034048"), "run 0: actorId must be an integer"),
        (bad("actorId", True), "run 0: actorId must be an integer"),
        (bad("actorId", None), "run 0: actorId must be an integer"),
        (bad("triggeringActorId", "1034048"), "run 0: triggeringActorId must be an integer or null"),
        (bad("triggeringActorId", False), "run 0: triggeringActorId must be an integer or null"),
        (bad("vouchedOn", "2026-02-30"), "run 0: vouchedOn must be a real date, YYYY-MM-DD"),
        (bad("vouchedOn", "2026-10-8"), "run 0: vouchedOn must be a real date, YYYY-MM-DD"),
        (bad("vouchedOn", "20261008"), "run 0: vouchedOn must be a real date, YYYY-MM-DD"),
        (bad("vouchedOn", "2026-10-08T00:00:00Z"), "run 0: vouchedOn must be a real date, YYYY-MM-DD"),
        (bad("vouchedOn", 20261008), "run 0: vouchedOn must be a real date, YYYY-MM-DD"),
        (bad("jobs", []), "run 0: jobs must be a non-empty list"),
        (bad("jobs", {}), "run 0: jobs must be a non-empty list"),
        (bad("jobs", None), "run 0: jobs must be a non-empty list"),
        (bad("jobs", ["job-1"]), "run 0: job 0 is not an object"),
        (bad("jobs", [{"region": "us-east-1"}]), "run 0: job 0 has no jobId"),
        (bad("jobs", [{"jobId": "job-1"}]), "run 0: job 0 has no region"),
        (bad("jobs", [{"region": "", "jobId": "job-1"}]), "run 0: job 0 has no region"),
        (bad("jobs", [{"region": "us-east-1", "jobId": 5}]), "run 0: job 0 has no jobId"),
        (bad("jobs", [{"region": "us-east-1", "jobId": "job-1", "reason": "x"}]), "run 0: job 0 has an unknown field reason"),
        (bad("jobs", [{"region": "us-east-1", "jobId": "job-1"}] * 2), "run 0: lists us-east-1 job-1 twice"),
        (vdoc(entry(), entry(jobs=(("us-east-1", "job-2"),))), f"lists run {RUN} twice"),
        (vdoc(entry(), entry(runId=RUN + 1)), f"us-east-1 job-1 is listed under run {RUN} and run {RUN + 1}"),
    ],
)
def test_invalid_vouched_files_raise(doc, why):
    with pytest.raises(audit_signing.AuditError) as exc:
        audit_signing.validate_vouched(doc)
    assert str(exc.value).startswith("signing-vouched.json: ")
    assert why in str(exc.value)


def test_an_exception_whose_job_is_not_in_the_listing_is_stale():
    listed = {"us-east-1": [job(), job("r", revoked=True), job("p", "opsybots_prerelease_1")]}
    exceptions = [
        GOOD,
        {"jobId": "old", "region": "us-east-1", "reason": "break-glass v0.35.9"},
        {"jobId": "job-1", "region": "eu-west-1", "reason": "elsewhere"},
        {"jobId": "r", "region": "us-east-1", "reason": "revoked since"},
        {"jobId": "p", "region": "us-east-1", "reason": "other profile"},
    ]
    assert audit_signing.stale_exceptions(listed, exceptions, PROFILE) == [
        f"us-east-1 old: not a listed succeeded, unrevoked {PROFILE} job any more (break-glass v0.35.9)",
        f"eu-west-1 job-1: not a listed succeeded, unrevoked {PROFILE} job any more (elsewhere)",
        f"us-east-1 r: not a listed succeeded, unrevoked {PROFILE} job any more (revoked since)",
        f"us-east-1 p: not a listed succeeded, unrevoked {PROFILE} job any more (other profile)",
    ]


# ---- the run lookup: only a 404 means "no such run" ----


class Resp:
    headers: dict = {}

    def __init__(self, body):
        self.body = body

    def read(self):
        return self.body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


class Opener:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.requests = []

    def __call__(self, req, timeout):
        self.requests.append(req)
        answer = self.answers.pop(0)
        if isinstance(answer, BaseException):
            raise answer
        return answer


def http_error(code):
    return urllib.error.HTTPError("https://api.github.com/x", code, "error", {}, io.BytesIO(b'{"message": "x"}'))


def lookup_with(*answers):
    opener = Opener(*answers)
    return audit_signing.run_lookup_of(GitHub("o/r", "tok", opener=opener, sleep=lambda s: None)), opener


def test_a_run_github_answers_404_for_is_none():
    lookup, opener = lookup_with(http_error(404))
    assert lookup(5) is None
    assert opener.requests[0].full_url == "https://api.github.com/repos/o/r/actions/runs/5"


def test_a_run_github_returns_is_returned():
    lookup, _ = lookup_with(Resp(b'{"id": 5}'))
    assert lookup(5) == {"id": 5}


@pytest.mark.parametrize("code", [401, 403, 429, 500, 503])
def test_any_other_http_error_propagates(code):
    lookup, _ = lookup_with(*[http_error(code) for _ in range(3)])
    with pytest.raises(GitHubError) as exc:
        lookup(5)
    assert exc.value.status == code


def test_a_failure_with_no_http_status_propagates():
    lookup, _ = lookup_with(urllib.error.URLError("connection refused"))
    with pytest.raises(GitHubError):
        lookup(5)


# ---- what a run released: its publish jobs and its commit's manifest, never assumed ----


def gh_with(*answers):
    opener = Opener(*answers)
    return GitHub("o/r", "tok", opener=opener, sleep=lambda s: None), opener


def page(jobs, next_url=None):
    r = Resp(json.dumps({"total_count": 99, "jobs": jobs}).encode())
    r.headers = {"Link": f'<{next_url}>; rel="next"'} if next_url else {}
    return r


def test_the_publish_jobs_of_every_attempt_are_listed_across_pages():
    second = "https://api.github.com/repos/o/r/actions/runs/5/jobs?filter=all&per_page=100&page=2"
    gh, opener = gh_with(
        page([
            {"name": "preflight", "conclusion": "success", "run_attempt": 1},
            {"name": "publish (us-east-1)", "conclusion": "failure", "run_attempt": 1},
            # Names that contain "publish" without being one of release.yml's publish jobs.
            {"name": "republish (us-east-1)", "conclusion": "success", "run_attempt": 1},
            {"name": "publishing", "conclusion": "success", "run_attempt": 1},
        ], second),
        page([{"name": "publish (us-east-1)", "conclusion": "success", "run_attempt": 2}, {"name": "verify-signing", "conclusion": "success", "run_attempt": 2}]),
    )
    assert audit_signing.publish_jobs_of(gh, 5) == [("publish (us-east-1)", "failure"), ("publish (us-east-1)", "success")]
    assert opener.requests[0].full_url == "https://api.github.com/repos/o/r/actions/runs/5/jobs?filter=all&per_page=100"
    assert opener.requests[1].full_url == second


@pytest.mark.parametrize("code", [404, 403, 500])
def test_a_jobs_listing_github_refuses_is_an_error_never_no_publish_job(code):
    gh, _ = gh_with(*[http_error(code) for _ in range(3)])
    with pytest.raises(GitHubError) as exc:
        audit_signing.publish_jobs_of(gh, 5)
    assert exc.value.status == code


@pytest.mark.parametrize("body", [b"", b"[]", b'{"total_count": 0}', b'{"jobs": [null]}', b'{"jobs": [{"conclusion": "success"}]}'],
                         ids=["empty", "a-list", "no-jobs-key", "a-null-job", "a-job-without-a-name"])
def test_a_jobs_listing_in_another_shape_is_an_audit_error(body):
    gh, _ = gh_with(Resp(body))
    with pytest.raises(audit_signing.AuditError, match="run 5's jobs"):
        audit_signing.publish_jobs_of(gh, 5)


def test_the_manifest_version_is_read_at_the_runs_commit():
    gh, opener = gh_with(Resp(json.dumps(contents_of(json.dumps({"artifactVersion": "v0.36.0"}))).encode()))
    assert audit_signing.manifest_version_at(gh, COMMIT) == "v0.36.0"
    assert opener.requests[0].full_url == f"https://api.github.com/repos/o/r/contents/agents.manifest.json?ref={COMMIT}"


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        (http_error(404), "could not read agents.manifest.json from commit"),
        (http_error(403), "could not read agents.manifest.json from commit"),
        (Resp(b'{"type": "dir"}'), "did not come back from the contents API as a base64 file"),
        (Resp(json.dumps(contents_of("{not json")).encode()), "is not valid JSON"),
        (Resp(json.dumps(contents_of("[]")).encode()), "names no artifactVersion"),
        (Resp(json.dumps(contents_of('{"artifactVersion": ""}')).encode()), "names no artifactVersion"),
        (Resp(json.dumps(contents_of('{"artifactVersion": 36}')).encode()), "names no artifactVersion"),
    ],
    ids=["404", "403", "a-directory", "not-json", "not-an-object", "empty", "not-a-string"],
)
def test_a_manifest_that_cannot_be_read_is_an_audit_error(answer, why):
    gh, _ = gh_with(answer)
    with pytest.raises(audit_signing.AuditError, match=why):
        audit_signing.manifest_version_at(gh, COMMIT)


# ---- the records, listed straight from the buckets ----


@pytest.fixture
def no_network(monkeypatch):
    def refuse(*args, **kwargs):
        raise AssertionError("collect_records must read the buckets with credentials, not over HTTPS")

    monkeypatch.setattr(urllib.request, "urlopen", refuse)


def two_regions():
    aws = {r: FakeAws() for r in ("us-east-1", "eu-west-1")}
    for region, a in aws.items():
        a.create_bucket(f"opsybots-artifacts-{region}")
    aws["us-east-1"].create_bucket(PRIVATE)
    return aws


def put_record(aws, bucket, rec):
    aws._put(bucket, f"releases/{rec['version']}.json", json.dumps(rec).encode(), "application/json")


def test_every_record_in_every_bucket_is_read_whatever_the_index_says(no_network):
    aws = two_regions()
    put_record(aws["us-east-1"], "opsybots-artifacts-us-east-1", record())
    put_record(aws["eu-west-1"], "opsybots-artifacts-eu-west-1", record(region="eu-west-1", version="v0.36.1"))
    put_record(aws["us-east-1"], PRIVATE, record(bucket="private"))
    # An index that names none of them, and one that is not a record: neither is read as one.
    aws["us-east-1"]._put("opsybots-artifacts-us-east-1", "releases/index.json", b'{"schema": 1, "releases": []}', "application/json")
    records = audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)
    assert sorted((r["region"], r["bucket"], r["version"]) for r in records) == [
        ("eu-west-1", "public", "v0.36.1"),
        ("us-east-1", "private", "v0.36.0"),
        ("us-east-1", "public", "v0.36.0"),
    ]


def test_buckets_before_the_first_release_hold_no_records(no_network):
    aws = two_regions()
    assert audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE) == []


def test_a_missing_public_bucket_is_an_error(no_network):
    aws = {"us-east-1": FakeAws()}
    aws["us-east-1"].create_bucket(PRIVATE)
    with pytest.raises(AwsError, match="NoSuchBucket"):
        audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)


def test_a_missing_private_bucket_is_an_error(no_network):
    aws = {"us-east-1": FakeAws()}
    aws["us-east-1"].create_bucket("opsybots-artifacts-us-east-1")
    with pytest.raises(AwsError, match="NoSuchBucket"):
        audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)


def seeded_with(raw, bucket="opsybots-artifacts-us-east-1", key="releases/v0.36.0.json"):
    aws = {"us-east-1": FakeAws()}
    aws["us-east-1"].create_bucket("opsybots-artifacts-us-east-1")
    aws["us-east-1"].create_bucket(PRIVATE)
    aws["us-east-1"]._put(bucket, key, raw if isinstance(raw, bytes) else json.dumps(raw).encode(), "application/json")
    return aws


def without(rec, field):
    return {k: v for k, v in rec.items() if k != field}


def with_artifact(**over):
    rec = record()
    rec["artifacts"] = [{**rec["artifacts"][0], **over}]
    return rec


@pytest.mark.parametrize(
    ("raw", "why"),
    [
        (b"{not json", "not valid JSON"),
        (b"\xff\xfe", "not valid JSON"),
        (b"[]", "not a JSON object"),
        (b"null", "not a JSON object"),
        (b'"v0.36.0"', "not a JSON object"),
        (without(record(), "version"), "has no version"),
        (without(record(), "line"), "has no line"),
        (without(record(), "commit"), "has no commit"),
        (without(record(), "region"), "has no region"),
        ({**record(), "version": 36}, "has no version"),
        ({**record(), "region": ""}, "has no region"),
        (without(record(), "artifacts"), "artifacts must be a list"),
        ({**record(), "artifacts": {}}, "artifacts must be a list"),
        ({**record(), "artifacts": ["cost-watchdog"]}, "artifact 0 is not an object"),
        (with_artifact(key=None), "artifact 0 names a signing job but has no key"),
        (with_artifact(kind=""), "artifact 0 names a signing job but has no kind"),
        (with_artifact(signingJobId=["job-1"]), "artifact 0: signingJobId must be a string"),
        ({**record(), "runId": "37254000000"}, "runId must be an integer"),
        ({**record(), "runId": True}, "runId must be an integer"),
    ],
)
def test_a_malformed_record_is_an_audit_error_naming_its_bucket_and_key(no_network, raw, why):
    aws = seeded_with(raw)
    with pytest.raises(audit_signing.AuditError) as exc:
        audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)
    assert f"s3://opsybots-artifacts-us-east-1/releases/v0.36.0.json: {why}" in str(exc.value)


def test_a_malformed_private_record_names_the_private_bucket(no_network):
    aws = seeded_with(b"[]", bucket=PRIVATE)
    with pytest.raises(audit_signing.AuditError) as exc:
        audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)
    assert f"s3://{PRIVATE}/releases/v0.36.0.json: not a JSON object" in str(exc.value)


def test_a_break_glass_record_with_no_run_is_a_well_formed_record(no_network):
    aws = seeded_with(record(run_id=None))
    assert audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE) == [record(run_id=None)]


def collect_error(aws) -> str:
    with pytest.raises(audit_signing.AuditError) as exc:
        audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)
    return str(exc.value)


@pytest.mark.parametrize(
    "key",
    ["releases/v0.36.0-b.json", "releases/v0.36.1.json", "releases/v0.36.0.json.bak", "releases/v0.36.0/again.json", "releases/v0.36.0.JSON"],
)
def test_a_record_anywhere_but_its_versions_key_is_an_audit_error(no_network, key):
    """A release writes v0.36.0's record once, at releases/v0.36.0.json, so one at any other key was written
    outside a run: read as a record, it would explain the rogue job it names by the real run it cites."""
    assert collect_error(seeded_with(rogue_beside(), key=key)) == (
        f"s3://opsybots-artifacts-us-east-1/{key}: holds a record of v0.36.0, which a release writes once, "
        "at releases/v0.36.0.json, and nowhere else"
    )


@pytest.mark.parametrize("version", ["v0.36.00", "v00.36.0", "v0.36.0-rc1", "v0.36"])
def test_a_record_of_a_version_that_is_not_canonical_is_an_audit_error(no_network, version):
    """Each sits at its own version's key, so only the canonical check stops it."""
    rec = record(version=version)
    assert collect_error(seeded_with(rec, key=f"releases/{version}.json")) == (
        f"s3://opsybots-artifacts-us-east-1/releases/{version}.json: version {version!r} is not a canonical version (vX.Y.Z)"
    )


@pytest.mark.parametrize(
    ("bucket", "rec", "why"),
    [
        ("opsybots-artifacts-us-east-1", record(region="eu-west-1"), "says it is eu-west-1's public record, but the bucket holds us-east-1's public records"),
        ("opsybots-artifacts-us-east-1", record(bucket="private"), "says it is us-east-1's private record, but the bucket holds us-east-1's public records"),
        ("opsybots-artifacts-us-east-1", record(bucket="shadow"), "says it is us-east-1's shadow record, but the bucket holds us-east-1's public records"),
        ("opsybots-artifacts-us-east-1", without(record(), "bucket"), "has no bucket"),
        (PRIVATE, record(), "says it is us-east-1's public record, but the bucket holds us-east-1's private records"),
        (PRIVATE, record(region="eu-west-1", bucket="private"), "says it is eu-west-1's private record, but the bucket holds us-east-1's private records"),
        (PRIVATE, {**record(version="v1.0.0", bucket="private"), "line": "1.0"},
         "v1.0.0's dashboard is public (from v1.0.0), so no release writes a private record of it"),
        (PRIVATE, {**record(version="v1.2.3", bucket="private"), "line": "1.2"},
         "v1.2.3's dashboard is public (from v1.0.0), so no release writes a private record of it"),
    ],
    ids=["another-region", "says-private", "an-unknown-bucket", "no-bucket", "says-public", "private-of-another-region", "private-v1.0.0", "private-v1.2.3"],
)
def test_a_record_out_of_its_place_is_an_audit_error(no_network, bucket, rec, why):
    """A public bucket holds its own region's public records; the private bucket holds us-east-1's private
    records while the dashboard is private (0.x), the only ones a release writes there (publish_sets)."""
    key = f"releases/{rec['version']}.json"
    assert collect_error(seeded_with(rec, bucket=bucket, key=key)) == f"s3://{bucket}/{key}: {why}"


def test_the_private_bucket_holds_us_east_1s_private_records_of_0x(no_network):
    rec = {**record(version="v0.99.0", bucket="private"), "line": "0.99"}
    aws = seeded_with(rec, bucket=PRIVATE, key="releases/v0.99.0.json")
    assert audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE) == [rec]


# ---- main, on fakes (never the network) ----


VOUCHED_FILE_PATH = "/repos/{repo}/contents/tools/release/signing-vouched.json"
MANIFEST_FILE_PATH = "/repos/{repo}/contents/agents.manifest.json"
JOBS_PATH = f"/repos/{{repo}}/actions/runs/{RUN}/jobs"


def vouched_text(*entries):
    return json.dumps({"schema": 1, "_comment": "c", "runs": list(entries)}, indent=2) + "\n"


class Estate:
    """What main() talks to, all of it fake: a FakeAws per home region, and a GitHub. `heads` is what
    each resolution of refs/heads/main answers, in turn (the last one repeating), so a test can move
    the branch between two resolutions; the committed files are served at SHA only. `legs` is each
    run's jobs as (name, conclusion, attempt): listed with filter=all every attempt's, otherwise only
    the latest attempt's. `manifests` is agents.manifest.json's artifactVersion at each commit."""

    def __init__(self, exceptions=None, runs=None, vouched=None):
        self.aws = {r: FakeAws() for r in REGIONS}
        for region, a in self.aws.items():
            a.create_bucket(f"opsybots-artifacts-{region}")
        self.aws["us-east-1"].create_bucket(PRIVATE)
        self.exceptions = exceptions if exceptions is not None else []
        self.runs = {RUN: run()} if runs is None else runs
        self.vouched = vouched if vouched is not None else []
        self.vouched_raw = None  # the vouched file's text, when a test serves one that is not valid
        self.heads = [SHA]
        self.exceptions_error = None
        self.vouched_error = None
        self.run_error = None
        self.legs = {RUN: [(name, conclusion, 1) for name, conclusion in LEGS] + [("verify-signing", "success", 1)]}
        self.manifests = {COMMIT: "v0.36.0"}
        self.jobs_error = None
        self.manifest_error = None
        self.manifest_raw = None  # the manifest's text, when a test serves one that is not valid
        self.profiles = []
        self.calls = []

    def publish(self, rec):
        bucket = PRIVATE if rec["bucket"] == "private" else f"opsybots-artifacts-{rec['region']}"
        put_record(self.aws[rec["region"]], bucket, rec)

    def sign(self, job_id, region="us-east-1", **over):
        listed = {"jobId": job_id, "status": "Succeeded", "profileName": PROFILE, "isRevoked": False, **described()}
        listed.update(over)
        self.aws[region].jobs[job_id] = listed

    def make_aws(self, region, profile):
        self.profiles.append(profile)
        return self.aws[region]

    def make_gh(self, repo, token):
        return self

    def get(self, path, params=None):
        self.calls.append((path, params))
        if path == REF_PATH:
            return ref_of(self.heads.pop(0) if len(self.heads) > 1 else self.heads[0])
        if path == MANIFEST_FILE_PATH:
            if self.manifest_error:
                raise self.manifest_error
            ref = (params or {}).get("ref")
            if ref not in self.manifests:
                raise GitHubError(f"GET {path}: HTTP 404: Not Found (no such ref {params})", status=404)
            raw = self.manifest_raw if self.manifest_raw is not None else json.dumps({"artifactVersion": self.manifests[ref], "homeRegions": REGIONS})
            return contents_of(raw)
        if "/contents/" in path:
            error = {FILE_PATH: self.exceptions_error, VOUCHED_FILE_PATH: self.vouched_error}[path]
            if error:
                raise error
            if params != {"ref": SHA}:
                raise GitHubError(f"GET {path}: HTTP 404: Not Found (no such ref {params})", status=404)
            if path == VOUCHED_FILE_PATH:
                return contents_of(self.vouched_raw if self.vouched_raw is not None else vouched_text(*self.vouched))
            return contents_of(exceptions_text(*self.exceptions))
        if self.run_error:
            raise self.run_error
        run_id = int(path.rsplit("/", 1)[1])
        if run_id in self.runs:
            return self.runs[run_id]
        raise GitHubError(f"GET {path}: HTTP 404: Not Found", status=404)

    def paged(self, path, key=None, params=None, limit=20):
        self.calls.append((path, params))
        if self.jobs_error:
            raise self.jobs_error
        prefix, _, rest = path.partition("/actions/runs/")
        run_id, _, tail = rest.partition("/")
        assert prefix == "/repos/{repo}" and tail == "jobs" and key == "jobs", f"the audit pages only a run's jobs, not {path}"
        legs = self.legs.get(int(run_id), [])
        if (params or {}).get("filter") != "all":
            latest = max((attempt for _, _, attempt in legs), default=0)
            legs = [leg for leg in legs if leg[2] == latest]
        return [{"name": name, "conclusion": conclusion, "run_attempt": attempt} for name, conclusion, attempt in legs]


def audit_main(estate, *argv, env=None):
    env = {"GITHUB_REPOSITORY": repo_identity.load().repository, "GH_TOKEN": "tok"} if env is None else env
    return audit_signing.main(list(argv), make_aws=estate.make_aws, make_gh=estate.make_gh, env=env)


def test_main_passes_when_every_job_is_explained(capsys):
    estate = Estate(vouched=[entry()])
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate, "--profile", "example-profile") == 0
    out = capsys.readouterr()
    assert out.out.strip() == f"audited 1 release-profile signatures in {len(REGIONS)} regions: 0 unexplained"
    assert set(estate.profiles) == {"example-profile"}


def test_main_takes_the_releaser_from_the_identity_file(release_identity, capsys):
    """The actor check compares with the reviewed file's releaserId, not a constant in the source."""
    release_identity.write_text(
        json.dumps({"schema": 1, "repository": "example-owner/example-repo", "releaserId": 42, "operatorProfile": "example-profile"})
    )
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 1
    assert f"run {RUN} was dispatched by example-owner" in capsys.readouterr().err


def test_main_refuses_when_there_is_no_identity_file_before_any_call(release_identity, capsys):
    release_identity.unlink()
    estate = Estate()
    assert audit_main(estate, env={"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "tok"}) == 2
    assert "only in the repository that releases" in capsys.readouterr().err
    assert estate.calls == [] and estate.profiles == []


def test_main_refuses_when_a_file_it_reads_is_missing_before_any_call(tmp_path, monkeypatch, capsys):
    """A missing input is exit 2 (could not finish), not a traceback (which would read as exit 1,
    unexplained signatures), and it is found before the first AWS or GitHub call."""
    estate = Estate()
    env = {"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "tok"}
    monkeypatch.setattr(audit_signing, "PROFILES_FILE", tmp_path / "missing.json")
    code = audit_signing.main([], make_aws=estate.make_aws, make_gh=estate.make_gh, env=env)
    assert code == 2
    err = capsys.readouterr().err
    assert "ERROR the audit could not finish" in err and "missing.json" in err
    assert estate.calls == [] and estate.profiles == []


def test_main_refuses_when_the_profiles_file_lacks_the_release_profile_before_any_call(tmp_path, monkeypatch, capsys):
    profiles = tmp_path / "profiles.json"
    profiles.write_text(json.dumps({"canary": {"profileName": "x"}}))
    monkeypatch.setattr(audit_signing, "PROFILES_FILE", profiles)
    estate = Estate()
    env = {"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "tok"}
    assert audit_signing.main([], make_aws=estate.make_aws, make_gh=estate.make_gh, env=env) == 2
    assert "profiles.json: no release.profileName" in capsys.readouterr().err
    assert estate.calls == [] and estate.profiles == []


def test_main_has_no_command_line_input_that_changes_which_profile_it_audits(tmp_path, capsys):
    """The profiles file is audit_signing.PROFILES_FILE, patched by tests and never named on the command
    line, so a security audit cannot be pointed at a file that names a different profile."""
    other = tmp_path / "other.json"
    other.write_text(json.dumps({"release": {"profileName": "some_other_profile"}}))
    estate = Estate()
    env = {"GITHUB_REPOSITORY": "example-owner/example-repo", "GH_TOKEN": "tok"}
    for argv in (["--profiles", str(other)], [f"--profiles={other}"]):
        with pytest.raises(SystemExit) as exit_:
            audit_signing.main(argv, make_aws=estate.make_aws, make_gh=estate.make_gh, env=env)
        assert exit_.value.code == 2
        assert "unrecognized arguments" in capsys.readouterr().err
    assert estate.calls == [] and estate.profiles == []


def test_main_reads_the_private_record_and_every_regions_jobs(capsys):
    estate = Estate()
    rec = record(job="dash-1", bucket="private")
    rec["artifacts"] = [{"name": "dashboard-web", "kind": "dashboard-web", "key": "dashboard/v0.36.0/web.zip", "signingJobId": "dash-1"}]
    estate.publish(rec)
    estate.sign("dash-1", source={"s3": {"bucketName": STAGING, "key": "staging/v0.36.0/dashboard-web/web.zip"}})
    estate.publish(record(region="eu-west-1", job="eu-1"))
    estate.sign("eu-1", region="eu-west-1", source={"s3": {"bucketName": "release-signing-opsybots-staging-eu-west-1", "key": "staging/v0.36.0/agent/cost-watchdog.zip"}})
    assert audit_main(estate) == 0
    assert "audited 2 release-profile signatures" in capsys.readouterr().out


def test_main_fails_with_exit_1_on_an_unexplained_job(capsys):
    estate = Estate()
    estate.sign("rogue")
    assert audit_main(estate) == 1
    out = capsys.readouterr()
    assert "UNEXPLAINED us-east-1 rogue: signed with opsybots_release_1 but in no release record" in out.err
    assert out.out.strip().endswith("1 unexplained")


def test_main_reports_a_run_github_no_longer_has_as_unexplained(capsys):
    estate = Estate(runs={})
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 1
    err = capsys.readouterr().err
    assert "Actions retention period" in err and f"{VOUCHED} on main does not record it" in err


def test_main_explains_a_run_github_no_longer_has_by_its_entry_on_main(capsys):
    estate = Estate(runs={}, vouched=[entry()])
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0
    out = capsys.readouterr()
    assert out.out.strip() == f"audited 1 release-profile signatures in {len(REGIONS)} regions: 0 unexplained" and out.err == ""


def test_main_reports_an_entry_that_disagrees_with_a_run_github_still_has(capsys):
    estate = Estate(vouched=[entry(conclusion="failure")])
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 1
    assert f"UNEXPLAINED run {RUN} (v0.36.0): {VOUCHED} on main says conclusion 'failure'" in capsys.readouterr().err


def test_main_prints_a_recorded_run_with_no_entry_and_still_passes(capsys):
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0
    assert capsys.readouterr().out.splitlines() == [
        f"unvouched run {RUN} (v0.36.0) is not in {VOUCHED}; GitHub deletes it after the repository's retention: "
        "python3 tools/release/vouch.py --version v0.36.0",
        f"audited 1 release-profile signatures in {len(REGIONS)} regions: 0 unexplained",
    ]


def test_main_does_not_ask_for_a_run_whose_jobs_are_all_excepted(capsys):
    estate = Estate(exceptions=[{"jobId": "job-1", "region": "us-east-1", "reason": "break-glass v0.36.0"}])
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0
    assert capsys.readouterr().out.splitlines() == [f"audited 1 release-profile signatures in {len(REGIONS)} regions: 0 unexplained"]


def test_main_does_not_ask_for_a_run_whose_jobs_are_not_listed(capsys):
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    estate.aws["us-east-1"].revoke("job-1", "aborted run")
    assert audit_main(estate) == 0
    assert capsys.readouterr().out.splitlines() == [f"audited 0 release-profile signatures in {len(REGIONS)} regions: 0 unexplained"]


def test_main_does_not_ask_for_a_run_whose_named_job_is_another_profiles(capsys):
    """The listing main() hands unvouched_runs holds the release profile's jobs only: a job of another
    profile, in the recorded run's region under the id its record names, owes the file nothing."""
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1", profileName="opsybots_prerelease_1")
    assert audit_main(estate) == 0
    assert capsys.readouterr().out.splitlines() == [f"audited 0 release-profile signatures in {len(REGIONS)} regions: 0 unexplained"]


def test_main_does_not_ask_the_auditing_run_to_be_vouched_for(capsys):
    estate = Estate(runs=in_progress())
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate, "--current-run-id", str(RUN)) == 0
    assert "unvouched" not in capsys.readouterr().out


def test_main_reads_both_committed_files_at_one_resolution_of_main(capsys):
    estate = Estate(vouched=[entry()])
    estate.heads = [SHA, "b2" * 20]  # the branch moves on between two resolutions
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0
    assert [path for path, _ in estate.calls].count(REF_PATH) == 1
    contents = [(path, params) for path, params in estate.calls if "/contents/" in path]
    # The committed files at main's commit; the run's manifest at the run's own commit, never at main's.
    assert contents == [(FILE_PATH, {"ref": SHA}), (VOUCHED_FILE_PATH, {"ref": SHA}), (MANIFEST_FILE_PATH, {"ref": COMMIT})]
    assert estate.calls[:3] == [(REF_PATH, None), (FILE_PATH, {"ref": SHA}), (VOUCHED_FILE_PATH, {"ref": SHA})]


@pytest.mark.parametrize(
    "raw",
    [
        vouched_text(entry(vouchedOn="2026-02-30")),
        vouched_text(entry(), entry()),
        json.dumps({"schema": 1, "exceptions": []}),
        "{not json",
    ],
    ids=["a-bad-date", "a-run-twice", "the-exceptions-shape", "not-json"],
)
def test_main_stops_with_exit_2_when_the_vouched_file_is_invalid(raw, capsys):
    estate = Estate()
    estate.vouched_raw = raw
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "signing-vouched.json" in out.err and "audited" not in out.out


def test_main_stops_with_exit_2_when_the_vouched_file_cannot_be_read(capsys):
    estate = Estate()
    estate.vouched_error = GitHubError("GET /repos/o/r/contents/tools/release/signing-vouched.json: HTTP 404: Not Found", status=404)
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "signing-vouched.json" in out.err and "HTTP 404" in out.err and "audited" not in out.out


def test_load_committed_resolves_main_once_and_reads_both_files_there():
    exceptions = [GOOD]
    gh = Estate(exceptions=exceptions, vouched=[entry()])
    gh.heads = [SHA, "b2" * 20]
    assert audit_signing.load_committed(gh) == (exceptions, [entry()])
    assert gh.calls == [(REF_PATH, None), (FILE_PATH, {"ref": SHA}), (VOUCHED_FILE_PATH, {"ref": SHA})]


def test_load_committed_never_reads_a_file_when_main_cannot_be_resolved():
    gh = ContentsGitHub(contents_of(exceptions_text()), ref=GitHubError("GET x: HTTP 503: down", status=503))
    with pytest.raises(audit_signing.AuditError, match="HTTP 503"):
        audit_signing.load_committed(gh)
    assert gh.calls == [(REF_PATH, None)]


def test_main_stops_with_exit_2_when_the_run_lookup_fails_for_any_other_reason(capsys):
    estate = Estate()
    estate.run_error = GitHubError("GET /repos/o/r/actions/runs/1: HTTP 503: unavailable", status=503)
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "HTTP 503" in out.err and "audited" not in out.out


def test_main_stops_with_exit_2_when_the_exceptions_cannot_be_read(capsys):
    estate = Estate()
    estate.exceptions_error = GitHubError("GET /repos/o/r/contents/x: HTTP 404: Not Found", status=404)
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "HTTP 404" in out.err and "audited" not in out.out


def test_main_stops_with_exit_2_when_the_exceptions_are_invalid(capsys):
    estate = Estate(exceptions=[{"jobId": "job-1", "region": "us-east-1", "reason": ""}])
    assert audit_main(estate) == 2
    assert "exception 0 has no reason" in capsys.readouterr().err


def test_main_stops_with_exit_2_on_an_aws_error(capsys):
    estate = Estate()
    estate.aws["eu-west-1"].bucket_names.discard("opsybots-artifacts-eu-west-1")
    assert audit_main(estate) == 2
    assert "NoSuchBucket" in capsys.readouterr().err


def test_main_lets_an_exception_explain_a_job_and_prints_the_stale_ones(capsys):
    exceptions = [
        {"jobId": "job-1", "region": "us-east-1", "reason": "break-glass v0.36.1"},
        {"jobId": "gone", "region": "us-east-1", "reason": "break-glass v0.35.9"},
    ]
    estate = Estate(exceptions=exceptions)
    estate.sign("job-1")
    assert audit_main(estate) == 0
    out = capsys.readouterr().out
    assert f"stale exception us-east-1 gone: not a listed succeeded, unrevoked {PROFILE} job any more (break-glass v0.35.9)" in out
    assert "stale exception us-east-1 job-1" not in out
    assert out.strip().endswith("0 unexplained")


def test_main_with_the_current_run_requires_its_records_jobs_to_be_listed(capsys):
    estate = Estate(runs=in_progress())
    estate.publish(record())
    assert audit_main(estate, "--current-run-id", str(RUN)) == 1
    assert "named by the current run's record but not listed" in capsys.readouterr().err
    estate.sign("job-1")
    assert audit_main(estate, "--current-run-id", str(RUN)) == 0


def test_main_stops_with_exit_2_on_a_malformed_record(capsys):
    estate = Estate()
    estate.aws["us-east-1"]._put("opsybots-artifacts-us-east-1", "releases/v0.36.0.json", b"[]", "application/json")
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "s3://opsybots-artifacts-us-east-1/releases/v0.36.0.json: not a JSON object" in out.err and "audited" not in out.out


def test_main_stops_with_exit_2_on_a_second_record_of_a_released_version(capsys):
    """The real record, its job and its entry on main all in order: the forged record beside it, citing the
    same run, is malformed state, not one more job to explain."""
    estate = Estate(vouched=[entry()])
    estate.publish(record())
    estate.sign("job-1")
    estate.aws["us-east-1"]._put("opsybots-artifacts-us-east-1", "releases/v0.36.0-b.json", json.dumps(rogue_beside()).encode(), "application/json")
    estate.sign("rogue-9", source={"s3": {"bucketName": STAGING, "key": "staging/v0.36.0/agent/evil.zip"}})
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "ERROR the audit could not finish: s3://opsybots-artifacts-us-east-1/releases/v0.36.0-b.json: holds a record of v0.36.0" in out.err
    assert "audited" not in out.out


def test_main_reports_a_record_written_in_a_region_the_run_did_not_publish_to(capsys):
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    estate.publish(record(region="ap-northeast-1", job="rogue-1"))
    estate.sign("rogue-1", region="ap-northeast-1", source={"s3": {"bucketName": "release-signing-opsybots-staging-ap-northeast-1", "key": "staging/v0.36.0/agent/cost-watchdog.zip"}})
    assert audit_main(estate) == 1
    err = capsys.readouterr().err
    assert f"UNEXPLAINED ap-northeast-1 rogue-1: GitHub does not vouch for v0.36.0: run {RUN} published nothing in ap-northeast-1" in err


@pytest.mark.parametrize("repository", ["owner/repo", "someone-else/example-repo", "example-owner/example-repo-fork", "EXAMPLE-OWNER/example-repo"])
def test_main_refuses_a_repository_other_than_ours_before_any_call(repository, capsys):
    estate = Estate()
    assert audit_main(estate, env={"GITHUB_REPOSITORY": repository, "GH_TOKEN": "tok"}) == 2
    assert "example-owner/example-repo" in capsys.readouterr().err
    assert estate.calls == [] and estate.profiles == []


@pytest.mark.parametrize("env", [{}, {"GITHUB_REPOSITORY": "example-owner/example-repo"}, {"GH_TOKEN": "tok"}], ids=["neither", "no-token", "no-repository"])
def test_main_needs_both_environment_variables(env, capsys):
    estate = Estate()
    assert audit_main(estate, env=env) == 2
    assert "GITHUB_REPOSITORY and GH_TOKEN" in capsys.readouterr().err
    assert estate.calls == []


def test_main_reads_the_exceptions_at_the_main_branchs_commit(capsys):
    estate = Estate()
    assert audit_main(estate) == 0
    assert estate.calls[:2] == [(REF_PATH, None), (FILE_PATH, {"ref": SHA})]


def test_main_reads_what_the_run_released_at_the_runs_own_commit(capsys):
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0
    assert (JOBS_PATH, {"filter": "all"}) in estate.calls
    assert (MANIFEST_FILE_PATH, {"ref": COMMIT}) in estate.calls


def test_main_reports_a_forged_record_citing_a_dry_run(capsys):
    estate = Estate()
    estate.legs = {RUN: [("publish", "skipped", 1), ("verify-signing", "success", 1)]}
    estate.manifests = {COMMIT: "v0.37.0"}
    estate.publish(forged())
    estate.sign("rogue-1", source={"s3": {"bucketName": STAGING, "key": "staging/v0.37.0/agent/cost-watchdog.zip"}})
    assert audit_main(estate) == 1
    assert f"UNEXPLAINED us-east-1 rogue-1: GitHub does not vouch for v0.37.0: run {RUN} published nothing" in capsys.readouterr().err


def test_main_reports_a_forged_record_citing_another_versions_run(capsys):
    """Before the vouch pull request for v0.36.0's run lands (once it has, its entry disagrees as well)."""
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")
    estate.publish(forged())
    estate.sign("rogue-1", source={"s3": {"bucketName": STAGING, "key": "staging/v0.37.0/agent/cost-watchdog.zip"}})
    assert audit_main(estate) == 1
    err = capsys.readouterr().err
    assert err.splitlines() == [
        f"UNEXPLAINED us-east-1 rogue-1: GitHub does not vouch for v0.37.0: run {RUN} released v0.36.0 "
        f"(agents.manifest.json at {COMMIT}), the record says v0.37.0"
    ]


def test_main_counts_a_publish_leg_from_an_earlier_attempt(capsys):
    """A resumed release: attempt 1 published, then attempt 2 re-ran only verify-signing. Only filter=all
    lists attempt 1's legs (the fake answers anything else with the latest attempt's jobs alone)."""
    estate = Estate()
    estate.legs = {RUN: [("publish (us-east-1)", "success", 1), ("verify-signing", "failure", 1), ("verify-signing", "success", 2)]}
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 0


@pytest.mark.parametrize("status", [404, 403, 503])
def test_main_stops_with_exit_2_when_the_runs_jobs_cannot_be_listed(status, capsys):
    estate = Estate()
    estate.jobs_error = GitHubError(f"GET {JOBS_PATH}: HTTP {status}: x", status=status)
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert f"HTTP {status}" in out.err and "audited" not in out.out


@pytest.mark.parametrize(
    ("set_up", "said"),
    [
        (lambda e: setattr(e, "manifest_error", GitHubError("GET x: HTTP 500: oops", status=500)), "HTTP 500"),
        (lambda e: setattr(e, "manifests", {}), "HTTP 404"),
        (lambda e: setattr(e, "manifest_raw", "{not json"), "is not valid JSON"),
        (lambda e: setattr(e, "manifest_raw", '{"homeRegions": []}'), "names no artifactVersion"),
    ],
    ids=["500", "404", "not-json", "no-version"],
)
def test_main_stops_with_exit_2_when_the_runs_manifest_cannot_be_read(set_up, said, capsys):
    estate = Estate()
    set_up(estate)
    estate.publish(record())
    estate.sign("job-1")
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert said in out.err and "agents.manifest.json" in out.err and "audited" not in out.out


# ---- several reads at once: the same verdict, and a read that fails is never passed over ----

WAIT = 5  # seconds a test waits for reads that should be in flight together before it fails


def many(region, count):
    """`count` jobs of one region, and the record that names them all."""
    rec = record(region=region)
    rec["artifacts"] = [dict(rec["artifacts"][0], signingJobId=f"{region}-{i}") for i in range(count)]
    return [job(a["signingJobId"]) for a in rec["artifacts"]], rec


def audit_many(estate, describe):
    """audit() over {region: many(region, ...)}."""
    return audit_signing.audit(
        jobs_by_region={region: jobs for region, (jobs, _) in estate.items()}, describe=describe,
        records=[rec for _, rec in estate.values()], exceptions=[], run_lookup={RUN: run()}.get,
        run_proof=proof_of({RUN: proof()}), profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER,
    )


def test_each_regions_signatures_are_read_a_few_at_once_and_never_more():
    limit = audit_signing.READS_AT_ONCE
    estate = {region: many(region, 3 * limit) for region in ("us-east-1", "eu-west-1")}
    together = threading.Barrier(len(estate) * limit)  # opens only when every region has `limit` reads in flight
    lock, now, most, read = threading.Lock(), collections.Counter(), collections.Counter(), []

    def describe(region, job_id):
        with lock:
            read.append(job_id)
            now[region] += 1
            most[region] = max(most[region], now[region])
        together.wait(timeout=WAIT)
        with lock:
            now[region] -= 1
        return described(bucket=audit_signing.staging_bucket_of("opsybots", region))

    assert audit_many(estate, describe) == ([], 6 * limit)
    assert most == {region: limit for region in estate}
    assert sorted(read) == sorted(j["jobId"] for jobs, _ in estate.values() for j in jobs)  # each one, once


def test_a_bad_signature_among_many_is_the_one_reported():
    estate = {region: many(region, 10) for region in ("us-east-1", "eu-west-1")}

    def describe(region, job_id):
        key = "staging/v0.36.0/agent/evil.zip" if job_id == "eu-west-1-7" else "staging/v0.36.0/agent/cost-watchdog.zip"
        return described(key=key, bucket=audit_signing.staging_bucket_of("opsybots", region))

    problems, checked = audit_many(estate, describe)
    assert checked == 20
    assert problems == ["eu-west-1 eu-west-1-7: signed staging/v0.36.0/agent/evil.zip, not staging/v0.36.0/agent/cost-watchdog.zip"]


def test_problems_keep_the_listings_order_whichever_read_finishes_first():
    jobs, rec = many("us-east-1", 2)
    second_answered = threading.Event()

    def describe(region, job_id):
        if job_id == "us-east-1-0":
            assert second_answered.wait(timeout=WAIT), "the second read never started while the first was in flight"
        else:
            second_answered.set()
        return described(bucket="some-other-bucket")

    problems, _ = audit_many({"us-east-1": ([jobs[0], job("rogue"), jobs[1]], rec)}, describe)
    assert [p.split(":")[0] for p in problems] == ["us-east-1 us-east-1-0", "us-east-1 rogue", "us-east-1 us-east-1-1"]


@pytest.mark.parametrize("failing", [0, 7, 19])
def test_one_read_that_fails_among_many_stops_the_audit(failing):
    estate = {"us-east-1": many("us-east-1", 20)}

    def describe(region, job_id):
        if job_id == f"us-east-1-{failing}":
            raise AwsError(f"signer describe-signing-job: {job_id} could not be read")
        return described()

    with pytest.raises(AwsError, match=f"us-east-1-{failing} could not be read"):
        audit_many(estate, describe)


def test_the_failure_reported_is_the_listings_first_whichever_happens_first():
    estate = {"us-east-1": many("us-east-1", 2)}
    second_failed = threading.Event()

    def describe(region, job_id):
        if job_id == "us-east-1-0":
            assert second_failed.wait(timeout=WAIT), "the second read never started while the first was in flight"
        else:
            second_failed.set()
        raise AwsError(f"{job_id} could not be read")

    with pytest.raises(AwsError, match="us-east-1-0 could not be read"):
        audit_many(estate, describe)


def test_every_regions_records_are_read_at_once_and_come_back_in_region_order(no_network):
    together = threading.Barrier(len(REGIONS))

    class Listed(FakeAws):
        def list_keys(self, bucket, prefix):
            if bucket != PRIVATE:
                together.wait(timeout=WAIT)
            return super().list_keys(bucket, prefix)

    aws = {region: Listed() for region in REGIONS}
    for region, a in aws.items():
        put_record(a, f"opsybots-artifacts-{region}", record(region=region))
    put_record(aws["us-east-1"], PRIVATE, record(bucket="private"))
    records = audit_signing.collect_records(aws, "opsybots-artifacts", aws["us-east-1"], PRIVATE)
    assert [(r["region"], r["bucket"]) for r in records] == [*((r, "public") for r in sorted(REGIONS)), ("us-east-1", "private")]


def test_main_lists_every_regions_jobs_at_once(monkeypatch, capsys):
    estate, together, real = Estate(), threading.Barrier(len(REGIONS)), FakeAws.list_jobs

    def list_jobs(self):
        together.wait(timeout=WAIT)
        return real(self)

    monkeypatch.setattr(FakeAws, "list_jobs", list_jobs)
    assert audit_main(estate) == 0
    assert f"audited 0 release-profile signatures in {len(REGIONS)} regions: 0 unexplained" in capsys.readouterr().out


def test_main_stops_with_exit_2_when_one_regions_listing_fails(monkeypatch, capsys):
    estate = Estate()
    estate.publish(record())
    estate.sign("job-1")

    def refuse():
        raise AwsError("signer list-signing-jobs: no answer")

    monkeypatch.setattr(estate.aws["ap-southeast-2"], "list_jobs", refuse)
    assert audit_main(estate) == 2
    out = capsys.readouterr()
    assert "signer list-signing-jobs: no answer" in out.err and "audited" not in out.out


def signer_cli(fake, region, refusals):
    """subprocess.run for awscli.Aws, answering the audit's four AWS reads from `fake` as the CLI does.
    `refusals` counts, by job id, how many more times Signer throttles that job's description."""

    def answer(cmd, capture_output, text):
        def flag(name):
            return cmd[cmd.index(name) + 1]

        assert flag("--region") == region
        op, body = cmd[2], ""
        if op == "list-signing-jobs":
            body = json.dumps({"jobs": fake.list_jobs()})
        elif op == "describe-signing-job":
            if refusals[flag("--job-id")] > 0:
                refusals[flag("--job-id")] -= 1
                refused = "An error occurred (TooManyRequestsException) when calling the DescribeSigningJob operation: Rate exceeded"
                return subprocess.CompletedProcess(cmd, 254, "", refused)
            body = json.dumps(fake.describe_job(flag("--job-id")))
        elif op == "list-objects-v2":
            body = json.dumps({"Contents": [{"Key": key} for key in fake.list_keys(flag("--bucket"), flag("--prefix"))]})
        else:
            assert op == "get-object", f"the audit only reads: {op}"
            fake.get(flag("--bucket"), flag("--key"), cmd[cmd.index("--key") + 2])
        return subprocess.CompletedProcess(cmd, 0, body, "")

    return answer


def audit_through_the_cli(refusals):
    """main() over a release of eight signatures through awscli.Aws itself, so the wrapper's retries are
    the real ones: (exit status, the pauses it made)."""
    estate, pauses = Estate(vouched=[entry(jobs=[("us-east-1", f"us-east-1-{i}") for i in range(8)])]), []
    jobs, rec = many("us-east-1", 8)
    estate.publish(rec)
    for j in jobs:
        estate.sign(j["jobId"])
    refusals = collections.Counter(refusals)

    def make_aws(region, profile):
        return Aws(region, profile, run=signer_cli(estate.aws[region], region, refusals), sleep=pauses.append)

    env = {"GITHUB_REPOSITORY": repo_identity.load().repository, "GH_TOKEN": "tok"}
    return audit_signing.main([], make_aws=make_aws, make_gh=estate.make_gh, env=env), pauses


def test_main_reads_a_throttled_signature_again_and_still_checks_every_one(capsys):
    status, pauses = audit_through_the_cli({"us-east-1-5": 2})
    out = capsys.readouterr()
    assert (status, out.err) == (0, "")
    assert out.out.strip() == f"audited 8 release-profile signatures in {len(REGIONS)} regions: 0 unexplained"
    assert pauses == list(THROTTLE_PAUSES[:2])


def test_main_stops_with_exit_2_when_one_signature_stays_throttled(capsys):
    status, pauses = audit_through_the_cli({"us-east-1-5": 1000})
    out = capsys.readouterr()
    assert status == 2
    assert "ERROR the audit could not finish: signer describe-signing-job: " in out.err and "TooManyRequestsException" in out.err
    assert "audited" not in out.out
    assert pauses == list(THROTTLE_PAUSES)


# ---- the whole path: a real publish leg, then the audit over what it left ----


def audit_of(aws, records, current=None):
    return audit_signing.audit(
        jobs_by_region={"us-east-1": aws.list_jobs()}, describe=lambda region, job_id: aws.describe_job(job_id),
        records=records, exceptions=[], run_lookup={RUN: run()}.get, run_proof=proof_of({RUN: proof()}),
        profile_name=PROFILE, release_role=ROLE, releaser_id=RELEASER, current_run_id=current,
    )


def test_a_published_leg_audits_clean_and_a_tampered_record_is_caught(builds):
    aws = fake()
    aws.job_overrides = {"requestedBy": ROLE_SESSION, "jobOwner": OWNER, "jobInvoker": OWNER}
    publish.publish_leg(aws, leg(builds))
    records = audit_signing.collect_records({"us-east-1": aws}, "opsybots-artifacts", aws, PRIVATE)
    signed = [a for r in records for a in r["artifacts"] if a.get("signingJobId")]
    assert len(signed) == 4 and {r["bucket"] for r in records} == {"public", "private"}

    assert audit_of(aws, records) == ([], 4)

    tampered = copy.deepcopy(records)
    real = next(a for r in tampered for a in r["artifacts"] if a.get("signingJobId"))
    real_id, real["signingJobId"] = real["signingJobId"], "rogue-id"
    problems, checked = audit_of(aws, tampered)
    assert checked == 4
    assert problems == [f"us-east-1 {real_id}: signed with {PROFILE} but in no release record and no exception"]

    # the same tampering, caught a second way by the run that performs the audit
    run_problems, _ = audit_signing.audit(
        jobs_by_region={"us-east-1": aws.list_jobs()}, describe=lambda region, job_id: aws.describe_job(job_id),
        records=tampered, exceptions=[], run_lookup=in_progress().get, run_proof=proof_of({RUN: proof()}), profile_name=PROFILE,
        release_role=ROLE, releaser_id=RELEASER, current_run_id=RUN,
    )
    assert "us-east-1 rogue-id: named by the current run's record but not listed as a succeeded, unrevoked job" in run_problems
