# SPDX-License-Identifier: BUSL-1.1
"""Audit every signature made with the release profiles (customer-edition release engineering spec 4.3).

The release role's signing is not emailed: a release signs about 70 times. Instead this pages
ListSigningJobs in every home region (succeeded, unrevoked, 25 a page, no profile filter), keeps the
jobs of the release profile, reads each one's requestedBy with DescribeSigningJob, and fails on any
job not explained in one of three ways. The regions are read at the same time, and a few jobs of each
at once (READS_AT_ONCE); every read has succeeded before any job is judged, and one that fails stops
the audit (exit 2). The three ways:

- A record GitHub vouches for. A public or private release record names the job; the job was
  requested by the release role, in the account that owns the job, from that region's staging bucket
  and that version's staging key; and the record's runId and commit match a run of
  .github/workflows/release.yml that GitHub (which no AWS principal can write) reports as a
  workflow_dispatch on main or release/X.Y at that commit, by the releaser, whose latest attempt succeeded,
  or which is the run performing this audit, still in progress. GitHub must also show that the run
  released the record's version in the record's region: the publish job's matrix leg for that region
  ("publish (<region>)") concluded success, and agents.manifest.json at the run's commit, read
  through the contents API, names the record's version as its artifactVersion. Without these, anyone
  who can write a record could cite a dry run (every publish job skipped), another version's real
  run, or its own version's real run from a region that run never published to (one added to the home
  regions later, whose bucket has no record of the version). The jobs are listed with filter=all,
  every attempt's: a re-run keeps the run's inputs and commit (a dry run stays one), and a resumed
  release publishes in a later attempt, so a leg that succeeded in any attempt counts, and the run's
  latest attempt must still have succeeded as above. Both reads are made once per run, and only for a
  run whose own facts vouch; a failed read stops the audit (exit 2), a 404 included, and never reads
  as vouched.
- A run GitHub no longer has, as recorded on main. GitHub deletes a run after the repository's
  Actions retention (400 days, its maximum) while Signer lists jobs for two years and an LTS line
  lasts three, so after each release, while GitHub still has the run, tools/release/vouch.py records
  what GitHub reported about it and the signing jobs its records name in
  tools/release/signing-vouched.json, which a reviewed pull request adds to main. When GitHub answers
  404 for a record's run (and only a 404), the job is explained only if that file's entry for the run
  has the record's version, line and commit, lists the job in its region, and passes the same checks
  as a live run (a recorded run is never the auditing run, so it must have concluded success); the
  job's own checks above still apply. The entry needs no record of the publish job or the manifest:
  vouch.py writes one only after GitHub showed both, and the entry binds the version and the exact
  jobs, so it explains nothing a dry run or another version's run signed. A gone run with no entry is
  reported as unexplained, not skipped. While GitHub still has the run, GitHub decides as above, and
  an entry for the run that disagrees with it (any fact the entry records, its version or line, or a
  job the record names that the entry does not list) is itself a problem: once the run is gone the
  entry would explain the wrong thing.
- A committed exception: tools/release/signing-exceptions.json names the job, its region and why
  (added by a reviewed pull request after a break-glass release).

Both committed files are read through the GitHub contents API at ONE commit, the one the main branch
points to, resolved once from refs/heads/main (never by the bare name "main", which a tag could
shadow), never from the checkout the audit runs in, so a release branch can neither excuse nor vouch
for its own signatures. The audit accepts only the repository that .github/release/identity.json
names. Unlike those two files, that one is read from the checkout, so its integrity is the code's
own, as the constants it replaced were.

The records are listed straight from each region's public bucket and from the private release bucket
with credentials, not through releases/index.json, so a missing or incomplete index neither crashes
the audit nor hides a record; a record that is not well formed stops the audit (exit 2) rather than
being skipped. So does a record out of its place. A release writes each record once: at its version's
key (releases/vX.Y.Z.json, the version canonical), in the bucket of the region and kind it names (a
region's public bucket, or the private release bucket, which holds us-east-1's records of the
versions whose dashboard is still private, 0.x, and nothing else). A record anywhere else, or a
second one of a version, region and bucket, was written outside a run: it is malformed state, not one
more job to explain, and it never explains the job it names by the real run it cites. When the audit
runs inside a release, every job the current run's records name must also be among the listed jobs. A
run that signing-vouched.json does not record yet, other than the auditing one, is printed as
"unvouched run ...", the vouch pull request still owed for it, while one of its records names a
listed job that no exception explains (a run whose jobs are all revoked, unlisted or excepted has
nothing left for the file to vouch for); that does not change the exit status.

Revoked jobs are out of scope (the probes' and an aborted run's are revoked by the runbook).

    python3 tools/release/audit_signing.py [--current-run-id <id>] [--profile <profile>]
    (GH_TOKEN and GITHUB_REPOSITORY in the environment)

Exit status: 0 every job explained; 1 some job unexplained; 2 the audit could not finish (GitHub or
AWS failed, a release record is malformed or out of its place, or an input file (agents.manifest.json,
the profiles file, a committed file) is missing, unreadable or invalid).
"""

from __future__ import annotations

import argparse
import base64
import json
import os
import re
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import layout  # noqa: E402
import repo_identity  # noqa: E402
from awscli import Aws, AwsError  # noqa: E402
from ghapi import GitHub, GitHubError  # noqa: E402
from versions import Version, is_canonical  # noqa: E402

REPO = HERE.parents[1]
# A module global, not a flag, as in publish.py and canary_sign.py: the audit's command line has no input
# that changes which profile it audits. Tests patch it.
PROFILES_FILE = REPO / ".github" / "release" / "signing-profiles.json"
EXCEPTIONS_PATH = "tools/release/signing-exceptions.json"
VOUCHED_PATH = "tools/release/signing-vouched.json"
# How many signatures of one Region are read at once. Signer allows 6 DescribeSigningJob requests a second
# in each Region, and each read is an AWS CLI process that takes half a second or more, so three at once
# stay within that; one that is throttled anyway is made again (awscli.Aws).
READS_AT_ONCE = 3
COMMIT_SHA = re.compile(r"[0-9a-f]{40}")
ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
WORKFLOW = ".github/workflows/release.yml"
MANIFEST_PATH = "agents.manifest.json"
# release.yml's publish job, as GitHub names it in a run's jobs: "publish (<region>)" for each matrix
# leg, or plain "publish" when GitHub skipped the job before expanding its matrix (a dry run).
PUBLISH_JOB = re.compile(r"publish(?: \(.+\))?")

# The fields of a signing-vouched.json entry, in the order vouch.py writes them.
VOUCHED_FIELDS = (
    "runId", "version", "line", "commit", "headBranch", "event", "path", "actorId", "triggeringActorId",
    "conclusion", "vouchedOn", "jobs",
)
# The facts an entry records of a GitHub run, each beside the name the audit reports it by: what
# vouch.py copies from GitHub's answer, and what an entry must agree with while GitHub still has the run.
RUN_FACTS = (
    ("path", "path"),
    ("event", "event"),
    ("headBranch", "head_branch"),
    ("commit", "head_sha"),
    ("actorId", "actor id"),
    ("triggeringActorId", "triggering actor id"),
    ("conclusion", "conclusion"),
)


class AuditError(Exception):
    """The audit could not reach a verdict because an input was unreadable or invalid."""


def role_of(requested_by: str) -> str | None:
    """The role name in an assumed-role session ARN or a role ARN."""
    if ":assumed-role/" in requested_by:
        return requested_by.split(":assumed-role/", 1)[1].split("/", 1)[0]
    if ":role/" in requested_by:
        return requested_by.rsplit("/", 1)[-1]
    return None


def account_of(arn: str) -> str | None:
    """The account id in an ARN, or None when the string is not one."""
    parts = arn.split(":")
    if arn.startswith("arn:") and len(parts) > 4 and parts[4]:
        return parts[4]
    return None


def staging_key_of(record: dict, artifact: dict) -> str:
    base = Path(artifact["key"]).name.removesuffix(".zip")
    return f"{layout.STAGING_PREFIX}/{record['version']}/{artifact['kind']}/{base}.zip"


def staging_bucket_of(resource_prefix: str, region: str) -> str:
    return f"release-signing-{resource_prefix}-staging-{region}"


def _id_of(actor) -> int | None:
    return actor.get("id") if isinstance(actor, dict) else None


def _who(actor) -> str:
    """A run's actor as a reason names it: the login, or the id when that is all there is (a run
    rebuilt from signing-vouched.json records ids only)."""
    login = actor.get("login") if isinstance(actor, dict) else None
    return login or f"user id {_id_of(actor)}"


def vouches(run: dict | None, record: dict, current_run_id: int | None, releaser_id: int) -> str | None:
    """Why GitHub does NOT vouch for this record's run, or None when it does. `releaser_id` is the one
    GitHub user who may release (repo_identity.load().releaser_id)."""
    if run is None:
        return (
            f"GitHub has no run {record.get('runId')} "
            "(deleted after the repository's Actions retention period, or never existed)"
        )
    branch = run.get("head_branch")
    triggering = run.get("triggering_actor")
    checks = [
        (run.get("path") == WORKFLOW, f"run {run['id']} is {run.get('path')}, not {WORKFLOW}"),
        (run.get("event") == "workflow_dispatch", f"run {run['id']} was a {run.get('event')}, not a workflow_dispatch"),
        (branch in ("main", f"release/{record['line']}"), f"run {run['id']} ran on {branch}"),
        (run.get("head_sha") == record["commit"], f"run {run['id']} built {run.get('head_sha')}, the record says {record['commit']}"),
        (_id_of(run.get("actor")) == releaser_id, f"run {run['id']} was dispatched by {_who(run.get('actor'))}"),
        (triggering is None or _id_of(triggering) == releaser_id, f"run {run['id']} was triggered by {_who(triggering)}"),
    ]
    for ok, why in checks:
        if not ok:
            return why
    if run.get("conclusion") == "success":
        return None
    if current_run_id is not None and run["id"] == current_run_id and run.get("status") != "completed":
        return None
    return f"run {run['id']} concluded {run.get('conclusion')}"


def released_reason(run: dict, record: dict, proof: dict) -> str | None:
    """Why GitHub does NOT show that this run released the record's version in the record's region, or
    None when it does. `proof` is run_proof_of()'s answer for the run: its publish jobs of every attempt,
    as (name, conclusion), and the artifactVersion of agents.manifest.json at its commit. The record's own
    region's leg must have succeeded, not just any leg: a run never published to a region added to the
    home regions after it, whose bucket therefore has no record of the version, so a record written there
    at the version's own key would otherwise borrow the run. Read for a live run only, after vouches()
    passed: a signing-vouched.json entry binds the version and the jobs itself."""
    legs = proof["publishJobs"]
    if not any(conclusion == "success" for _, conclusion in legs):
        seen = ", ".join(f"{name} {conclusion}" for name, conclusion in legs) or "no publish job at all"
        return f"run {run['id']} published nothing: no publish job of any attempt succeeded ({seen}), as in a dry run"
    leg = f"publish ({record['region']})"
    if not any(name == leg and conclusion == "success" for name, conclusion in legs):
        seen = ", ".join(f"{name} {conclusion}" for name, conclusion in legs if name == leg) or "no such job"
        return f"run {run['id']} published nothing in {record['region']}: no attempt of {leg} succeeded ({seen})"
    if proof["manifestVersion"] != record["version"]:
        return (
            f"run {run['id']} released {proof['manifestVersion']} ({MANIFEST_PATH} at {run.get('head_sha')}), "
            f"the record says {record['version']}"
        )
    return None


def run_facts(run: dict) -> dict:
    """What a signing-vouched.json entry records of a GitHub run, keyed as the entry keys it. vouch.py
    writes an entry from this, and the audit compares an entry with this while GitHub has the run."""
    triggering = run.get("triggering_actor")
    return {
        "path": run.get("path"),
        "event": run.get("event"),
        "headBranch": run.get("head_branch"),
        "commit": run.get("head_sha"),
        "actorId": _id_of(run.get("actor")),
        "triggeringActorId": None if triggering is None else _id_of(triggering),
        "conclusion": run.get("conclusion"),
    }


def run_from_vouched(entry: dict) -> dict:
    """The GitHub run an entry recorded, in the shape vouches() reads. Its status is completed: a
    recorded run is never the auditing run still in progress, so it vouches only once it concluded
    success."""
    triggering = entry["triggeringActorId"]
    return {
        "id": entry["runId"],
        "path": entry["path"],
        "event": entry["event"],
        "head_branch": entry["headBranch"],
        "head_sha": entry["commit"],
        "actor": {"id": entry["actorId"]},
        "triggering_actor": None if triggering is None else {"id": triggering},
        "conclusion": entry["conclusion"],
        "status": "completed",
    }


def vouched_jobs(entry: dict) -> set[tuple[str, str]]:
    """(region, job id) of every job an entry lists."""
    return {(j.get("region"), j.get("jobId")) for j in entry.get("jobs", []) if isinstance(j, dict)}


def vouched_reason(entry: dict, rec: dict, region: str, job_id: str, current_run_id: int | None, releaser_id: int) -> str | None:
    """Why this signing-vouched.json entry does NOT vouch for this job of this record, or None when it
    does. Every condition is checked here, the record naming the job included, so the entry explains
    only a job GitHub's record of the run would have explained: one this record names in this region,
    whose run, version, line and commit are the entry's, that the entry lists in that region, from a
    run whose recorded facts pass vouches() as a live run's would."""
    named = rec.get("region") == region and any(
        isinstance(a, dict) and a.get("signingJobId") == job_id for a in rec.get("artifacts", [])
    )
    if not named:
        return f"the {rec.get('region')} record of {rec.get('version')} does not name {region} {job_id}"
    for field in ("runId", "version", "line", "commit"):
        if entry.get(field) != rec.get(field):
            return f"its entry names {field} {entry.get(field)}, the record {rec.get(field)}"
    if (region, job_id) not in vouched_jobs(entry):
        return f"its entry for run {entry['runId']} does not list {region} {job_id}"
    return vouches(run_from_vouched(entry), rec, current_run_id, releaser_id)


def vouched_disagreements(entry: dict, run: dict, rec: dict) -> list[str]:
    """How an entry differs from the run GitHub still has, or from the record of that run. Each is a
    problem: once GitHub deletes the run, the entry would explain the wrong thing, or nothing."""
    github = run_facts(run)
    out = [
        f"says {name} {entry.get(field)!r}, GitHub (which still has the run) says {github[field]!r}"
        for field, name in RUN_FACTS
        if entry.get(field) != github[field]
    ]
    out += [
        f"says {field} {entry.get(field)!r}, the record says {rec.get(field)!r}"
        for field in ("version", "line")
        if entry.get(field) != rec.get(field)
    ]
    return out


def one_record_per_place(records: list[dict]) -> None:
    """AuditError when two records share a version, region and bucket. A release writes that record once,
    so the other was written outside it, and read as a record it would explain whatever job it names by
    the real run it cites. collect_records never returns such a pair (checked_record reads a record only
    at its version's key, in the bucket of the region and kind it names); audit() and vouch.entry_for()
    check the records they are handed anyway, whoever hands them."""
    seen: set[tuple] = set()
    for rec in records:
        place = (rec.get("version"), rec.get("region"), rec.get("bucket"))
        if place in seen:
            raise AuditError(
                f"two records of {place[0]} for {place[1]}'s {place[2]} bucket: a release writes one, so the other was written outside it"
            )
        seen.add(place)


def listed_release_jobs(jobs_by_region: dict[str, list[dict]], profile_name: str) -> set[tuple[str, str]]:
    """(region, job id) of every succeeded, unrevoked job of the release profile."""
    return {
        (region, j["jobId"])
        for region, jobs in jobs_by_region.items()
        for j in jobs
        if j.get("profileName") == profile_name and not j.get("isRevoked")
    }


def read_at_once(read, items: list, at_once: int) -> list:
    """read(item) for every item, at most `at_once` at a time: every answer, in the items' order, or the
    error of the first item in that order whose read failed (whichever failed first), never the answers
    without it. On an error the reads not yet started are cancelled and those in flight are waited for."""
    with ThreadPoolExecutor(max_workers=max(1, at_once)) as pool:
        return list(pool.map(read, items))


def by_region(read, regions: list[str]) -> dict:
    """{region: read(region)}, every Region at once (each has its own request limits)."""
    return dict(zip(regions, read_at_once(read, regions, len(regions)), strict=True))


def described_jobs(describe, named: list[tuple[str, str]]) -> dict[tuple[str, str], dict]:
    """describe(region, job id) for every pair in `named`, READS_AT_ONCE at a time in each Region."""

    def of_region(region: str) -> list[dict]:
        return read_at_once(lambda job_id: describe(region, job_id), ids[region], READS_AT_ONCE)

    ids: dict[str, list[str]] = {}
    for region, job_id in named:
        ids.setdefault(region, []).append(job_id)
    answers = by_region(of_region, list(ids))
    return {(region, job_id): desc for region in ids for job_id, desc in zip(ids[region], answers[region], strict=True)}


def audit(
    *,
    jobs_by_region: dict[str, list[dict]],
    describe,
    records: list[dict],
    exceptions: list[dict],
    run_lookup,
    run_proof,
    profile_name: str,
    release_role: str,
    releaser_id: int,
    current_run_id: int | None = None,
    resource_prefix: str = "opsybots",
    vouched=(),
) -> tuple[list[str], int]:
    """(problems, how many release-profile jobs were checked). `run_proof` is run_proof_of(): what
    GitHub shows a run released, read once per run GitHub still has and only once its facts vouch.
    `vouched` is signing-vouched.json's entries as they are on main (validate_vouched): consulted for a
    run only when GitHub answers 404 for it, and checked against GitHub while GitHub still has it. Two
    records of one version, region and bucket raise AuditError (one_record_per_place).

    `describe` is called from several threads at once (described_jobs), for every job a record names and
    no exception explains. All of those reads are done before the first job is judged, and one that fails
    raises, so the verdicts below are reached one after another, in the listing's order, on every answer."""
    one_record_per_place(records)
    by_job: dict[str, tuple[dict, dict]] = {}
    for rec in records:
        for art in rec.get("artifacts", []):
            if art.get("signingJobId"):
                by_job[art["signingJobId"]] = (rec, art)
    excepted = {(e["jobId"], e["region"]) for e in exceptions}
    vouched_by_run = {e["runId"]: e for e in vouched}
    signed = [
        (region, job["jobId"])
        for region, jobs in sorted(jobs_by_region.items())
        for job in jobs
        if job.get("profileName") == profile_name and not job.get("isRevoked")
    ]
    described = described_jobs(describe, [(r, j) for r, j in signed if (j, r) not in excepted and j in by_job])
    problems: list[str] = []
    runs: dict[int, dict | None] = {}
    proofs: dict[int, dict] = {}
    said: set[str] = set()  # a disagreement about a run is reported once, not once per job
    for region, job_id in signed:
        if (job_id, region) in excepted:
            continue
        hit = by_job.get(job_id)
        if hit is None:
            problems.append(f"{region} {job_id}: signed with {profile_name} but in no release record and no exception")
            continue
        rec, art = hit
        desc = described[region, job_id]
        source = desc.get("source", {}).get("s3", {})
        requested_by = desc.get("requestedBy", "")
        owner = desc.get("jobOwner")
        if rec.get("region") != region:
            problems.append(f"{region} {job_id}: the record that names it is {rec.get('region')}'s")
        if role_of(requested_by) != release_role:
            problems.append(f"{region} {job_id}: requested by {desc.get('requestedBy')}, not the release role")
        if account_of(requested_by) != owner:
            problems.append(f"{region} {job_id}: requested by account {account_of(requested_by)}, but the job's owner is {owner}")
        if "jobInvoker" in desc and desc["jobInvoker"] != owner:
            problems.append(f"{region} {job_id}: invoked by account {desc['jobInvoker']}, not the job's owner {owner}")
        want_bucket = staging_bucket_of(resource_prefix, region)
        if source.get("bucketName") != want_bucket:
            problems.append(f"{region} {job_id}: signed from bucket {source.get('bucketName')}, not {want_bucket}")
        if source.get("key") != staging_key_of(rec, art):
            problems.append(f"{region} {job_id}: signed {source.get('key')}, not {staging_key_of(rec, art)}")
        if "runId" not in rec:
            problems.append(f"{region} {job_id}: {rec['version']}'s record has no run (a break-glass release needs an exception)")
            continue
        run_id = rec["runId"]
        if run_id not in runs:
            runs[run_id] = run_lookup(run_id)
        run, entry = runs[run_id], vouched_by_run.get(run_id)
        if run is None:
            # GitHub no longer has the run (a 404, and only a 404): its entry on main is all that can
            # still vouch for it, and only for what GitHub's record of the run would have.
            if entry is None:
                problems.append(
                    f"{region} {job_id}: GitHub does not vouch for {rec['version']}: {vouches(None, rec, current_run_id, releaser_id)}, "
                    f"and {VOUCHED_PATH} on main does not record it"
                )
                continue
            why = vouched_reason(entry, rec, region, job_id, current_run_id, releaser_id)
            if why:
                problems.append(f"{region} {job_id}: GitHub has no run {run_id} and {VOUCHED_PATH} on main does not vouch for {rec['version']}: {why}")
            continue
        # GitHub still has the run, so GitHub decides; an entry for the run must agree with it.
        why = vouches(run, rec, current_run_id, releaser_id)
        if why is None:
            if run_id not in proofs:
                proofs[run_id] = run_proof(run)
            why = released_reason(run, rec, proofs[run_id])
        if why:
            problems.append(f"{region} {job_id}: GitHub does not vouch for {rec['version']}: {why}")
        if entry is not None:
            for disagreement in vouched_disagreements(entry, run, rec):
                problem = f"run {run_id} ({rec['version']}): {VOUCHED_PATH} on main {disagreement}"
                if problem not in said:
                    said.add(problem)
                    problems.append(problem)
            if (region, job_id) not in vouched_jobs(entry):
                problems.append(
                    f"{region} {job_id}: named by {rec['version']}'s record of run {run_id}, "
                    f"but its entry in {VOUCHED_PATH} on main does not list it"
                )
    if current_run_id is not None:
        # The run performing the audit has just signed these jobs: a listing that lacks one (a page
        # missed, a job not yet visible) must not let the audit pass over it.
        listed = listed_release_jobs(jobs_by_region, profile_name)
        for rec in records:
            if rec.get("runId") != current_run_id:
                continue
            for art in rec.get("artifacts", []):
                job_id = art.get("signingJobId")
                if job_id and (rec.get("region"), job_id) not in listed:
                    problems.append(
                        f"{rec.get('region')} {job_id}: named by the current run's record but not listed as a succeeded, unrevoked job"
                    )
    return problems, len(signed)


def stale_exceptions(jobs_by_region: dict[str, list[dict]], exceptions: list[dict], profile_name: str) -> list[str]:
    """Exceptions whose job is not among the listed release-profile jobs: nothing to excuse any more."""
    listed = listed_release_jobs(jobs_by_region, profile_name)
    return [
        f"{e['region']} {e['jobId']}: not a listed succeeded, unrevoked {profile_name} job any more ({e['reason']})"
        for e in exceptions
        if (e["region"], e["jobId"]) not in listed
    ]


def unvouched_runs(
    records: list[dict], vouched, current_run_id: int | None, *, listed: set[tuple[str, str]], exceptions: list[dict]
) -> list[str]:
    """One line per run that signing-vouched.json does not record yet and that still needs it, naming
    the vouch pull request owed for it before GitHub deletes the run. A run needs it while one of its
    records names a job in `listed` (listed_release_jobs: succeeded, unrevoked, the release profile)
    that no exception explains. A run whose jobs are all revoked, unlisted or excepted has nothing left
    for the file to vouch for (and vouch.py would refuse one that never succeeded or that GitHub has
    deleted), so it is not reported; nor is the auditing run, which can be vouched for only once it has
    succeeded. Informational: no exit status."""
    recorded = {e["runId"] for e in vouched}
    excepted = {(e["region"], e["jobId"]) for e in exceptions}
    owed: dict[int, set[str]] = {}
    for rec in records:
        run_id = rec.get("runId")
        if run_id is None or run_id == current_run_id or run_id in recorded:
            continue
        named = {(rec.get("region"), art.get("signingJobId")) for art in rec.get("artifacts", []) if art.get("signingJobId")}
        if named & (listed - excepted):
            owed.setdefault(run_id, set()).add(rec["version"])
    lines = []
    for run_id in sorted(owed):
        version = sorted(owed[run_id])[0]
        lines.append(
            f"run {run_id} ({version}) is not in {VOUCHED_PATH}; GitHub deletes it after the repository's retention: "
            f"python3 tools/release/vouch.py --version {version}"
        )
    return lines


def validate_exceptions(doc) -> list[dict]:
    """The entries of a signing-exceptions.json document, or AuditError."""
    if not isinstance(doc, dict) or doc.get("schema") != 1:
        raise AuditError("signing-exceptions.json: schema must be 1")
    entries = doc.get("exceptions")
    if not isinstance(entries, list):
        raise AuditError("signing-exceptions.json: exceptions must be a list")
    seen: set[tuple[str, str]] = set()
    for i, entry in enumerate(entries):
        if not isinstance(entry, dict):
            raise AuditError(f"signing-exceptions.json: exception {i} is not an object")
        for field in ("jobId", "region", "reason"):
            value = entry.get(field)
            if not isinstance(value, str) or not value.strip():
                raise AuditError(f"signing-exceptions.json: exception {i} has no {field}")
        key = (entry["region"], entry["jobId"])
        if key in seen:
            raise AuditError(f"signing-exceptions.json: lists {key[0]} {key[1]} twice")
        seen.add(key)
    return entries


def _real_date(value) -> bool:
    if not isinstance(value, str) or not ISO_DATE.fullmatch(value):
        return False
    try:
        date.fromisoformat(value)
    except ValueError:
        return False
    return True


def validate_vouched(doc) -> list[dict]:
    """The entries of a signing-vouched.json document, or AuditError. Strict, because the file is a
    trust anchor once GitHub has deleted a run: every field present with its type and nothing else, no
    run twice, and no job under two runs."""

    def fail(why: str) -> AuditError:
        return AuditError(f"signing-vouched.json: {why}")

    if not isinstance(doc, dict) or type(doc.get("schema")) is not int or doc["schema"] != 1:
        raise fail("schema must be 1")
    unknown = sorted(set(doc) - {"schema", "_comment", "runs"})
    if unknown:
        raise fail(f"unknown field {unknown[0]}")
    if "_comment" in doc and not isinstance(doc["_comment"], str):
        raise fail("_comment must be a string")
    entries = doc.get("runs")
    if not isinstance(entries, list):
        raise fail("runs must be a list")
    seen_runs: set[int] = set()
    listed_under: dict[tuple[str, str], int] = {}
    for i, entry in enumerate(entries):
        where = f"run {i}"
        if not isinstance(entry, dict):
            raise fail(f"{where} is not an object")
        for field in VOUCHED_FIELDS:
            if field not in entry:
                raise fail(f"{where} has no {field}")
        unknown = sorted(set(entry) - set(VOUCHED_FIELDS))
        if unknown:
            raise fail(f"{where} has an unknown field {unknown[0]}")
        run_id = entry["runId"]
        if type(run_id) is not int or run_id <= 0:
            raise fail(f"{where}: runId must be a positive integer")
        if run_id in seen_runs:
            raise fail(f"lists run {run_id} twice")
        seen_runs.add(run_id)
        version = entry["version"]
        if not isinstance(version, str) or not is_canonical(version):
            raise fail(f"{where}: version must be a canonical version (vX.Y.Z)")
        line = str(Version.parse(version).line)
        if entry["line"] != line:
            raise fail(f"{where}: line must be {version}'s line, {line}")
        if not isinstance(entry["commit"], str) or not COMMIT_SHA.fullmatch(entry["commit"]):
            raise fail(f"{where}: commit must be 40 lowercase hex characters")
        for field in ("headBranch", "event", "path", "conclusion"):
            if not isinstance(entry[field], str) or not entry[field]:
                raise fail(f"{where}: {field} must be a non-empty string")
        if type(entry["actorId"]) is not int:
            raise fail(f"{where}: actorId must be an integer")
        if entry["triggeringActorId"] is not None and type(entry["triggeringActorId"]) is not int:
            raise fail(f"{where}: triggeringActorId must be an integer or null")
        if not _real_date(entry["vouchedOn"]):
            raise fail(f"{where}: vouchedOn must be a real date, YYYY-MM-DD")
        jobs = entry["jobs"]
        if not isinstance(jobs, list) or not jobs:
            raise fail(f"{where}: jobs must be a non-empty list")
        pairs: set[tuple[str, str]] = set()
        for j, job in enumerate(jobs):
            if not isinstance(job, dict):
                raise fail(f"{where}: job {j} is not an object")
            for field in ("region", "jobId"):
                if not isinstance(job.get(field), str) or not job[field]:
                    raise fail(f"{where}: job {j} has no {field}")
            unknown = sorted(set(job) - {"region", "jobId"})
            if unknown:
                raise fail(f"{where}: job {j} has an unknown field {unknown[0]}")
            pair = (job["region"], job["jobId"])
            if pair in pairs:
                raise fail(f"{where}: lists {pair[0]} {pair[1]} twice")
            pairs.add(pair)
        for pair in sorted(pairs):
            if pair in listed_under:
                raise fail(f"{pair[0]} {pair[1]} is listed under run {listed_under[pair]} and run {run_id}")
            listed_under[pair] = run_id
    return entries


def main_commit(gh) -> str:
    """The commit the main branch points to, resolved from refs/heads/main so that a tag (or any other
    ref) named "main" cannot stand in for the branch."""
    ref = gh.get("/repos/{repo}/git/ref/heads/main")
    obj = ref.get("object") if isinstance(ref, dict) else None
    sha = obj.get("sha") if isinstance(obj, dict) else None
    if not isinstance(obj, dict) or obj.get("type") != "commit" or not isinstance(sha, str) or not COMMIT_SHA.fullmatch(sha):
        raise AuditError("GitHub did not answer refs/heads/main with a commit sha")
    return sha


def _main_sha(gh, what: str) -> str:
    try:
        return main_commit(gh)
    except GitHubError as e:
        raise AuditError(f"could not resolve the main branch to read {what}: {e}") from e


def _json_at(gh, path: str, sha: str, source: str, at: str):
    """A committed JSON file as it is at `sha`, read through the contents API; `source` and `at` name
    the commit in an error ("from the main branch", "on main"). Any failure to fetch or read it, a 404
    included, is an AuditError, never an empty document."""
    try:
        body = gh.get(f"/repos/{{repo}}/contents/{path}", {"ref": sha})
    except GitHubError as e:
        raise AuditError(f"could not read {path} {source}: {e}") from e
    if not isinstance(body, dict) or body.get("encoding") != "base64" or not isinstance(body.get("content"), str):
        raise AuditError(f"{path} {at} did not come back from the contents API as a base64 file")
    try:
        return json.loads(base64.b64decode(body["content"], validate=False).decode())
    except ValueError as e:  # binascii.Error, UnicodeDecodeError and JSONDecodeError are all ValueErrors
        raise AuditError(f"{path} {at} is not valid JSON: {e}") from e


def _committed(gh, path: str, sha: str):
    """A committed JSON file as it is at the main branch's commit `sha` (see _json_at)."""
    return _json_at(gh, path, sha, "from the main branch", "on main")


def publish_jobs_of(gh, run_id: int) -> list[tuple[str, str | None]]:
    """(name, conclusion) of every publish job of the run, in every attempt (filter=all). Any failure
    to list them, a 404 included, is an AuditError or a GitHubError, never an empty list."""
    try:
        jobs = gh.paged(f"/repos/{{repo}}/actions/runs/{run_id}/jobs", "jobs", {"filter": "all"})
    except (KeyError, TypeError) as e:  # a page that is not {"jobs": [...]}
        raise AuditError(f"GitHub did not answer run {run_id}'s jobs with a job list: {e!r}") from e
    out = []
    for job in jobs:
        if not isinstance(job, dict) or not isinstance(job.get("name"), str):
            raise AuditError(f"GitHub answered run {run_id}'s jobs with something that is not a named job: {str(job)[:200]}")
        if PUBLISH_JOB.fullmatch(job["name"]):
            out.append((job["name"], job.get("conclusion")))
    return out


def manifest_version_at(gh, sha: str) -> str:
    """agents.manifest.json's artifactVersion at the commit `sha`, through the contents API. Any
    failure to read it, a 404 included, is an AuditError."""
    where = f"at commit {sha}"
    manifest = _json_at(gh, MANIFEST_PATH, sha, f"from commit {sha}", where)
    version = manifest.get("artifactVersion") if isinstance(manifest, dict) else None
    if not isinstance(version, str) or not version:
        raise AuditError(f"{MANIFEST_PATH} {where} names no artifactVersion")
    return version


def run_proof_of(gh):
    """What audit() and vouch.py read of a run beyond the run itself, for released_reason(): the
    run's publish jobs and its commit's manifest version. Two reads, each through the GitHub token:
    the jobs need actions: read and the contents API contents: read, both of which release.yml grants
    verify-signing. Every failure propagates (exit 2), so a read that failed never vouches."""

    def proof(run: dict) -> dict:
        return {"publishJobs": publish_jobs_of(gh, run["id"]), "manifestVersion": manifest_version_at(gh, run["head_sha"])}

    return proof


def load_exceptions(gh) -> list[dict]:
    """The committed exceptions as they are at the main branch's commit (not in this checkout, not at
    the name "main"). Any failure to resolve the branch, fetch the file, or read it is an AuditError,
    never an empty list."""
    return validate_exceptions(_committed(gh, EXCEPTIONS_PATH, _main_sha(gh, EXCEPTIONS_PATH)))


def load_committed(gh) -> tuple[list[dict], list[dict]]:
    """(exceptions, vouched runs), both read at ONE resolution of the main branch, so the two files
    always come from the same commit. Any failure is an AuditError, never an empty list."""
    sha = _main_sha(gh, f"{EXCEPTIONS_PATH} and {VOUCHED_PATH}")
    return (
        validate_exceptions(_committed(gh, EXCEPTIONS_PATH, sha)),
        validate_vouched(_committed(gh, VOUCHED_PATH, sha)),
    )


def run_lookup_of(gh):
    """A run lookup for audit(): None only when GitHub answers 404 (the run is gone), and every other
    failure (rate limit, outage, bad token) propagates so it cannot read as 'no such run'."""

    def lookup(run_id: int):
        try:
            return gh.get(f"/repos/{{repo}}/actions/runs/{run_id}")
        except GitHubError as e:
            if e.status == 404:
                return None
            raise

    return lookup


def checked_record(rec, bucket: str, key: str, region: str, label: str) -> dict:
    """The record, if it has what the audit reads from one and is the one record its place can hold;
    otherwise an AuditError naming where it is. The place is `bucket` at `key`: the public bucket of
    `region` (label "public"), or the private bucket (label "private", region layout.PRIVATE_REGION). A
    release writes a version's record once, at layout.record_key(version), naming the region and bucket
    it writes it to, and writes the private bucket only while the dashboard is private (0.x), so a record
    anywhere else was written outside a run and must not explain the job it names by the run it cites."""
    where = f"s3://{bucket}/{key}"
    if not isinstance(rec, dict):
        raise AuditError(f"{where}: not a JSON object")
    for field in ("version", "line", "commit", "region", "bucket"):
        if not isinstance(rec.get(field), str) or not rec[field]:
            raise AuditError(f"{where}: has no {field}")
    artifacts = rec.get("artifacts")
    if not isinstance(artifacts, list):
        raise AuditError(f"{where}: artifacts must be a list")
    for i, art in enumerate(artifacts):
        if not isinstance(art, dict):
            raise AuditError(f"{where}: artifact {i} is not an object")
        if "signingJobId" in art and not isinstance(art["signingJobId"], str):
            raise AuditError(f"{where}: artifact {i}: signingJobId must be a string")
        if art.get("signingJobId"):
            for field in ("key", "kind"):
                if not isinstance(art.get(field), str) or not art[field]:
                    raise AuditError(f"{where}: artifact {i} names a signing job but has no {field}")
    if "runId" in rec and type(rec["runId"]) is not int:
        raise AuditError(f"{where}: runId must be an integer")
    version = rec["version"]
    if not is_canonical(version):
        raise AuditError(f"{where}: version {version!r} is not a canonical version (vX.Y.Z)")
    if key != layout.record_key(version):
        raise AuditError(f"{where}: holds a record of {version}, which a release writes once, at {layout.record_key(version)}, and nowhere else")
    if (rec["region"], rec["bucket"]) != (region, label):
        raise AuditError(f"{where}: says it is {rec['region']}'s {rec['bucket']} record, but the bucket holds {region}'s {label} records")
    if label == "private" and layout.dashboard_is_public(version):
        raise AuditError(
            f"{where}: {version}'s dashboard is public (from {layout.PUBLIC_DASHBOARD_FROM}), so no release writes a private record of it"
        )
    return rec


def _records_in(aws, bucket: str, into: Path, region: str, label: str) -> list[dict]:
    into.mkdir()
    out = []
    for key in aws.list_keys(bucket, "releases/v"):
        path = into / Path(key).name
        aws.get(bucket, key, path)
        try:
            rec = json.loads(path.read_text())
        except ValueError as e:  # JSONDecodeError and UnicodeDecodeError
            raise AuditError(f"s3://{bucket}/{key}: not valid JSON: {e}") from e
        out.append(checked_record(rec, bucket, key, region, label))
    return out


def collect_records(aws_by_region: dict[str, Aws], artifacts_prefix: str, private_aws, private_bucket: str) -> list[dict]:
    """Every release record in every region's public bucket and in the private release bucket, listed
    (not taken from releases/index.json), read with the caller's credentials, and each checked against
    the place it was read from (checked_record)."""
    with tempfile.TemporaryDirectory() as tmp:

        def public(region: str) -> list[dict]:
            return _records_in(aws_by_region[region], f"{artifacts_prefix}-{region}", Path(tmp) / region, region, "public")

        records = [rec for found in by_region(public, sorted(aws_by_region)).values() for rec in found]
        records += _records_in(private_aws, private_bucket, Path(tmp) / "private", layout.PRIVATE_REGION, "private")
    return records


def _read_json(path: Path):
    """A JSON input file, or an AuditError naming it: a missing or unreadable file must refuse the
    audit (exit 2), not crash it."""
    try:
        return json.loads(path.read_text())
    except OSError as e:
        raise AuditError(f"{path}: cannot be read: {e.strerror or e}") from e
    except ValueError as e:  # JSONDecodeError and UnicodeDecodeError
        raise AuditError(f"{path}: not valid JSON: {e}") from e


def _field(doc, path: Path, *keys: str):
    """doc[keys[0]][keys[1]]..., or an AuditError naming the file and the path that is missing."""
    node = doc
    for key in keys:
        try:
            node = node[key]
        except (KeyError, TypeError, IndexError):
            raise AuditError(f"{path}: no {'.'.join(keys)}") from None
    return node


def main(argv: list[str] | None = None, *, make_aws=Aws, make_gh=GitHub, env=None) -> int:
    env = os.environ if env is None else env
    ap = argparse.ArgumentParser(description="Audit every signature made with the release profiles.")
    ap.add_argument("--current-run-id", type=int)
    ap.add_argument("--profile", help="AWS CLI profile (the monthly run from a laptop)")
    ap.add_argument("--artifacts-prefix", default="opsybots-artifacts")
    ap.add_argument("--resource-prefix", default="opsybots")
    args = ap.parse_args(argv)
    try:
        # Every input is read here, before the first AWS or GitHub call, and an unreadable one is a
        # refusal (exit 2) naming the file, never a traceback (exit 1 means unexplained signatures).
        identity = repo_identity.load()
        manifest_path = REPO / "agents.manifest.json"
        regions = _field(_read_json(manifest_path), manifest_path, "homeRegions")
        profile_name = _field(_read_json(PROFILES_FILE), PROFILES_FILE, "release", "profileName")
        repository, token = env.get("GITHUB_REPOSITORY"), env.get("GH_TOKEN")
        if not repository or not token:
            raise AuditError("GITHUB_REPOSITORY and GH_TOKEN must both be set")
        if repository != identity.repository:
            raise AuditError(f"GITHUB_REPOSITORY is {repository!r}, not {identity.repository}: the exceptions are read from that repository only")
        aws = {r: make_aws(r, args.profile) for r in regions}
        gh = make_gh(repository, token)
        exceptions, vouched = load_committed(gh)
        jobs_by_region = by_region(lambda r: aws[r].list_jobs(), regions)
        records = collect_records(aws, args.artifacts_prefix, aws["us-east-1"], f"release-signing-{args.resource_prefix}-private-releases")
        problems, checked = audit(
            jobs_by_region=jobs_by_region,
            describe=lambda r, j: aws[r].describe_job(j),
            records=records,
            exceptions=exceptions,
            run_lookup=run_lookup_of(gh),
            run_proof=run_proof_of(gh),
            profile_name=profile_name,
            release_role=f"{args.resource_prefix}-github-actions-release",
            releaser_id=identity.releaser_id,
            current_run_id=args.current_run_id,
            resource_prefix=args.resource_prefix,
            vouched=vouched,
        )
    except (AuditError, GitHubError, AwsError, ValueError) as e:
        print(f"ERROR the audit could not finish: {e}", file=sys.stderr)
        return 2
    for stale in stale_exceptions(jobs_by_region, exceptions, profile_name):
        print(f"stale exception {stale}")
    listed = listed_release_jobs(jobs_by_region, profile_name)
    for owed in unvouched_runs(records, vouched, args.current_run_id, listed=listed, exceptions=exceptions):
        print(f"unvouched {owed}")
    for p in problems:
        print(f"UNEXPLAINED {p}", file=sys.stderr)
    print(f"audited {checked} release-profile signatures in {len(regions)} regions: {len(problems)} unexplained")
    return 1 if problems else 0


if __name__ == "__main__":
    raise SystemExit(main())
