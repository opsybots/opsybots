# SPDX-License-Identifier: BUSL-1.1
"""Record a release's run on main while GitHub still has it (customer-edition release engineering spec 4.3).

The signing audit explains a release-profile job by the release.yml run that made it, as GitHub
reports it. GitHub deletes a run after the repository's Actions retention (400 days, its maximum)
while Signer lists jobs for two years and an LTS line lasts three, so after each release, once its run
has succeeded, this records what GitHub reports about the run (path, event, branch, commit, actors,
conclusion) and every signing job the release's records name in tools/release/signing-vouched.json.
A reviewed pull request adds that to main, and the audit reads it from main when GitHub answers 404
for the run (audit_signing.py).

    python3 tools/release/vouch.py --version vX.Y.Z [--profile <profile>]
        [--artifacts-prefix opsybots-artifacts] [--resource-prefix opsybots]
    (GH_TOKEN, and GITHUB_REPOSITORY set to the repository .github/release/identity.json names, in the environment)

It reads every record of the version from each home region's public bucket and from the private
release bucket, listed with credentials as the audit does, and writes nothing unless GitHub vouches
for the run exactly as the audit would, outside a run: a workflow_dispatch of release.yml on main or
the version's release branch, at the records' commit, by the releaser, whose latest attempt concluded
success, whose publish leg in each record's region succeeded (in any attempt), and whose commit's
agents.manifest.json names the version. That is why an entry needs no field for either: the audit's
fallback trusts an entry only as far as vouch.py checked it, and the entry binds the version and the
exact jobs.

Exit status: 0 recorded, or already recorded identically (the file untouched); 1 refused, nothing
written (no record of the version; a record with no run, which is a break-glass release that
signing-exceptions.json explains instead; records that disagree on the run, commit or line; a run
GitHub no longer has; a run GitHub does not vouch for, or that GitHub does not show released the
version in every record's region; no signing job; an entry for the run already there that differs in
anything but vouchedOn; a job already listed under another run); 2 it could not read (AWS, GitHub
other than a 404, an invalid signing-vouched.json, a missing .github/release/identity.json, a bad
version or environment, a release record of any version that is malformed or out of its place, as the
audit reads them, or two records of the version for one region and bucket, whose jobs it never folds
into one entry).
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import repo_identity  # noqa: E402
from audit_signing import (  # noqa: E402
    REPO,
    VOUCHED_FIELDS,
    VOUCHED_PATH,
    AuditError,
    collect_records,
    one_record_per_place,
    released_reason,
    run_facts,
    run_lookup_of,
    run_proof_of,
    validate_vouched,
    vouches,
)
from awscli import Aws, AwsError  # noqa: E402
from ghapi import GitHub, GitHubError  # noqa: E402
from versions import is_canonical  # noqa: E402

VOUCHED_FILE = HERE / "signing-vouched.json"


class Refused(Exception):
    """vouch.py will not record this run (exit 1, nothing written)."""


def _utc_today():
    return datetime.now(timezone.utc).date()


def read_vouched(path: Path) -> tuple[dict, list[dict]]:
    """The checkout's signing-vouched.json and its entries, or AuditError (exit 2)."""
    try:
        doc = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        raise AuditError(f"signing-vouched.json: could not read {path}: {e}") from e
    return doc, validate_vouched(doc)


def the_one(records: list[dict], field: str, version: str):
    """The value every record of the version agrees on, or Refused naming each one's."""
    values = {rec[field] for rec in records}
    if len(values) != 1:
        where = ", ".join(sorted(f"{rec['region']} {rec.get('bucket')}: {rec[field]}" for rec in records))
        raise Refused(f"the records of {version} disagree on {field} ({where})")
    return values.pop()


def entry_for(version: str, records: list[dict], run_lookup, vouched_on: str, run_proof, releaser_id: int) -> dict:
    """The entry for this version's run, from its records and GitHub's answers for the run (the run,
    and run_proof's publish jobs and manifest version), or Refused."""
    if not records:
        raise Refused(f"no release record of {version} in any home region's public bucket or the private release bucket")
    one_record_per_place(records)  # never folds a second record's jobs into the entry
    for rec in records:
        if "runId" not in rec:
            raise Refused(
                f"the {rec['region']} {rec.get('bucket')} record of {version} has no runId: a break-glass release is explained "
                "by entries in tools/release/signing-exceptions.json instead, not by a vouched run"
            )
    run_id = the_one(records, "runId", version)
    commit = the_one(records, "commit", version)
    line = the_one(records, "line", version)
    jobs = sorted({(rec["region"], art["signingJobId"]) for rec in records for art in rec["artifacts"] if art.get("signingJobId")})
    if not jobs:
        raise Refused(f"no artifact of {version}'s records names a signing job: there is nothing to vouch for")
    run = run_lookup(run_id)
    if run is None:
        raise Refused(
            f"GitHub no longer has run {run_id} ({version}): it deletes runs after the repository's Actions retention, so it is "
            "too late to vouch for it; its signatures need entries in tools/release/signing-exceptions.json instead"
        )
    if not isinstance(run, dict) or run.get("id") != run_id:
        raise AuditError(f"GitHub answered run {run_id} with something else: {str(run)[:200]}")
    if run.get("status") != "completed":
        raise Refused(f"run {run_id} ({version}) is still {run.get('status')}: vouch for it once it has concluded success")
    for rec in records:
        why = vouches(run, rec, None, releaser_id)
        if why:
            raise Refused(f"GitHub does not vouch for {version}'s run: {why}")
    proof = run_proof(run)
    for rec in records:
        why = released_reason(run, rec, proof)
        if why:
            raise Refused(f"GitHub does not vouch for {version}'s run: {why}")
    # What GitHub reports about the run (its head_sha is the records' commit: vouches() checked it),
    # what the records say, and today, in the order the file lists an entry's fields.
    known = {
        **run_facts(run),
        "runId": run_id,
        "version": version,
        "line": line,
        "commit": commit,
        "vouchedOn": vouched_on,
        "jobs": [{"region": region, "jobId": job_id} for region, job_id in jobs],
    }
    return {field: known[field] for field in VOUCHED_FIELDS}


def comparable(entry: dict) -> dict:
    """An entry without vouchedOn, its jobs in order: two entries that compare equal record the same run."""
    out = {field: entry[field] for field in VOUCHED_FIELDS if field not in ("vouchedOn", "jobs")}
    out["jobs"] = sorted((j["region"], j["jobId"]) for j in entry["jobs"])
    return out


def differences(existing: dict, entry: dict) -> list[str]:
    """How the entry already in the file differs from the one GitHub and the records give now."""
    was, now = comparable(existing), comparable(entry)
    out = []
    for field in was:
        if was[field] == now[field]:
            continue
        if field == "jobs":
            only_file = [f"{r} {j}" for r, j in sorted(set(was["jobs"]) - set(now["jobs"]))]
            only_now = [f"{r} {j}" for r, j in sorted(set(now["jobs"]) - set(was["jobs"]))]
            out.append(f"jobs (only in the file: {', '.join(only_file) or 'none'}; only in the records: {', '.join(only_now) or 'none'})")
        else:
            out.append(f"{field} ({was[field]!r} in the file, {now[field]!r} now)")
    return out


def main(argv: list[str] | None = None, *, make_aws=Aws, make_gh=GitHub, env=None, vouched_path: Path | None = None, today=None) -> int:
    env = os.environ if env is None else env
    path = VOUCHED_FILE if vouched_path is None else Path(vouched_path)
    today = _utc_today if today is None else today
    ap = argparse.ArgumentParser(description="Record a release's run and signing jobs in signing-vouched.json.")
    ap.add_argument("--version", required=True)
    ap.add_argument("--profile", help="AWS CLI profile (the operator's SSO admin profile, from a laptop)")
    ap.add_argument("--artifacts-prefix", default="opsybots-artifacts")
    ap.add_argument("--resource-prefix", default="opsybots")
    args = ap.parse_args(argv)
    regions = json.loads((REPO / "agents.manifest.json").read_text())["homeRegions"]
    try:
        identity = repo_identity.load()
        repository, token = env.get("GITHUB_REPOSITORY"), env.get("GH_TOKEN")
        if not repository or not token:
            raise AuditError("GITHUB_REPOSITORY and GH_TOKEN must both be set")
        if repository != identity.repository:
            raise AuditError(f"GITHUB_REPOSITORY is {repository!r}, not {identity.repository}: only that repository's runs are recorded")
        if not is_canonical(args.version):
            raise AuditError(f"{args.version!r} is not a canonical version (vX.Y.Z, no suffix, no leading zeros)")
        doc, entries = read_vouched(path)
        aws = {r: make_aws(r, args.profile) for r in regions}
        private = f"release-signing-{args.resource_prefix}-private-releases"
        records = [rec for rec in collect_records(aws, args.artifacts_prefix, aws["us-east-1"], private) if rec["version"] == args.version]
        gh = make_gh(repository, token)
        entry = entry_for(args.version, records, run_lookup_of(gh), today().isoformat(), run_proof_of(gh), identity.releaser_id)
        run_id = entry["runId"]
        existing = next((e for e in entries if e["runId"] == run_id), None)
        if existing is not None:
            if comparable(existing) == comparable(entry):
                print(f"run {run_id} ({args.version}) is already recorded")
                return 0
            raise Refused(
                f"{VOUCHED_PATH} already records run {run_id} differently: {'; '.join(differences(existing, entry))}. "
                "Settle it in a reviewed pull request; this tool never rewrites an entry"
            )
        mine = {(j["region"], j["jobId"]) for j in entry["jobs"]}
        for other in entries:
            taken = sorted(mine & {(j["region"], j["jobId"]) for j in other["jobs"]})
            if taken:
                listed = ", ".join(f"{region} {job_id}" for region, job_id in taken)
                raise Refused(f"{listed} already listed under run {other['runId']} ({other['version']}) in {VOUCHED_PATH}")
        doc["runs"] = sorted([*entries, entry], key=lambda e: e["runId"])
        text = json.dumps(doc, indent=2) + "\n"
        validate_vouched(json.loads(text))
        path.write_text(text, encoding="utf-8")
        validate_vouched(json.loads(path.read_text(encoding="utf-8")))
    except Refused as e:
        print(f"REFUSED {e}", file=sys.stderr)
        return 1
    except (AuditError, GitHubError, AwsError, ValueError) as e:
        print(f"ERROR could not vouch: {e}", file=sys.stderr)
        return 2
    regions_signed = {j["region"] for j in entry["jobs"]}
    print(
        f"recorded run {run_id} ({args.version}): {len(entry['jobs'])} signing jobs in {len(regions_signed)} regions; "
        f"open a pull request to main with {VOUCHED_PATH}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
