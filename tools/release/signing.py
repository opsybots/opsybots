# SPDX-License-Identifier: Apache-2.0
"""Stage, sign and check one zip (customer-edition release engineering spec 4.4, 4.10). Shared by
publish.py (the release profiles) and canary_sign.py (the pre-release profile), so both sign the
same way and refuse the same things.

The unsigned build goes into a versioned bucket in the profile's region, write-once. The signing
job's client token carries the first 16 hex of the unsigned build's sha256, so a re-run asks for the
same job rather than a stale one; a release's token also carries preflight's releasedAt as Unix
seconds (publish.signing_token), which a resume keeps and a fresh dispatch does not, so a fresh
dispatch never gets back an aborted run's jobs. Either token is at most TOKEN_LIMIT characters
(bounded_token). The job must have Succeeded, not be revoked, have used the named
profile at the pinned profile version, and have signed exactly this staging object's version. The
signed zip must be the unsigned build plus a signature (verify_artifact.py), or nothing is published.
"""

from __future__ import annotations

import hashlib
import tempfile
from pathlib import Path

from verify_artifact import verify


# Signer documents no length limit for a client token; 64 characters is the common AWS
# idempotency-token bound, so neither caller sends a longer one.
TOKEN_LIMIT = 64


class ReleaseError(Exception):
    pass


def bounded_token(token: str) -> str:
    """The signing job's client token, or ReleaseError when it is longer than TOKEN_LIMIT characters."""
    if len(token) > TOKEN_LIMIT:
        raise ReleaseError(f"signing token {token} is longer than {TOKEN_LIMIT} characters")
    return token


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def put_exact(aws, bucket: str, key: str, path: Path, content_type: str, metadata: dict | None = None) -> None:
    """Write-once; an object already there must be this exact file."""
    if aws.put_if_absent(bucket, key, path, content_type, metadata) == "exists":
        with tempfile.TemporaryDirectory() as tmp:
            existing = Path(tmp) / "existing"
            aws.get(bucket, key, existing)
            if sha256(existing) != sha256(path):
                raise ReleaseError(
                    f"s3://{bucket}/{key} already exists with different content: a human resolves this "
                    "(the release runbook, 'Resume and a partial publish')"
                )


def check_profile(aws, name: str, pinned: dict, region: str) -> None:
    got = aws.get_profile(name)
    if got.get("status") != "Active":
        raise ReleaseError(f"{name} in {region} is {got.get('status')}, not Active")
    if got.get("profileVersion") != pinned["profileVersion"] or got.get("profileVersionArn") != pinned["profileVersionArn"]:
        raise ReleaseError(
            f"{name} in {region} is at {got.get('profileVersionArn')}, but .github/release/signing-profiles.json "
            f"pins {pinned['profileVersionArn']}: a profile version never changes what customers trust silently"
        )


def stage_and_sign(
    aws,
    *,
    profile: str,
    pinned_version: str,
    bucket: str,
    staging_key: str,
    unsigned: Path,
    dest_prefix: str,
    token: str,
    fmt: dict,
    work: Path,
    label: str,
) -> tuple[str, Path]:
    """Returns (signing job id, the downloaded signed zip)."""
    put_exact(aws, bucket, staging_key, unsigned, "application/zip")
    version_id = aws.head(bucket, staging_key)["VersionId"]
    job_id = aws.start_signing_job(profile, bucket, staging_key, version_id, bucket, dest_prefix, token)
    job = aws.wait_job(job_id)
    src = job.get("source", {}).get("s3", {})
    problems = []
    if job.get("status") != "Succeeded":
        problems.append(f"status {job.get('status')}: {job.get('statusReason')}")
    if job.get("revocationRecord"):
        problems.append("revoked")
    if job.get("profileName") != profile:
        problems.append(f"job used profile {job.get('profileName')}, not {profile}")
    if job.get("profileVersion") != pinned_version:
        problems.append(f"profile version {job.get('profileVersion')} is not the pinned {pinned_version}")
    if (src.get("bucketName"), src.get("key"), src.get("version")) != (bucket, staging_key, version_id):
        problems.append(f"its source {src} is not this run's staging object")
    if problems:
        raise ReleaseError(f"signing job {job_id} for {label}: " + "; ".join(problems))
    signed = work / f"{label}.signed.zip"
    aws.get(bucket, job["signedObject"]["s3"]["key"], signed)
    bad = verify(signed, unsigned, fmt)
    if bad:
        raise ReleaseError(f"{label}: the signed zip is not this build plus a signature: {bad}")
    return job_id, signed
