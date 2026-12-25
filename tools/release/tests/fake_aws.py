# SPDX-License-Identifier: Apache-2.0
"""An in-memory stand-in for awscli.Aws: versioned S3 buckets with If-None-Match, and a Signer that
signs in the committed format (signature-format.json, probe 1): it adds a META_INF/ directory entry
and META_INF/aws_signer_signature_v1.0.SF, and nothing else."""

from __future__ import annotations

import io
import shutil
import uuid
import zipfile
from pathlib import Path

from awscli import AwsError
from verify_artifact import load_format

# The format publish.py verifies with in a real release, so the tests exercise the same one.
FORMAT = load_format()
SIGNATURE_DIR = "META_INF/"
SIGNATURE_FILE = "META_INF/aws_signer_signature_v1.0.SF"

# The only keys Aws.put may overwrite. Every other key in a release bucket is write-once.
MUTABLE_KEYS = frozenset({"agents/latest", "releases/index.json"})


def _not_found(op: str, what: str) -> AwsError:
    return AwsError(f"{op}: An error occurred (404) when calling the operation: Not Found ({what})")


def _no_such_bucket(op: str, api: str, bucket: str) -> AwsError:
    """What Aws._cli raises for a bucket that does not exist: the command, then the CLI's own text."""
    return AwsError(f"{op}: An error occurred (NoSuchBucket) when calling the {api} operation: The specified bucket does not exist")


def sign_entries(zf: zipfile.ZipFile, signature: bytes) -> None:
    """Add what Signer adds to a zip it signs (signature-format.json)."""
    zf.writestr(SIGNATURE_DIR, b"")
    zf.writestr(SIGNATURE_FILE, signature)


class FakeAws:
    def __init__(self, profiles: dict[str, dict] | None = None):
        self.buckets: dict[str, dict[str, list[dict]]] = {}  # only buckets that hold objects
        self.bucket_names: set[str] = set()  # every bucket that exists, empty or not
        self.profiles = profiles or {}
        self.jobs: dict[str, dict] = {}
        self.tokens: dict[str, str] = {}
        self.writes: list[tuple[str, str]] = []
        self.tamper = False  # make the next signed zip carry an extra, unrecorded entry
        self.job_overrides: dict = {}

    # ---- S3 ----
    def _current(self, bucket, key):
        versions = self.buckets.get(bucket, {}).get(key, [])
        return versions[-1] if versions else None

    def _version(self, op, bucket, key, version_id=None):
        """The version S3 would return, or the 404 for a missing bucket, key or version."""
        versions = self.buckets.get(bucket, {}).get(key, [])
        if version_id is None:
            found = versions[-1] if versions else None
        else:
            found = next((v for v in versions if v["VersionId"] == version_id), None)
        if found is None:
            raise _not_found(op, f"{bucket}/{key}" + (f"?versionId={version_id}" if version_id else ""))
        return found

    def create_bucket(self, name):
        """An existing, empty bucket. A write to, or a list of, a name never created is a 404, as on S3."""
        self.bucket_names.add(name)

    def _put(self, bucket, key, data, content_type="binary/octet-stream", meta=None):
        """The seeding helper tests use (and the Signer's output write): it creates its bucket. With no
        content type it stores S3's own default, binary/octet-stream."""
        self.bucket_names.add(bucket)
        v = {"VersionId": uuid.uuid4().hex, "Body": data, "ContentType": content_type, "Metadata": dict(meta or {})}
        self.buckets.setdefault(bucket, {}).setdefault(key, []).append(v)
        self.writes.append((bucket, key))
        return v

    def head(self, bucket, key):
        v = self._current(bucket, key)
        return None if v is None else {"VersionId": v["VersionId"], "Metadata": v["Metadata"], "ContentType": v["ContentType"], "ContentLength": len(v["Body"])}

    def put_if_absent(self, bucket, key, path, content_type, metadata=None):
        if bucket not in self.bucket_names:
            raise _no_such_bucket("s3api put-object", "PutObject", bucket)
        if self._current(bucket, key) is not None:
            return "exists"
        self._put(bucket, key, Path(path).read_bytes(), content_type, metadata)
        return "created"

    def put(self, bucket, key, path, content_type):
        if bucket not in self.bucket_names:
            raise _no_such_bucket("s3api put-object", "PutObject", bucket)
        if key not in MUTABLE_KEYS:
            raise AwsError(f"s3api put-object: {key} is write-once, so put may not overwrite it; use put_if_absent")
        self._put(bucket, key, Path(path).read_bytes(), content_type)

    def get(self, bucket, key, dest, version_id=None):
        v = self._version("s3api get-object", bucket, key, version_id)
        Path(dest).write_bytes(v["Body"])

    def list_keys(self, bucket, prefix):
        if bucket not in self.bucket_names:
            raise _no_such_bucket("s3api list-objects-v2", "ListObjectsV2", bucket)
        return sorted(k for k in self.buckets.get(bucket, {}) if k.startswith(prefix))

    def body(self, bucket, key) -> bytes:
        return self._version("s3api get-object", bucket, key)["Body"]

    # ---- Signer ----
    def _profile(self, name):
        if name not in self.profiles:
            raise _not_found("signer get-signing-profile", f"profile {name}")
        return self.profiles[name]

    def _job(self, job_id):
        if job_id not in self.jobs:
            raise _not_found("signer describe-signing-job", f"job {job_id}")
        return self.jobs[job_id]

    def get_profile(self, name):
        return self._profile(name)

    def start_signing_job(self, profile, bucket, key, version_id, dest_bucket, dest_prefix, token):
        if token in self.tokens:
            return self.tokens[token]
        prof = self._profile(profile)
        job_id = str(uuid.uuid4())
        source = self._version("signer start-signing-job", bucket, key, version_id)["Body"]
        out = io.BytesIO()
        with zipfile.ZipFile(io.BytesIO(source)) as src, zipfile.ZipFile(out, "w") as dst:
            for info in src.infolist():
                dst.writestr(info, src.read(info))
            sign_entries(dst, job_id.encode())
            if self.tamper:
                dst.writestr("extra.py", b"x")
        signed_key = f"{dest_prefix}{job_id}.zip"
        self._put(dest_bucket, signed_key, out.getvalue(), "application/zip")
        self.jobs[job_id] = {
            "jobId": job_id,
            "status": "Succeeded",
            "profileName": profile,
            "profileVersion": prof["profileVersion"],
            "source": {"s3": {"bucketName": bucket, "key": key, "version": version_id}},
            "signedObject": {"s3": {"bucketName": dest_bucket, "key": signed_key}},
            **self.job_overrides,
        }
        self.tokens[token] = job_id
        return job_id

    def describe_job(self, job_id):
        return self._job(job_id)

    def wait_job(self, job_id, timeout=600, every=5):
        return self._job(job_id)

    def revoke(self, job_id, reason):
        """RevokeSignature, for tests: a revoked job's description carries a revocationRecord, as a real
        DescribeSigningJob does, and never an isRevoked field (only list entries carry that)."""
        self._job(job_id)["revocationRecord"] = {
            "reason": reason,
            "revokedAt": "2026-10-08T00:00:00Z",
            "revokedBy": "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_AdministratorAccess_0/admin",
        }

    def list_jobs(self):
        """What Aws.list_jobs asks Signer for: succeeded, unrevoked jobs. Each entry carries isRevoked,
        as a ListSigningJobs entry does; a description (describe_job) does not."""
        return [dict(j, isRevoked=False) for j in self.jobs.values()
                if j["status"] == "Succeeded" and "revocationRecord" not in j]


def copytree(src: Path, dst: Path) -> Path:
    shutil.copytree(src, dst)
    return dst
