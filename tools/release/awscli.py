# SPDX-License-Identifier: Apache-2.0
"""The S3 and Signer calls tools/release makes, through the AWS CLI (standard library only: no boto3).

Every write to a release bucket goes through put_if_absent, which sends If-None-Match: * and treats
S3's 412 as "already there", so nothing published is ever replaced. Only the two mutable keys use
put. publish.py, audit_signing.py and the canary take an object with these methods, so their tests
pass an in-memory fake instead (tests/fake_aws.py).
"""

from __future__ import annotations

import json
import re
import subprocess
import time
from pathlib import Path

# What the CLI prints when Signer refuses a request for the account's rate in that Region (6 a second
# for each read), after the CLI's own retries; and the seconds slept before each further attempt.
THROTTLED = re.compile(r"\((?:TooManyRequests|Throttling)Exception\)")
THROTTLE_PAUSES = (2, 4, 8)


class AwsError(Exception):
    pass


class Aws:
    def __init__(self, region: str, profile: str | None = None, run=subprocess.run, sleep=time.sleep):
        self.region = region
        self.profile = profile
        self.run = run
        self.sleep = sleep

    def _cli(self, *args: str, parse: bool = True):
        cmd = ["aws", *args, "--region", self.region, "--output", "json"]
        if self.profile:
            cmd += ["--profile", self.profile]
        proc = self.run(cmd, capture_output=True, text=True)
        if proc.returncode != 0:
            raise AwsError(f"{' '.join(args[:2])}: {proc.stderr.strip()}")
        return json.loads(proc.stdout) if parse and proc.stdout.strip() else proc.stdout

    # ---- S3 ----
    def head(self, bucket: str, key: str) -> dict | None:
        try:
            return self._cli("s3api", "head-object", "--bucket", bucket, "--key", key)
        except AwsError as e:
            if "(404)" in str(e) or "Not Found" in str(e):
                return None
            raise

    def put_if_absent(self, bucket: str, key: str, path: Path, content_type: str, metadata: dict | None = None) -> str:
        args = ["s3api", "put-object", "--bucket", bucket, "--key", key, "--body", str(path),
                "--content-type", content_type, "--if-none-match", "*"]
        if metadata:
            args += ["--metadata", json.dumps(metadata, separators=(",", ":"))]
        try:
            self._cli(*args)
            return "created"
        except AwsError as e:
            if "PreconditionFailed" in str(e) or "(412)" in str(e):
                return "exists"
            raise

    def put(self, bucket: str, key: str, path: Path, content_type: str) -> None:
        self._cli("s3api", "put-object", "--bucket", bucket, "--key", key, "--body", str(path), "--content-type", content_type)

    def get(self, bucket: str, key: str, dest: Path, version_id: str | None = None) -> None:
        args = ["s3api", "get-object", "--bucket", bucket, "--key", key]
        if version_id:
            args += ["--version-id", version_id]
        self._cli(*args, str(dest))

    def list_keys(self, bucket: str, prefix: str) -> list[str]:
        out = self._cli("s3api", "list-objects-v2", "--bucket", bucket, "--prefix", prefix)
        return sorted(o["Key"] for o in (out or {}).get("Contents", []))

    # ---- Signer ----
    def _signer_read(self, *args: str):
        """A Signer read, made again after a pause while Signer throttles it. A throttle that outlasts the
        pauses raises, and any other failure raises at once. Reads only: start_signing_job is never
        repeated here."""
        for pause in (*THROTTLE_PAUSES, None):
            try:
                return self._cli("signer", *args)
            except AwsError as e:
                if pause is None or not THROTTLED.search(str(e)):
                    raise
                self.sleep(pause)

    def get_profile(self, name: str) -> dict:
        return self._cli("signer", "get-signing-profile", "--profile-name", name)

    def start_signing_job(self, profile: str, bucket: str, key: str, version_id: str, dest_bucket: str, dest_prefix: str, token: str) -> str:
        out = self._cli(
            "signer", "start-signing-job", "--profile-name", profile,
            "--source", json.dumps({"s3": {"bucketName": bucket, "key": key, "version": version_id}}),
            "--destination", json.dumps({"s3": {"bucketName": dest_bucket, "prefix": dest_prefix}}),
            "--client-request-token", token,
        )
        return out["jobId"]

    def describe_job(self, job_id: str) -> dict:
        return self._signer_read("describe-signing-job", "--job-id", job_id)

    def wait_job(self, job_id: str, timeout: int = 600, every: int = 5) -> dict:
        deadline = time.monotonic() + timeout
        while True:
            job = self.describe_job(job_id)
            if job.get("status") in ("Succeeded", "Failed"):
                return job
            if time.monotonic() > deadline:
                raise AwsError(f"signing job {job_id} still {job.get('status')} after {timeout}s")
            time.sleep(every)

    def list_jobs(self) -> list[dict]:
        """Every succeeded, unrevoked signing job in this region, paged 25 at a time."""
        jobs, token = [], None
        while True:
            # --no-paginate: this loop pages itself, 25 jobs at a time (the API's maximum).
            args = ["list-signing-jobs", "--status", "Succeeded", "--no-is-revoked",
                    "--max-results", "25", "--no-paginate"]
            if token:
                args += ["--next-token", token]
            out = self._signer_read(*args)
            jobs.extend(out.get("jobs", []))
            token = out.get("nextToken")
            if not token:
                return jobs
