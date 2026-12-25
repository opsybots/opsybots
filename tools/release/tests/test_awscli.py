# SPDX-License-Identifier: Apache-2.0
"""awscli.Aws's command lines and its reading of the CLI's answers, with subprocess faked."""

import inspect
import json
import subprocess
import zipfile
from types import SimpleNamespace

import pytest

import awscli
import fake_aws
import verify_artifact
from awscli import Aws, AwsError
from fake_aws import FakeAws


class Recorder:
    def __init__(self, answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, cmd, capture_output, text):
        self.calls.append(cmd)
        rc, out, err = self.answers.pop(0)
        return subprocess.CompletedProcess(cmd, rc, out, err)


def test_writes_carry_if_none_match_and_a_412_means_already_there(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    rec = Recorder([(0, "{}", ""), (254, "", "An error occurred (PreconditionFailed) when calling the PutObject operation (412)")])
    aws = Aws("eu-west-1", run=rec)
    assert aws.put_if_absent("b", "k", f, "application/zip", {"unsigned-sha256": "u"}) == "created"
    assert aws.put_if_absent("b", "k", f, "application/zip") == "exists"
    first = rec.calls[0]
    assert first[first.index("--if-none-match") + 1] == "*"
    assert json.loads(first[first.index("--metadata") + 1]) == {"unsigned-sha256": "u"}
    assert first[-4:] == ["--region", "eu-west-1", "--output", "json"]


def test_any_other_write_failure_raises(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    aws = Aws("us-east-1", run=Recorder([(254, "", "An error occurred (AccessDenied) when calling the PutObject operation")]))
    with pytest.raises(AwsError, match="AccessDenied"):
        aws.put_if_absent("b", "k", f, "text/plain")


def test_head_answers_none_only_for_a_missing_key():
    rec = Recorder([(254, "", "An error occurred (404) when calling the HeadObject operation: Not Found"), (254, "", "An error occurred (403) when calling the HeadObject operation: Forbidden")])
    aws = Aws("us-east-1", run=rec)
    assert aws.head("b", "k") is None
    with pytest.raises(AwsError, match="403"):
        aws.head("b", "k")


def test_list_jobs_pages_25_at_a_time_until_no_token():
    pages = [(0, json.dumps({"jobs": [{"jobId": str(i)} for i in range(25)], "nextToken": "t1"}), ""),
             (0, json.dumps({"jobs": [{"jobId": "25"}]}), "")]
    rec = Recorder(pages)
    jobs = Aws("us-east-1", run=rec).list_jobs()
    assert len(jobs) == 26
    assert "--no-paginate" in rec.calls[0] and "--next-token" not in rec.calls[0]
    assert rec.calls[1][rec.calls[1].index("--next-token") + 1] == "t1"
    assert rec.calls[0][rec.calls[0].index("--status") + 1] == "Succeeded" and "--no-is-revoked" in rec.calls[0]


def test_a_signing_job_names_its_source_version_and_token():
    rec = Recorder([(0, json.dumps({"jobId": "j-1"}), "")])
    job = Aws("us-east-1", profile="example-profile", run=rec).start_signing_job("opsybots_release_1", "stage", "staging/v/agent/a.zip", "ver1", "stage", "signed/v/agent/a-", "v0.36.0-a-0123456789abcdef")
    assert job == "j-1"
    cmd = rec.calls[0]
    assert json.loads(cmd[cmd.index("--source") + 1]) == {"s3": {"bucketName": "stage", "key": "staging/v/agent/a.zip", "version": "ver1"}}
    assert cmd[cmd.index("--client-request-token") + 1] == "v0.36.0-a-0123456789abcdef"
    assert cmd[-2:] == ["--profile", "example-profile"]


def test_get_without_a_version_puts_the_outfile_before_region(tmp_path):
    dest = tmp_path / "out.zip"
    rec = Recorder([(0, "", "")])
    Aws("us-east-1", run=rec).get("b", "k", dest)
    cmd = rec.calls[0]
    assert cmd[:7] == ["aws", "s3api", "get-object", "--bucket", "b", "--key", "k"]
    assert cmd[7] == str(dest)
    assert cmd[8:] == ["--region", "us-east-1", "--output", "json"]
    assert "--version-id" not in cmd


def test_get_with_a_version_pins_it_before_the_outfile(tmp_path):
    dest = tmp_path / "out.zip"
    rec = Recorder([(0, "", "")])
    Aws("us-east-1", run=rec).get("b", "k", dest, version_id="v9")
    cmd = rec.calls[0]
    assert cmd[7:9] == ["--version-id", "v9"]
    assert cmd[9] == str(dest)
    assert cmd[10:] == ["--region", "us-east-1", "--output", "json"]


def test_put_overwrites_with_no_if_none_match(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    rec = Recorder([(0, "{}", "")])
    Aws("us-east-1", run=rec).put("b", "agents/latest", f, "application/json")
    cmd = rec.calls[0]
    assert cmd[:3] == ["aws", "s3api", "put-object"]
    assert cmd[cmd.index("--body") + 1] == str(f)
    assert cmd[cmd.index("--content-type") + 1] == "application/json"
    assert "--if-none-match" not in cmd
    assert "--metadata" not in cmd


def test_list_keys_on_empty_output_is_an_empty_list():
    rec = Recorder([(0, "", "")])
    assert Aws("us-east-1", run=rec).list_keys("b", "agents/") == []
    cmd = rec.calls[0]
    assert cmd[:3] == ["aws", "s3api", "list-objects-v2"]
    assert cmd[cmd.index("--prefix") + 1] == "agents/"


def test_list_keys_returns_the_keys_sorted():
    rec = Recorder([(0, json.dumps({"Contents": [{"Key": "agents/b"}, {"Key": "agents/a"}]}), "")])
    assert Aws("us-east-1", run=rec).list_keys("b", "agents/") == ["agents/a", "agents/b"]


def test_describe_job_reads_the_job_document():
    rec = Recorder([(0, json.dumps({"jobId": "j-1", "status": "InProgress"}), "")])
    assert Aws("us-east-1", run=rec).describe_job("j-1")["status"] == "InProgress"
    cmd = rec.calls[0]
    assert cmd[:3] == ["aws", "signer", "describe-signing-job"]
    assert cmd[cmd.index("--job-id") + 1] == "j-1"


def throttled(operation):
    """What the CLI prints once Signer has refused every attempt the CLI itself makes."""
    text = f"An error occurred (TooManyRequestsException) when calling the {operation} operation (reached max retries: 2): Rate exceeded"
    return (254, "", text)


def test_a_throttled_describe_is_made_again_after_a_pause():
    rec, pauses = Recorder([throttled("DescribeSigningJob"), throttled("DescribeSigningJob"), (0, json.dumps({"jobId": "j-1"}), "")]), []
    assert Aws("us-east-1", run=rec, sleep=pauses.append).describe_job("j-1") == {"jobId": "j-1"}
    assert rec.calls[0] == rec.calls[1] == rec.calls[2]
    assert pauses == list(awscli.THROTTLE_PAUSES[:2])


def test_a_describe_still_throttled_after_every_pause_raises():
    attempts = len(awscli.THROTTLE_PAUSES) + 1
    rec, pauses = Recorder([throttled("DescribeSigningJob")] * attempts), []
    with pytest.raises(AwsError, match="TooManyRequestsException"):
        Aws("us-east-1", run=rec, sleep=pauses.append).describe_job("j-1")
    assert len(rec.calls) == attempts and pauses == list(awscli.THROTTLE_PAUSES)


def test_a_throttled_page_of_the_listing_is_read_again_and_no_job_is_lost():
    pages = [(0, json.dumps({"jobs": [{"jobId": "0"}], "nextToken": "t1"}), ""), throttled("ListSigningJobs"),
             (0, json.dumps({"jobs": [{"jobId": "1"}]}), "")]
    rec = Recorder(pages)
    assert [j["jobId"] for j in Aws("us-east-1", run=rec, sleep=lambda s: None).list_jobs()] == ["0", "1"]
    assert rec.calls[1] == rec.calls[2] and rec.calls[2][rec.calls[2].index("--next-token") + 1] == "t1"


def test_a_read_that_fails_for_any_other_reason_is_not_made_again():
    denied = (254, "", "An error occurred (AccessDeniedException) when calling the DescribeSigningJob operation: no")
    rec, pauses = Recorder([denied]), []
    with pytest.raises(AwsError, match="AccessDeniedException"):
        Aws("us-east-1", run=rec, sleep=pauses.append).describe_job("j-1")
    assert len(rec.calls) == 1 and pauses == []


def test_a_throttled_signing_request_is_not_made_again():
    """Only reads are repeated: a signature is made once, by the caller that asked for it."""
    rec, pauses = Recorder([throttled("StartSigningJob")]), []
    with pytest.raises(AwsError, match="TooManyRequestsException"):
        Aws("us-east-1", run=rec, sleep=pauses.append).start_signing_job("p", "stage", "k", "v1", "stage", "signed/", "tok-1")
    assert len(rec.calls) == 1 and pauses == []


def test_get_profile_names_the_profile():
    rec = Recorder([(0, json.dumps({"profileName": "opsybots_release_1", "profileVersion": "v1"}), "")])
    assert Aws("us-east-1", run=rec).get_profile("opsybots_release_1")["profileVersion"] == "v1"
    cmd = rec.calls[0]
    assert cmd[:3] == ["aws", "signer", "get-signing-profile"]
    assert cmd[cmd.index("--profile-name") + 1] == "opsybots_release_1"


def test_wait_job_returns_once_the_job_succeeds():
    rec = Recorder([(0, json.dumps({"status": "InProgress"}), ""), (0, json.dumps({"status": "Succeeded"}), "")])
    assert Aws("us-east-1", run=rec).wait_job("j-1", timeout=600, every=0)["status"] == "Succeeded"
    assert len(rec.calls) == 2


def test_wait_job_returns_a_failed_job_rather_than_raising():
    rec = Recorder([(0, json.dumps({"status": "Failed"}), "")])
    assert Aws("us-east-1", run=rec).wait_job("j-1", timeout=600, every=0)["status"] == "Failed"


def test_wait_job_raises_once_the_clock_passes_the_timeout(monkeypatch):
    # The deadline is read at 0 (0 + 10 = 10); the first check is at 0, the second at 11, past it.
    clock = iter([0.0, 0.0, 11.0])
    monkeypatch.setattr(awscli, "time", SimpleNamespace(monotonic=lambda: next(clock), sleep=lambda s: None))
    rec = Recorder([(0, json.dumps({"status": "InProgress"}), "")] * 2)
    with pytest.raises(AwsError, match="still InProgress after 10s"):
        Aws("us-east-1", run=rec).wait_job("j-1", timeout=10, every=0)
    assert len(rec.calls) == 2


def test_fake_aws_mirrors_every_public_method_of_aws():
    public = {name for name, _ in inspect.getmembers(Aws, inspect.isfunction) if not name.startswith("_")}
    assert {"head", "put_if_absent", "put", "get", "list_keys", "get_profile", "start_signing_job",
            "describe_job", "wait_job", "list_jobs"} <= public
    for name in sorted(public):
        assert hasattr(FakeAws, name), f"FakeAws lacks {name}"
        assert list(inspect.signature(getattr(FakeAws, name)).parameters) == \
            list(inspect.signature(getattr(Aws, name)).parameters), name


def test_fake_put_refuses_a_write_once_key(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    fa = FakeAws()
    fa.create_bucket("b")
    with pytest.raises(AwsError, match="write-once"):
        fa.put("b", "releases/v1/agent.zip", f, "application/zip")
    assert fa.writes == []
    fa.put("b", "agents/latest", f, "application/json")
    fa.put("b", "releases/index.json", f, "application/json")
    assert fa.writes == [("b", "agents/latest"), ("b", "releases/index.json")]


def test_fake_get_of_a_missing_bucket_key_or_version_is_a_404(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    fa = FakeAws()
    fa.create_bucket("b")
    fa.put_if_absent("b", "k", f, "text/plain")
    for bucket, key, version in [("nope", "k", None), ("b", "missing", None), ("b", "k", "no-such-version")]:
        with pytest.raises(AwsError, match=r"\(404\).*Not Found"):
            fa.get(bucket, key, tmp_path / "out", version_id=version)
    assert not (tmp_path / "out").exists()


def test_fake_head_returns_the_content_type_recorded_at_write(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    fa = FakeAws()
    fa.create_bucket("b")
    fa.put_if_absent("b", "k.zip", f, "application/zip", {"unsigned-sha256": "u"})
    head = fa.head("b", "k.zip")
    assert head["ContentType"] == "application/zip"
    assert head["Metadata"] == {"unsigned-sha256": "u"}
    assert fa.head("b", "absent") is None


def test_fake_list_jobs_returns_succeeded_unrevoked_jobs(tmp_path):
    src = tmp_path / "src.zip"
    with zipfile.ZipFile(src, "w") as z:
        z.writestr("a.py", b"x")
    fa = FakeAws(profiles={"p": {"profileVersion": "v1"}})
    fa.create_bucket("stage")
    fa.put_if_absent("stage", "k.zip", src, "application/zip")
    version = fa.head("stage", "k.zip")["VersionId"]
    job = fa.start_signing_job("p", "stage", "k.zip", version, "stage", "signed/", "tok-1")
    listed = fa.list_jobs()
    assert [j["jobId"] for j in listed] == [job]
    assert listed[0]["profileName"] == "p" and listed[0]["isRevoked"] is False
    assert "isRevoked" not in fa.describe_job(job) and "revocationRecord" not in fa.describe_job(job)
    fa.revoke(job, "a test")
    assert fa.describe_job(job)["revocationRecord"]["reason"] == "a test"
    assert "isRevoked" not in fa.describe_job(job)
    assert fa.list_jobs() == []


def test_fake_put_without_a_content_type_keeps_the_s3_default():
    """S3 stores binary/octet-stream when a PutObject names no content type."""
    fa = FakeAws()
    fa._put("b", "k", b"x")
    assert fa.head("b", "k")["ContentType"] == "binary/octet-stream"


# What the AWS CLI prints for a bucket that does not exist, after Aws._cli's "<command>: " prefix.
NO_SUCH_BUCKET = "An error occurred (NoSuchBucket) when calling the {} operation: The specified bucket does not exist"


def test_fake_list_keys_on_a_missing_bucket_is_the_clis_no_such_bucket():
    with pytest.raises(AwsError) as info:
        FakeAws().list_keys("nope", "")
    assert str(info.value) == "s3api list-objects-v2: " + NO_SUCH_BUCKET.format("ListObjectsV2")


def test_fake_list_keys_on_a_bucket_with_no_matching_keys_is_empty():
    fa = FakeAws()
    fa._put("b", "agents/a", b"x")
    assert fa.list_keys("b", "releases/") == []
    assert fa.list_keys("b", "agents/") == ["agents/a"]


def test_fake_list_keys_on_an_existing_empty_bucket_is_empty():
    fa = FakeAws()
    fa.create_bucket("b")
    assert fa.list_keys("b", "releases/") == []
    assert fa.buckets == {}  # buckets holds only the buckets that have objects


def test_fake_put_if_absent_and_put_to_a_missing_bucket_are_a_404(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    fa = FakeAws()
    with pytest.raises(AwsError) as info:
        fa.put_if_absent("nope", "k", f, "text/plain")
    assert str(info.value) == "s3api put-object: " + NO_SUCH_BUCKET.format("PutObject")
    with pytest.raises(AwsError) as info:
        fa.put("nope", "agents/latest", f, "text/plain")
    assert str(info.value) == "s3api put-object: " + NO_SUCH_BUCKET.format("PutObject")
    assert fa.writes == [] and fa.buckets == {} and fa.bucket_names == set()


def test_fake_create_bucket_and_the_seeding_put_make_a_bucket_that_exists(tmp_path):
    f = tmp_path / "x"
    f.write_text("x")
    fa = FakeAws()
    fa.create_bucket("one")
    fa._put("two", "k", b"x")  # the seeding helper
    assert fa.put_if_absent("one", "k", f, "text/plain") == "created"
    fa.put("two", "agents/latest", f, "text/plain")
    assert fa.list_keys("one", "") == ["k"] and fa.list_keys("two", "") == ["agents/latest", "k"]


def test_the_fake_signer_signs_in_the_committed_format(tmp_path):
    """The fake adds what probe 1 recorded Signer adding (signature-format.json), and the tests verify
    with that same file, so a publish test exercises the format a real release does."""
    assert fake_aws.FORMAT == verify_artifact.load_format()
    unsigned = tmp_path / "u.zip"
    with zipfile.ZipFile(unsigned, "w") as z:
        z.writestr("index.py", b"x = 1\n")
    fa = FakeAws(profiles={"p": {"profileVersion": "v1"}})
    fa.create_bucket("stage")
    fa.put_if_absent("stage", "k.zip", unsigned, "application/zip")
    version = fa.head("stage", "k.zip")["VersionId"]
    job = fa.start_signing_job("p", "stage", "k.zip", version, "stage", "signed/", "tok-1")
    signed = tmp_path / "s.zip"
    fa.get("stage", fa.describe_job(job)["signedObject"]["s3"]["key"], signed)
    with zipfile.ZipFile(signed) as z:
        assert z.namelist() == ["index.py", "META_INF/", "META_INF/aws_signer_signature_v1.0.SF"]
    assert verify_artifact.verify(signed, unsigned, verify_artifact.load_format()) == []
    # tamper still adds one entry the format does not record
    fa.tamper = True
    fa.put_if_absent("stage", "k2.zip", unsigned, "application/zip")
    job2 = fa.start_signing_job("p", "stage", "k2.zip", fa.head("stage", "k2.zip")["VersionId"], "stage", "signed/", "tok-2")
    fa.get("stage", fa.describe_job(job2)["signedObject"]["s3"]["key"], signed)
    assert verify_artifact.verify(signed, unsigned, fake_aws.FORMAT) == ["extra.py: added by signing but not a recorded signature entry"]
