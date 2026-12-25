# SPDX-License-Identifier: Apache-2.0
import pytest
from botocore.exceptions import ClientError
from opsybots_agents.refusals import capture_refusals


def _denied(op):
    return ClientError({"Error": {"Code": "AccessDenied", "Message": "x"}}, op)


def _throttled(op):
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "x"}}, op)


class _FakePaginator:
    def __init__(self, pages):
        self._pages = pages

    def paginate(self, **kwargs):
        return iter(self._pages)


# What GetBucketEncryption answers for a bucket AWS has blocked SSE-C on, the default since April 2026.
_AES256 = {
    "ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "AES256"},
    "BucketKeyEnabled": False,
}
_BLOCKS_SSE_C = {**_AES256, "BlockedEncryptionTypes": {"EncryptionType": ["SSE-C"]}}


class _FakeS3:
    """Minimal S3 fake for scan_s3_posture: every bucket has clean posture except

    that get_bucket_policy_status reports IsPublic for whatever names are listed
    in public_policy_buckets, so a single check (public bucket policy) carries the
    page-two content assertion without the other four checks adding noise.
    """

    def __init__(self, pages, public_policy_buckets=(), encryption_rules=None):
        self.paginator = _FakePaginator(pages)
        self._public_policy_buckets = set(public_policy_buckets)
        self._encryption_rules = encryption_rules or {}

    def get_paginator(self, name):
        assert name == "list_buckets"
        return self.paginator

    def get_public_access_block(self, Bucket):
        return {
            "PublicAccessBlockConfiguration": {
                "BlockPublicAcls": True,
                "BlockPublicPolicy": True,
                "IgnorePublicAcls": True,
                "RestrictPublicBuckets": True,
            }
        }

    def get_bucket_encryption(self, Bucket):
        rules = self._encryption_rules.get(Bucket, [_BLOCKS_SSE_C])
        # botocore leaves the key out, rather than empty, when the answer holds no rule.
        return {"ServerSideEncryptionConfiguration": {"Rules": rules} if rules else {}}

    def get_bucket_versioning(self, Bucket):
        return {"Status": "Enabled"}

    def get_bucket_logging(self, Bucket):
        return {"LoggingEnabled": {"TargetBucket": "log-bucket"}}

    def get_bucket_policy_status(self, Bucket):
        return {"PolicyStatus": {"IsPublic": Bucket in self._public_policy_buckets}}


def test_bucket_on_second_page_with_public_policy_is_flagged():
    from security_scanner.scanners import scan_s3_posture

    # safe-bucket is on page one with clean posture; leaky-bucket, the one with a
    # public bucket policy, is on page two. It is only found if every page is read.
    s3 = _FakeS3(
        pages=[
            {"Buckets": [{"Name": "safe-bucket"}]},
            {"Buckets": [{"Name": "leaky-bucket"}]},
        ],
        public_policy_buckets=["leaky-bucket"],
    )
    findings = scan_s3_posture(s3)
    by_id = {f.finding_id: f for f in findings}
    assert "sec-s3-public-policy" in by_id
    assert by_id["sec-s3-public-policy"].resource.ids == ["leaky-bucket"]


def test_no_findings_when_all_buckets_have_clean_posture():
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3(pages=[{"Buckets": [{"Name": "safe-bucket"}]}])
    assert scan_s3_posture(s3) == []


# Every read scan_s3_posture makes, by the boto3 method, and the IAM action that gates it.
_S3_READS = {
    "get_public_access_block": "s3:GetBucketPublicAccessBlock",
    "get_bucket_encryption": "s3:GetEncryptionConfiguration",
    "get_bucket_versioning": "s3:GetBucketVersioning",
    "get_bucket_logging": "s3:GetBucketLogging",
    "get_bucket_policy_status": "s3:GetBucketPolicyStatus",
}


class _FakeS3Failing(_FakeS3):
    """Raises `error` from the named reads, for the named buckets (all buckets when None)."""

    def __init__(self, pages, failing, error, buckets=None, public_policy_buckets=()):
        super().__init__(pages, public_policy_buckets)
        self._failing = set(failing)
        self._error = error
        self._buckets = None if buckets is None else set(buckets)

    def __getattribute__(self, name):
        if name in _S3_READS:
            failing = object.__getattribute__(self, "_failing")
            if name in failing:
                inner = object.__getattribute__(self, "_inner")(name)
                return inner
        return object.__getattribute__(self, name)

    def _inner(self, name):
        parent = super()
        error, buckets = self._error, self._buckets

        def read(Bucket):
            if buckets is None or Bucket in buckets:
                raise error
            return getattr(parent, name)(Bucket=Bucket)

        return read


def test_s3_one_bucket_refused_on_every_read_records_each_action_once():
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "denied"}, {"Name": "leaky"}]}],
        failing=_S3_READS,
        error=_denied("Op"),
        buckets={"denied"},
        public_policy_buckets=["leaky"],
    )
    with capture_refusals() as rec:
        findings = scan_s3_posture(s3)
    # The readable bucket's verdict is intact, and the refused one adds no finding.
    assert [f.finding_id for f in findings] == ["sec-s3-public-policy"]
    assert findings[0].resource.ids == ["leaky"]
    assert rec == {action: 1 for action in _S3_READS.values()}


def test_s3_every_bucket_refused_records_the_count_and_reports_nothing():
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}, {"Name": "b"}]}],
        failing=_S3_READS,
        error=_denied("Op"),
    )
    with capture_refusals() as rec:
        assert scan_s3_posture(s3) == []
    assert rec == {action: 2 for action in _S3_READS.values()}


@pytest.mark.parametrize("read", sorted(_S3_READS))
def test_s3_throttling_raises_on_every_read(read):
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}]}], failing=[read], error=_throttled("Op")
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_s3_posture(s3)


def _s3_code(code, op="Op"):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, op)


def test_s3_no_public_access_block_configuration_is_still_a_finding():
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}]}],
        failing=["get_public_access_block"],
        error=_s3_code("NoSuchPublicAccessBlockConfiguration"),
    )
    with capture_refusals() as rec:
        findings = scan_s3_posture(s3)
    assert [f.finding_id for f in findings] == ["sec-s3-no-strict-pab"]
    assert rec == {}


def _scan_encryption(encryption_rules, *also):
    """scan_s3_posture over the named buckets, plus `also`, which block SSE-C as AWS's default does."""
    from security_scanner.scanners import scan_s3_posture

    names = [*encryption_rules, *also]
    s3 = _FakeS3(
        pages=[{"Buckets": [{"Name": n} for n in names]}], encryption_rules=encryption_rules
    )
    return scan_s3_posture(s3)


@pytest.mark.parametrize(
    "blocked",
    [
        pytest.param({}, id="field-absent"),
        pytest.param({"BlockedEncryptionTypes": {"EncryptionType": ["NONE"]}}, id="none"),
        pytest.param({"BlockedEncryptionTypes": {"EncryptionType": []}}, id="empty-list"),
        pytest.param({"BlockedEncryptionTypes": {}}, id="empty-field"),
    ],
)
def test_s3_bucket_that_accepts_sse_c_is_flagged(blocked):
    findings = _scan_encryption({"open-bucket": [{**_AES256, **blocked}]}, "blocked-bucket")
    assert [f.finding_id for f in findings] == ["sec-s3-sse-c-allowed"]
    assert findings[0].resource.ids == ["open-bucket"]
    assert findings[0].severity == "low"
    assert findings[0].metadata == {"phi_signal": False}


def test_s3_kms_bucket_that_accepts_sse_c_is_still_flagged():
    # The default key says nothing about which keys an upload may bring.
    kms = {"ApplyServerSideEncryptionByDefault": {"SSEAlgorithm": "aws:kms"}}
    findings = _scan_encryption({"kms-bucket": [kms]})
    assert [f.finding_id for f in findings] == ["sec-s3-sse-c-allowed"]


def test_s3_the_encryption_answer_without_rules_counts_as_accepting():
    findings = _scan_encryption({"open-bucket": []})
    assert [f.finding_id for f in findings] == ["sec-s3-sse-c-allowed"]


def test_s3_the_sse_c_description_gives_every_reason_a_bucket_can_accept_it():
    # AWS left some buckets alone, two regions are not covered, and anyone can turn SSE-C back on.
    (finding,) = _scan_encryption({"open-bucket": [_AES256]})
    for part in ("except in Bahrain and the UAE", "unless the account held", "turned SSE-C on"):
        assert part in finding.description


def test_s3_sensitive_bucket_that_accepts_sse_c_carries_the_signal_not_a_raised_draft():
    """The contract adds the band for the name (medium shown); the draft stays the base."""
    (finding,) = _scan_encryption({"patient-records": [_AES256]}, "blocked-bucket")
    assert finding.severity == "low"
    assert finding.metadata == {"phi_signal": True}


def test_s3_sensitive_bucket_that_blocks_sse_c_does_not_raise_the_severity():
    (finding,) = _scan_encryption({"open-bucket": [_AES256]}, "patient-records")
    assert finding.resource.ids == ["open-bucket"]
    assert finding.severity == "low"
    assert finding.metadata == {"phi_signal": False}


def test_s3_many_buckets_that_accept_sse_c_make_one_finding_with_the_true_total():
    # An account that has ever stored an SSE-C object had none of its existing buckets changed by AWS.
    (finding,) = _scan_encryption({f"bucket-{i:03}": [_AES256] for i in range(250)})
    assert finding.title.startswith("250 S3 bucket(s)")
    assert len(finding.resource.ids) == 200
    assert finding.resource.total_count == 250


def test_s3_a_missing_encryption_configuration_is_an_error_not_a_pass():
    # AWS has given every bucket a configuration since January 2023, so this answer is not expected.
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}]}],
        failing=["get_bucket_encryption"],
        error=_s3_code("ServerSideEncryptionConfigurationNotFoundError"),
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_s3_posture(s3)


def test_s3_bucket_without_a_policy_is_an_answer_not_a_refusal():
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}]}],
        failing=["get_bucket_policy_status"],
        error=_s3_code("NoSuchBucketPolicy"),
    )
    with capture_refusals() as rec:
        assert scan_s3_posture(s3) == []
    assert rec == {}


@pytest.mark.parametrize("read", sorted(_S3_READS))
def test_s3_a_bucket_deleted_mid_scan_is_skipped_not_refused(read):
    from security_scanner.scanners import scan_s3_posture

    s3 = _FakeS3Failing(
        pages=[{"Buckets": [{"Name": "a"}]}], failing=[read], error=_s3_code("NoSuchBucket")
    )
    with capture_refusals() as rec:
        assert scan_s3_posture(s3) == []
    assert rec == {}


# --- scan_rds_security_posture: the four lenses and the PHI bump (#298) ------------------------
#
# This scanner runs in production and had no logic test. Each lens decides a severity that
# reaches a customer, and the PHI bump is the one piece of severity arithmetic in the module.


class _FakeRDS:
    def __init__(self, instance_pages):
        self._pages = instance_pages

    def get_paginator(self, name):
        assert name == "describe_db_instances"
        return _FakePaginator([{"DBInstances": p} for p in self._pages])


def _db(
    identifier,
    *,
    deletion_protection=True,
    backup_days=14,
    public=False,
    encrypted=True,
    tags=None,
):
    return {
        "DBInstanceIdentifier": identifier,
        "Engine": "postgres",
        "DeletionProtection": deletion_protection,
        "BackupRetentionPeriod": backup_days,
        "PubliclyAccessible": public,
        "StorageEncrypted": encrypted,
        "TagList": tags or [],
    }


def _by_id(findings):
    return {f.finding_id: f for f in findings}


def test_rds_clean_instance_produces_nothing():
    """The all-good path has to be silent, or every other assertion here is meaningless."""
    from security_scanner.scanners import scan_rds_security_posture

    assert scan_rds_security_posture("us-east-1", _FakeRDS([[_db("clean")]])) == []


def test_rds_each_lens_fires_independently():
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS(
        [
            [
                _db("no-del", deletion_protection=False),
                _db("no-backup", backup_days=1),
                _db("public", public=True),
                _db("plaintext", encrypted=False),
            ]
        ]
    )

    by_id = _by_id(scan_rds_security_posture("us-east-1", rds))

    assert set(by_id) == {
        "sec-rds-no-deletion-protection-us-east-1",
        "sec-rds-no-backup-us-east-1",
        "sec-rds-public-us-east-1",
        "sec-rds-unencrypted-us-east-1",
    }
    assert by_id["sec-rds-no-deletion-protection-us-east-1"].resource.ids == ["no-del"]
    assert by_id["sec-rds-public-us-east-1"].severity == "critical"
    assert by_id["sec-rds-unencrypted-us-east-1"].severity == "high"


def test_rds_backup_boundary_is_seven_days():
    """`< 7` is the predicate. Exactly 7 is compliant and must not be flagged."""
    from security_scanner.scanners import scan_rds_security_posture

    assert scan_rds_security_posture("us-east-1", _FakeRDS([[_db("ok", backup_days=7)]])) == []

    by_id = _by_id(scan_rds_security_posture("us-east-1", _FakeRDS([[_db("bad", backup_days=6)]])))
    assert "sec-rds-no-backup-us-east-1" in by_id


def test_rds_missing_backup_retention_counts_as_zero():
    """`(db.get(...) or 0) < 7` means an absent field is the worst case, not a skip."""
    from security_scanner.scanners import scan_rds_security_posture

    db = _db("odd")
    del db["BackupRetentionPeriod"]

    by_id = _by_id(scan_rds_security_posture("us-east-1", _FakeRDS([[db]])))

    assert "sec-rds-no-backup-us-east-1" in by_id


def test_rds_phi_adjacent_name_bumps_severity():
    """PHI is what turns a medium into a critical here, so the bump is load-bearing. It is the
    two signals that carry it, added by the contract: the draft is the rubric's base either way."""
    from opsybots_agents.output_contract import bump_candidates

    from security_scanner.scanners import scan_rds_security_posture

    plain = _by_id(
        scan_rds_security_posture("us-east-1", _FakeRDS([[_db("app", deletion_protection=False)]]))
    )
    phi = _by_id(
        scan_rds_security_posture(
            "us-east-1", _FakeRDS([[_db("phi-records", deletion_protection=False)]])
        )
    )

    plain_finding = plain["sec-rds-no-deletion-protection-us-east-1"]
    phi_finding = phi["sec-rds-no-deletion-protection-us-east-1"]
    assert plain_finding.severity == phi_finding.severity == "medium"
    assert phi_finding.metadata == {"compliance_signal": True, "phi_signal": True}
    shown = bump_candidates("security-scanner", [plain_finding, phi_finding])
    assert [f.severity for f in shown] == ["medium", "critical"]


def test_rds_phi_signal_is_read_from_tags_not_only_the_name():
    """The agent guide calls this out explicitly: the PHI check reads tag VALUES too."""
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS(
        [
            [
                _db(
                    "anonymous",
                    deletion_protection=False,
                    tags=[{"Key": "Compliance", "Value": "HIPAA"}],
                )
            ]
        ]
    )

    by_id = _by_id(scan_rds_security_posture("us-east-1", rds))

    assert by_id["sec-rds-no-deletion-protection-us-east-1"].metadata["phi_signal"] is True


def test_rds_reads_instances_across_pages():
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS([[_db("clean")], [_db("public", public=True)]])

    by_id = _by_id(scan_rds_security_posture("us-east-1", rds))

    assert by_id["sec-rds-public-us-east-1"].resource.ids == ["public"]


def _aurora_db(identifier, **kwargs):
    db = _db(identifier, **kwargs)
    db["Engine"] = "aurora-postgresql"
    return db


def test_rds_aurora_instance_is_skipped_for_the_three_cluster_level_lenses():
    """DeletionProtection, BackupRetentionPeriod and StorageEncrypted are all cluster-level on
    Aurora, so modify-db-instance is a no-op for what each finding claims to fix and the
    finding never cleared no matter what the customer did. reliability-scanner already skips
    Aurora for the first two for exactly this reason."""
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS([[_aurora_db("aur", deletion_protection=False, backup_days=1, encrypted=False)]])
    assert scan_rds_security_posture("us-east-1", rds) == []


def test_rds_aurora_instance_is_still_checked_for_public_accessibility():
    """PubliclyAccessible IS a per-instance property on Aurora, so this lens keeps working.
    Skipping the whole instance would trade one false positive for a real coverage gap on the
    highest-severity check in the scanner."""
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS([[_aurora_db("aur", public=True)]])
    by_id = _by_id(scan_rds_security_posture("us-east-1", rds))
    assert set(by_id) == {"sec-rds-public-us-east-1"}
    assert by_id["sec-rds-public-us-east-1"].resource.ids == ["aur"]


def test_a_non_aurora_instance_is_still_checked_on_all_four_lenses():
    """The negative control: the minimal fix must not widen past Aurora."""
    from security_scanner.scanners import scan_rds_security_posture

    rds = _FakeRDS([[_db("plain", deletion_protection=False, backup_days=1, encrypted=False)]])
    by_id = _by_id(scan_rds_security_posture("us-east-1", rds))
    assert set(by_id) == {
        "sec-rds-no-deletion-protection-us-east-1",
        "sec-rds-no-backup-us-east-1",
        "sec-rds-unencrypted-us-east-1",
    }


# --- scan_kms_no_rotation ---------------------------------------------------------------------


class _FakeKMS:
    def __init__(self, key_pages, meta, rotation, alias_pages=None, errors=None):
        self._key_pages = key_pages
        self._alias_pages = alias_pages or [[]]
        self._meta = meta
        self._rotation = rotation
        self._errors = errors or {}

    def get_paginator(self, name):
        if name == "list_keys":
            return _FakePaginator([{"Keys": [{"KeyId": k} for k in p]} for p in self._key_pages])
        assert name == "list_aliases"
        return _FakePaginator([{"Aliases": p} for p in self._alias_pages])

    def describe_key(self, KeyId):
        err = self._errors.get(("describe", KeyId))
        if err:
            raise err
        return {"KeyMetadata": self._meta[KeyId]}

    def get_key_rotation_status(self, KeyId):
        err = self._errors.get(("rotation", KeyId))
        if err:
            raise err
        return {"KeyRotationEnabled": self._rotation[KeyId]}


def _meta(manager="CUSTOMER", state="Enabled", **extra):
    return {"KeyManager": manager, "KeyState": state, **extra}


def _err(code):
    return ClientError({"Error": {"Code": code, "Message": "x"}}, "DescribeKey")


def test_kms_customer_key_without_rotation_is_flagged():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS([["k1"]], {"k1": _meta()}, {"k1": False})

    findings = scan_kms_no_rotation("us-east-1", kms)

    assert len(findings) == 1
    assert findings[0].severity == "medium"
    assert findings[0].resource.ids == ["k1"]


def test_kms_rotating_key_is_not_flagged():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS([["k1"]], {"k1": _meta()}, {"k1": True})

    assert scan_kms_no_rotation("us-east-1", kms) == []


def test_kms_ignores_aws_managed_and_disabled_keys():
    """AWS-managed keys rotate on AWS's schedule and cannot be configured; a disabled key
    encrypts nothing. Flagging either is pure noise."""
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["aws-key", "disabled-key"]],
        {"aws-key": _meta(manager="AWS"), "disabled-key": _meta(state="Disabled")},
        {"aws-key": False, "disabled-key": False},
    )

    assert scan_kms_no_rotation("us-east-1", kms) == []


def test_kms_attaches_the_alias_to_the_evidence():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["k1"]],
        {"k1": _meta()},
        {"k1": False},
        alias_pages=[[{"TargetKeyId": "k1", "AliasName": "alias/findings"}]],
    )

    findings = scan_kms_no_rotation("us-east-1", kms)

    assert findings[0].evidence.raw[0]["alias"] == "alias/findings"


def test_kms_denied_key_is_skipped_and_the_rest_still_scanned():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["denied", "k2"]],
        {"k2": _meta()},
        {"k2": False},
        errors={("describe", "denied"): _err("AccessDeniedException")},
    )

    with capture_refusals() as rec:
        findings = scan_kms_no_rotation("us-east-1", kms)

    assert findings[0].resource.ids == ["k2"]
    assert rec == {"kms:DescribeKey": 1}


def test_kms_every_key_denied_records_the_count_and_reports_nothing():
    from security_scanner.scanners import scan_kms_no_rotation

    denied = _err("AccessDeniedException")
    kms = _FakeKMS(
        [["a", "b"]], {}, {}, errors={("describe", "a"): denied, ("describe", "b"): denied}
    )

    with capture_refusals() as rec:
        assert scan_kms_no_rotation("us-east-1", kms) == []
    assert rec == {"kms:DescribeKey": 2}


def test_kms_denied_rotation_status_is_recorded_and_the_rest_still_scanned():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["denied", "k2"]],
        {"denied": _meta(), "k2": _meta()},
        {"k2": False},
        errors={("rotation", "denied"): _err("AccessDeniedException")},
    )

    with capture_refusals() as rec:
        findings = scan_kms_no_rotation("us-east-1", kms)

    assert findings[0].resource.ids == ["k2"]
    assert rec == {"kms:GetKeyRotationStatus": 1}


def test_kms_throttled_describe_is_re_raised_not_swallowed():
    """A throttled key used to be dropped silently, so the agent reported every remaining key
    as the whole account and a customer read a clean rotation posture for a partial scan."""
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS([["k1"]], {}, {}, errors={("describe", "k1"): _err("Throttling")})

    with pytest.raises(ClientError):
        scan_kms_no_rotation("us-east-1", kms)


def test_kms_throttled_rotation_status_is_re_raised_not_swallowed():
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["k1"]], {"k1": _meta()}, {}, errors={("rotation", "k1"): _err("ThrottlingException")}
    )

    with pytest.raises(ClientError):
        scan_kms_no_rotation("us-east-1", kms)


@pytest.mark.parametrize(
    "extra",
    [
        {"KeySpec": "RSA_2048"},
        {"KeySpec": "HMAC_256"},
        {"Origin": "EXTERNAL"},
        {"CustomKeyStoreId": "cks-1234567890abcdef0"},
        {"MultiRegionConfiguration": {"MultiRegionKeyType": "REPLICA"}},
    ],
    ids=["asymmetric", "hmac", "imported-material", "custom-key-store", "multi-region-replica"],
)
def test_kms_skips_a_key_that_cannot_auto_rotate(extra):
    """Automatic rotation exists only for symmetric keys whose material KMS generated, outside a
    custom key store, and a multi-Region replica's rotation is set on its primary. Flagging any of
    these recommends a fix that cannot be applied."""
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS([["k1"]], {"k1": _meta(**extra)}, {"k1": False})

    assert scan_kms_no_rotation("us-east-1", kms) == []


def test_kms_still_flags_a_multi_region_primary():
    from security_scanner.scanners import scan_kms_no_rotation

    meta = _meta(MultiRegionConfiguration={"MultiRegionKeyType": "PRIMARY"})
    kms = _FakeKMS([["k1"]], {"k1": meta}, {"k1": False})

    assert scan_kms_no_rotation("us-east-1", kms)[0].resource.ids == ["k1"]


def test_kms_still_flags_an_explicit_symmetric_key():
    from security_scanner.scanners import scan_kms_no_rotation

    meta = _meta(KeySpec="SYMMETRIC_DEFAULT", Origin="AWS_KMS")
    kms = _FakeKMS([["k1"]], {"k1": meta}, {"k1": False})

    assert scan_kms_no_rotation("us-east-1", kms)[0].resource.ids == ["k1"]


def test_kms_unsupported_operation_skips_that_key_and_keeps_scanning():
    """A key type the filter did not anticipate must cost one key, never the whole check."""
    from security_scanner.scanners import scan_kms_no_rotation

    kms = _FakeKMS(
        [["odd", "k2"]],
        {"odd": _meta(), "k2": _meta()},
        {"k2": False},
        errors={("rotation", "odd"): _err("UnsupportedOperationException")},
    )

    findings = scan_kms_no_rotation("us-east-1", kms)

    assert findings[0].resource.ids == ["k2"]


# --- scan_ecr_posture: MUTABLE_WITH_EXCLUSION (LD6) -------------------------------------------


class _FakeECR:
    def __init__(self, repos):
        self._repos = repos

    def get_paginator(self, name):
        assert name == "describe_repositories"
        return _FakePaginator([{"repositories": self._repos}])

    def get_registry_scanning_configuration(self):
        """No registry-level rules by default, matching an account with none configured.
        _FakeECRWithRegistry overrides this to serve rules or raise."""
        return {"scanningConfiguration": {"rules": []}}


def _repo(name, mutability="IMMUTABLE", scan_on_push=True):
    return {
        "repositoryName": name,
        "imageTagMutability": mutability,
        "imageScanningConfiguration": {"scanOnPush": scan_on_push},
    }


def test_ecr_mutable_with_exclusion_is_flagged():
    """A repository at MUTABLE_WITH_EXCLUSION is mutable by default for every tag that does not
    match an exclusion filter, which is the partial-mutability state this check exists to
    catch, and an exact match on the literal "MUTABLE" never saw it."""
    from security_scanner.scanners import scan_ecr_posture

    findings = _by_id(
        scan_ecr_posture("us-east-1", _FakeECR([_repo("app", "MUTABLE_WITH_EXCLUSION")]))
    )
    assert "sec-ecr-mutable-tags-us-east-1" in findings
    assert findings["sec-ecr-mutable-tags-us-east-1"].resource.ids == ["app"]


def test_ecr_plain_mutable_is_still_flagged():
    from security_scanner.scanners import scan_ecr_posture

    findings = _by_id(scan_ecr_posture("us-east-1", _FakeECR([_repo("app", "MUTABLE")])))
    assert "sec-ecr-mutable-tags-us-east-1" in findings


def test_ecr_immutable_with_exclusion_is_not_flagged():
    """The negative control, and the reason the match is a membership test rather than a
    substring one: IMMUTABLE_WITH_EXCLUSION contains the word MUTABLE."""
    from security_scanner.scanners import scan_ecr_posture

    findings = _by_id(
        scan_ecr_posture("us-east-1", _FakeECR([_repo("app", "IMMUTABLE_WITH_EXCLUSION")]))
    )
    assert "sec-ecr-mutable-tags-us-east-1" not in findings


# --- scan_ecr_posture: registry-level scanning configuration (LD5) ----------------------------


class _FakeECRWithRegistry(_FakeECR):
    def __init__(self, repos, rules=None, registry_error=None):
        super().__init__(repos)
        self._rules = rules or []
        self._registry_error = registry_error

    def get_registry_scanning_configuration(self):
        if self._registry_error is not None:
            raise self._registry_error
        return {"scanningConfiguration": {"rules": self._rules}}


def _rule(filter_value, frequency="SCAN_ON_PUSH"):
    return {
        "scanFrequency": frequency,
        "repositoryFilters": [{"filter": filter_value, "filterType": "WILDCARD"}],
    }


def test_a_repo_covered_by_a_registry_rule_is_not_flagged():
    """Registry-level scanning is the mechanism AWS now prefers, and a repository covered by a
    rule is scanned whatever its own legacy flag says. Reading only the per-repo flag reported
    a gap that did not exist, and the v0.34.0 text pass papered over it by telling customers to
    keep the redundant setting on purely to satisfy this check."""
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry([_repo("app", scan_on_push=False)], rules=[_rule("*")])
    findings = _by_id(scan_ecr_posture("us-east-1", ecr))
    assert "sec-ecr-no-scan-on-push-us-east-1" not in findings


def test_a_prefix_filter_covers_only_matching_repositories():
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry(
        [_repo("prod-api", scan_on_push=False), _repo("sandbox-api", scan_on_push=False)],
        rules=[_rule("prod-")],
    )
    findings = _by_id(scan_ecr_posture("us-east-1", ecr))
    assert findings["sec-ecr-no-scan-on-push-us-east-1"].resource.ids == ["sandbox-api"]


def test_continuous_scan_also_counts_as_covered():
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry(
        [_repo("app", scan_on_push=False)], rules=[_rule("*", frequency="CONTINUOUS_SCAN")]
    )
    assert "sec-ecr-no-scan-on-push-us-east-1" not in _by_id(scan_ecr_posture("us-east-1", ecr))


def test_a_manual_frequency_rule_does_not_count_as_covered():
    """MANUAL means nobody is scanning on push, which is the gap this check is about."""
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry(
        [_repo("app", scan_on_push=False)], rules=[_rule("*", frequency="MANUAL")]
    )
    assert "sec-ecr-no-scan-on-push-us-east-1" in _by_id(scan_ecr_posture("us-east-1", ecr))


def test_no_registry_rules_still_flags_the_legacy_gap():
    """The negative control: with no registry-level coverage the per-repo flag is the whole
    answer and the finding must survive."""
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry([_repo("app", scan_on_push=False)], rules=[])
    assert "sec-ecr-no-scan-on-push-us-east-1" in _by_id(scan_ecr_posture("us-east-1", ecr))


def test_a_denied_registry_read_keeps_the_pre_fix_behaviour():
    """FAIL SOFT, and this is the case that matters: an account that has not yet upgraded its
    stack has no ecr:GetRegistryScanningConfiguration grant, and it must keep getting the
    pre-fix answer rather than losing the ECR check entirely."""
    from security_scanner.scanners import scan_ecr_posture

    error = ClientError(
        {"Error": {"Code": "AccessDeniedException", "Message": "x"}},
        "GetRegistryScanningConfiguration",
    )
    ecr = _FakeECRWithRegistry([_repo("app", scan_on_push=False)], registry_error=error)
    with capture_refusals() as rec:
        assert "sec-ecr-no-scan-on-push-us-east-1" in _by_id(scan_ecr_posture("us-east-1", ecr))
    # The soft answer stays, but the refusal is recorded so the check is not read as verified.
    assert rec == {"ecr:GetRegistryScanningConfiguration": 1}


def test_the_mutability_lens_is_unaffected_by_a_denied_registry_read():
    from security_scanner.scanners import scan_ecr_posture

    error = ClientError(
        {"Error": {"Code": "AccessDeniedException"}}, "GetRegistryScanningConfiguration"
    )
    ecr = _FakeECRWithRegistry([_repo("app", mutability="MUTABLE")], registry_error=error)
    with capture_refusals():
        assert "sec-ecr-mutable-tags-us-east-1" in _by_id(scan_ecr_posture("us-east-1", ecr))


def test_a_throttled_registry_read_raises():
    from security_scanner.scanners import scan_ecr_posture

    ecr = _FakeECRWithRegistry(
        [_repo("app")], registry_error=_throttled("GetRegistryScanningConfiguration")
    )
    with capture_refusals():
        with pytest.raises(ClientError):
            scan_ecr_posture("us-east-1", ecr)


def test_a_refused_repository_listing_records_the_action_and_reports_nothing():
    from security_scanner.scanners import scan_ecr_posture

    class _Raises:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _denied("DescribeRepositories")

            return _P()

    with capture_refusals() as rec:
        assert scan_ecr_posture("us-east-1", _Raises()) == []
    assert rec == {"ecr:DescribeRepositories": 1}


def test_a_throttled_repository_listing_raises():
    from security_scanner.scanners import scan_ecr_posture

    class _Throttles:
        def get_paginator(self, name):
            class _P:
                def paginate(self, **kwargs):
                    raise _throttled("DescribeRepositories")

            return _P()

    with capture_refusals():
        with pytest.raises(ClientError):
            scan_ecr_posture("us-east-1", _Throttles())


# --- The draft is the rubric's base, so a fallback run grades like a reviewed one -------------
#
# A sensitive name sets `phi_signal` (and, on RDS and strict PAB, `compliance_signal`), which the
# contract adds in code on both paths. A draft that ALSO raised itself for the name counted it a
# second time on a fallback run: a sensitive bucket without versioning read `high` there and
# `medium` when reviewed.


class _FakeS3Posture(_FakeS3):
    """Clean posture except versioning off on `unversioned` and a loose PAB on `open_pab`."""

    def __init__(self, names, *, unversioned=(), open_pab=()):
        super().__init__(pages=[{"Buckets": [{"Name": n} for n in names]}])
        self._unversioned = set(unversioned)
        self._open_pab = set(open_pab)

    def get_bucket_versioning(self, Bucket):
        return {} if Bucket in self._unversioned else {"Status": "Enabled"}

    def get_public_access_block(self, Bucket):
        answer = super().get_public_access_block(Bucket)
        if Bucket in self._open_pab:
            answer["PublicAccessBlockConfiguration"]["BlockPublicPolicy"] = False
        return answer


class TestS3DraftsAtTheRubricBase:
    @pytest.mark.parametrize(
        ("bucket", "shown"), [("web-assets", "low"), ("patient-records", "medium")]
    )
    def test_no_versioning(self, both_paths, bucket, shown):
        from security_scanner.scanners import scan_s3_posture

        (finding,) = scan_s3_posture(_FakeS3Posture([bucket], unversioned=[bucket]))

        assert finding.finding_id == "sec-s3-no-versioning"
        assert finding.severity == "low"
        assert both_paths(finding) == (shown, shown)

    @pytest.mark.parametrize(("count", "drafted"), [(24, "low"), (25, "medium")])
    def test_an_account_that_versions_nothing_is_more_than_one_forgotten_bucket(
        self, count, drafted
    ):
        """reliability-scanner graded it so, and this is the only versioning check now."""
        from security_scanner.scanners import scan_s3_posture

        names = [f"b{i}" for i in range(count)]
        (finding,) = scan_s3_posture(_FakeS3Posture(names, unversioned=names))
        assert finding.finding_id == "sec-s3-no-versioning"
        assert finding.severity == drafted

    @pytest.mark.parametrize(
        ("bucket", "shown"), [("web-assets", "low"), ("patient-records", "medium")]
    )
    def test_sse_c_allowed(self, both_paths, bucket, shown):
        (finding,) = _scan_encryption({bucket: [_AES256]})

        assert finding.finding_id == "sec-s3-sse-c-allowed"
        assert finding.severity == "low"
        assert both_paths(finding) == (shown, shown)

    @pytest.mark.parametrize(
        ("bucket", "shown"), [("web-assets", "medium"), ("patient-records", "critical")]
    )
    def test_no_strict_pab(self, both_paths, bucket, shown):
        from security_scanner.scanners import scan_s3_posture

        (finding,) = scan_s3_posture(_FakeS3Posture([bucket], open_pab=[bucket]))

        assert finding.finding_id == "sec-s3-no-strict-pab"
        assert finding.severity == "medium"
        assert both_paths(finding) == (shown, shown)


class TestRdsDraftsAtTheRubricBase:
    """Rubric: DeletionProtection off at medium; backups off (retention 0) at high and 1 to 6
    days at medium; publicly accessible at critical; unencrypted at high."""

    @pytest.mark.parametrize(
        ("name", "db", "finding_id", "base", "shown"),
        [
            (
                "orders",
                {"deletion_protection": False},
                "no-deletion-protection",
                "medium",
                "medium",
            ),
            (
                "patient-db",
                {"deletion_protection": False},
                "no-deletion-protection",
                "medium",
                "critical",
            ),
            ("orders", {"backup_days": 0}, "no-backup", "high", "high"),
            ("orders", {"backup_days": 3}, "no-backup", "medium", "medium"),
            ("patient-db", {"backup_days": 0}, "no-backup", "high", "critical"),
            ("patient-db", {"backup_days": 3}, "no-backup", "medium", "critical"),
            ("orders", {"public": True}, "public", "critical", "critical"),
            ("patient-db", {"public": True}, "public", "critical", "critical"),
            ("orders", {"encrypted": False}, "unencrypted", "high", "critical"),
            ("patient-db", {"encrypted": False}, "unencrypted", "high", "critical"),
        ],
    )
    def test_both_paths_show_the_rubric_grade(self, both_paths, name, db, finding_id, base, shown):
        from security_scanner.scanners import scan_rds_security_posture

        (finding,) = scan_rds_security_posture("us-east-1", _FakeRDS([[_db(name, **db)]]))

        assert finding.finding_id == f"sec-rds-{finding_id}-us-east-1"
        assert finding.severity == base
        assert both_paths(finding) == (shown, shown)

    def test_one_instance_with_backups_off_sets_the_group_draft(self):
        from security_scanner.scanners import scan_rds_security_posture

        rds = _FakeRDS([[_db("orders", backup_days=3), _db("ledger", backup_days=0)]])
        (finding,) = scan_rds_security_posture("us-east-1", rds)

        assert finding.severity == "high"


# --- The buckets OpsyBots created are reported as its own --------------------------------------

_ASSETS = "opsybots-dashboard-assetsbucket-a1b2c3"
_FINDINGS = "opsybots-111122223333-agent-findings"


class _FakeS3Own(_FakeS3Posture):
    """`unlogged` buckets have no access logging; only `tagged` ones carry OpsyBots' tag."""

    def __init__(self, names, *, unlogged=(), tagged=(), **kw):
        super().__init__(names, **kw)
        self._unlogged = set(unlogged)
        self._tagged = set(tagged)

    def get_bucket_logging(self, Bucket):
        return {} if Bucket in self._unlogged else super().get_bucket_logging(Bucket)

    def get_bucket_tagging(self, Bucket):
        if Bucket not in self._tagged:
            raise ClientError(
                {"Error": {"Code": "NoSuchTagSet", "Message": "none"}}, "GetBucketTagging"
            )
        return {"TagSet": [{"Key": "opsybots:resource", "Value": "dashboard-assets"}]}


def _scan_own(s3):
    from opsybots_agents.own_resources import OwnResources
    from security_scanner.scanners import scan_s3_posture

    own = OwnResources(
        "111122223333",
        "opsybots-111122223333",
        "arn:aws:iam::111122223333:role/opsybots-dashboard",
    )
    return {f.finding_id: f for f in scan_s3_posture(s3, own)}


def test_a_new_installs_own_buckets_are_information_not_the_customers_gaps():
    """The first scan of an empty account listed OpsyBots' two buckets as three of its findings."""
    both = [_ASSETS, _FINDINGS]
    s3 = _FakeS3Own(both, unversioned=[_ASSETS], unlogged=both, tagged=[_ASSETS])
    found = _scan_own(s3)
    assert list(found) == ["sec-s3-opsybots-buckets"]
    own = found["sec-s3-opsybots-buckets"]
    assert own.severity == "info"
    assert own.metadata == {"severity_ceiling": "info"}
    assert own.title == (
        "OpsyBots' own S3 buckets: 1 without versioning, 2 without server access logging"
    )
    assert own.resource.ids == sorted(both)
    assert own.recommendation.action_type == "informational"
    assert "assets bucket" in own.description


def test_an_account_without_the_dashboard_is_not_told_about_its_assets_bucket():
    """A connected account holds the findings bucket alone."""
    found = _scan_own(_FakeS3Own([_FINDINGS], unlogged=[_FINDINGS]))
    own = found["sec-s3-opsybots-buckets"]
    assert own.title == "OpsyBots' own S3 buckets: 1 without server access logging"
    assert "assets bucket" not in own.description
    assert "Access logging needs a bucket to write the logs to" in own.description


def test_the_customers_buckets_are_counted_without_opsybots_own():
    s3 = _FakeS3Own(
        [_ASSETS, "orders"],
        unversioned=[_ASSETS, "orders"],
        unlogged=[_ASSETS, "orders"],
        tagged=[_ASSETS],
    )
    found = _scan_own(s3)
    assert found["sec-s3-no-versioning"].resource.ids == ["orders"]
    assert found["sec-s3-no-access-logging"].resource.ids == ["orders"]
    assert found["sec-s3-opsybots-buckets"].resource.ids == [_ASSETS]


def test_a_findings_bucket_somebody_turned_versioning_off_on_is_a_gap():
    """The template turns it on, so this one is not how OpsyBots made it."""
    found = _scan_own(_FakeS3Own([_FINDINGS], unversioned=[_FINDINGS]))
    assert found["sec-s3-no-versioning"].resource.ids == [_FINDINGS]
    assert "sec-s3-opsybots-buckets" not in found


def test_an_open_own_bucket_is_still_a_gap():
    found = _scan_own(_FakeS3Own([_ASSETS], open_pab=[_ASSETS], tagged=[_ASSETS]))
    assert found["sec-s3-no-strict-pab"].resource.ids == [_ASSETS]


def test_a_customers_bucket_with_a_similar_name_is_theirs():
    lookalike = "shop-assetsbucket-z9"
    found = _scan_own(_FakeS3Own([lookalike], unversioned=[lookalike]))
    assert found["sec-s3-no-versioning"].resource.ids == [lookalike]
