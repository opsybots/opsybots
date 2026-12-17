# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import fnmatch

from botocore.exceptions import ClientError

from opsybots_agents.refusals import skip_if_refused
from opsybots_agents.schema import Finding, Severity

from ..severity import bump_for_phi, looks_phi_adjacent
from ._common import _candidate, _tags_or_name_phi

# ============ Tier 2: per-resource posture ============


def scan_rds_security_posture(region: str, rds) -> list[Finding]:
    instances: list[dict] = []
    for page in rds.get_paginator("describe_db_instances").paginate():
        instances.extend(page.get("DBInstances", []))
    if not instances:
        return []
    findings: list[Finding] = []

    no_del_protect: list[dict] = []
    no_backup: list[dict] = []
    public: list[dict] = []
    unencrypted: list[dict] = []
    for db in instances:
        name = db.get("DBInstanceIdentifier")
        phi_hit = looks_phi_adjacent(name) or any(
            looks_phi_adjacent(t.get("Value", "")) for t in db.get("TagList", []) or []
        )
        entry = {"id": name, "engine": db.get("Engine"), "phi_adjacent": phi_hit}
        # Aurora keeps DeletionProtection, BackupRetentionPeriod and StorageEncrypted on the
        # CLUSTER. An Aurora instance still reports the instance-level fields, but changing
        # them is a no-op for what these three findings claim to fix, so the finding never
        # cleared however the customer responded. reliability-scanner already skips Aurora for
        # the first two for the same reason, and this is the minimal fix that mirrors it: it
        # trades a permanent false positive for a stated coverage gap, which the catalog entry
        # for this check now says out loud. A cluster-level pass would need new finding ids,
        # new catalog entries and new golden fixtures, which is a feature, not a bug fix.
        #
        # PubliclyAccessible is genuinely per-INSTANCE on Aurora, so it is evaluated below for
        # every engine: skipping the whole instance would trade the false positive for a real
        # gap on the highest-severity lens here.
        cluster_level = str(db.get("Engine", "")).startswith("aurora")
        if not cluster_level:
            if not db.get("DeletionProtection"):
                no_del_protect.append(entry)
            if (db.get("BackupRetentionPeriod") or 0) < 7:
                no_backup.append(
                    {**entry, "backup_retention_days": db.get("BackupRetentionPeriod", 0)}
                )
            if not db.get("StorageEncrypted"):
                unencrypted.append(entry)
        if db.get("PubliclyAccessible"):
            public.append(entry)

    if no_del_protect:
        any_phi = any(d["phi_adjacent"] for d in no_del_protect)
        sev: Severity = "high" if any_phi else "medium"
        if any_phi:
            sev = bump_for_phi(sev)
        findings.append(
            _candidate(
                finding_id=f"sec-rds-no-deletion-protection-{region}",
                severity_str=sev,
                title=f"{len(no_del_protect)} RDS instance(s) without DeletionProtection in {region}",
                description=(
                    f"{len(no_del_protect)} RDS instances in {region} have DeletionProtection=false. "
                    "An accidental delete (CLI typo, Terraform destroy, console click) is irreversible "
                    "without a recent snapshot. For production databases holding regulated or sensitive data this "
                    "is a critical data-availability gap."
                ),
                resource_type="aws:rds:db",
                resource_ids=[d["id"] for d in no_del_protect],
                region=region,
                evidence_query=(
                    "rds.describe_db_instances filter DeletionProtection=false, "
                    "excluding Aurora (cluster-level)"
                ),
                evidence_raw=no_del_protect,
                rec_summary="Enable deletion protection (modify-db-instance --deletion-protection --apply-immediately) on all production databases; for an Aurora instance, set it on the DB cluster (modify-db-cluster --deletion-protection).",
                tags=["rds", "deletion-protection", "data-availability"],
                metadata={"compliance_signal": any_phi, "phi_signal": any_phi},
            )
        )

    if no_backup:
        any_phi = any(d["phi_adjacent"] for d in no_backup)
        sev = "high" if any_phi else "medium"
        if any_phi:
            sev = bump_for_phi(sev)
        findings.append(
            _candidate(
                finding_id=f"sec-rds-no-backup-{region}",
                severity_str=sev,
                title=f"{len(no_backup)} RDS instance(s) with backup retention < 7 days in {region}",
                description=(
                    f"{len(no_backup)} RDS instances in {region} have BackupRetentionPeriod < 7 days "
                    "(some at 0 = no automated backups at all). Most compliance frameworks expect documented and tested "
                    "backup retention; 0 means a single bad write is unrecoverable."
                ),
                resource_type="aws:rds:db",
                resource_ids=[d["id"] for d in no_backup],
                region=region,
                evidence_query=(
                    "rds.describe_db_instances filter BackupRetentionPeriod < 7, "
                    "excluding Aurora (cluster-level)"
                ),
                evidence_raw=no_backup,
                rec_summary="Set BackupRetentionPeriod >= 7 (modify-db-instance --backup-retention-period 14). Raising it from 0 briefly takes the instance offline, so apply that change in a maintenance window. For production databases holding regulated data, prefer 30+.",
                tags=["rds", "backup", "data-protection", "compliance"],
                metadata={"compliance_signal": any_phi, "phi_signal": any_phi},
            )
        )

    if public:
        any_phi = any(d["phi_adjacent"] for d in public)
        sev = bump_for_phi("critical") if any_phi else "high"
        findings.append(
            _candidate(
                finding_id=f"sec-rds-public-{region}",
                severity_str=sev,
                title=f"{len(public)} RDS instance(s) marked PubliclyAccessible in {region}",
                description=(
                    f"{len(public)} RDS instances in {region} have PubliclyAccessible=true. The endpoint resolves "
                    "to a public IP; database exposure to the internet is among the highest-risk configurations."
                ),
                resource_type="aws:rds:db",
                resource_ids=[d["id"] for d in public],
                region=region,
                evidence_query="rds.describe_db_instances filter PubliclyAccessible=true",
                evidence_raw=public,
                rec_summary="Disable public access (modify-db-instance --no-publicly-accessible --apply-immediately) and gate at the SG level.",
                tags=["rds", "network-exposure", "compliance", "sensitive-data"],
                metadata={"compliance_signal": True, "phi_signal": any_phi},
            )
        )

    if unencrypted:
        any_phi = any(d["phi_adjacent"] for d in unencrypted)
        sev = bump_for_phi("high") if any_phi else "high"
        findings.append(
            _candidate(
                finding_id=f"sec-rds-unencrypted-{region}",
                severity_str=sev,
                title=f"{len(unencrypted)} RDS instance(s) with StorageEncrypted=false in {region}",
                description=(
                    f"{len(unencrypted)} RDS instances in {region} are not encrypted at rest. Encryption at rest "
                    "is a baseline control for sensitive data; remediation requires snapshot-and-restore "
                    "(no in-place option)."
                ),
                resource_type="aws:rds:db",
                resource_ids=[d["id"] for d in unencrypted],
                region=region,
                evidence_query=(
                    "rds.describe_db_instances filter StorageEncrypted=false, "
                    "excluding Aurora (cluster-level)"
                ),
                evidence_raw=unencrypted,
                rec_summary="Snapshot, copy snapshot with KMS encryption, restore as a new encrypted instance, swap endpoints (for Aurora, restore the cluster snapshot with encryption enabled instead, since a cluster snapshot copy cannot add it). Plan a maintenance window.",
                tags=["rds", "encryption", "compliance"],
                metadata={"compliance_signal": True, "phi_signal": any_phi},
            )
        )

    return findings


def _cannot_auto_rotate(meta: dict) -> bool:
    """True for a key that automatic rotation cannot apply to, per AWS KMS: only symmetric
    encryption keys whose material KMS generated, outside a custom key store, can auto-rotate.
    A multi-Region key's rotation is set on its PRIMARY and copied to replicas; the primary is
    evaluated in its own Region, so a replica is skipped rather than reported twice.

    A missing KeySpec or Origin reads as the ordinary case, symmetric and KMS-generated, which is
    what every DescribeKey response for such a key says."""
    return (
        meta.get("KeySpec", "SYMMETRIC_DEFAULT") != "SYMMETRIC_DEFAULT"
        or meta.get("Origin", "AWS_KMS") != "AWS_KMS"
        or bool(meta.get("CustomKeyStoreId"))
        or (meta.get("MultiRegionConfiguration") or {}).get("MultiRegionKeyType") == "REPLICA"
    )


def scan_kms_no_rotation(region: str, kms) -> list[Finding]:
    keys: list[dict] = []
    for page in kms.get_paginator("list_keys").paginate():
        keys.extend(page.get("Keys", []))
    aliases: dict[str, str] = {}
    for page in kms.get_paginator("list_aliases").paginate():
        for a in page.get("Aliases", []):
            tk = a.get("TargetKeyId")
            if tk:
                aliases[tk] = a.get("AliasName", "")
    no_rot: list[dict] = []
    for k in keys:
        kid = k["KeyId"]
        try:
            meta = kms.describe_key(KeyId=kid)["KeyMetadata"]
        except ClientError as e:
            # Not readable by this role: record it and keep scanning the rest. Throttling or a
            # genuine API failure raises, so it surfaces as a scanner error (partial run).
            if skip_if_refused(e, "kms:DescribeKey"):
                continue
            raise
        if meta.get("KeyManager") != "CUSTOMER":
            continue
        if meta.get("KeyState") != "Enabled":
            continue
        if _cannot_auto_rotate(meta):
            continue
        try:
            rot = kms.get_key_rotation_status(KeyId=kid).get("KeyRotationEnabled", False)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") == "UnsupportedOperationException":
                continue  # a key type the filter above did not anticipate: skip it, never fail
            if skip_if_refused(e, "kms:GetKeyRotationStatus"):
                continue
            raise
        if not rot:
            no_rot.append({"key_id": kid, "alias": aliases.get(kid)})
    if not no_rot:
        return []
    return [
        _candidate(
            finding_id=f"sec-kms-no-rotation-{region}",
            severity_str="medium",
            title=f"{len(no_rot)} customer-managed KMS key(s) without auto-rotation in {region}",
            description=(
                f"{len(no_rot)} enabled customer-managed CMKs in {region} do not have automatic rotation enabled. "
                "AWS rotates the underlying key material every 365 days by default when rotation is on; rotation is a "
                "CIS recommendation. Symmetric encryption keys can be rotated transparently."
            ),
            resource_type="aws:kms:key",
            resource_ids=[k["key_id"] for k in no_rot],
            region=region,
            evidence_query="kms.list_keys + describe_key (KeyManager=CUSTOMER, Enabled, rotatable) + get_key_rotation_status",
            evidence_raw=no_rot,
            rec_summary="Enable rotation on each (enable-key-rotation --key-id <id>). For symmetric KMS keys this is non-disruptive.",
            tags=["kms", "rotation", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


# ============ Tier 2: S3 (account-global, runs on us-east-1 plan only) ============


def scan_s3_posture(s3) -> list[Finding]:
    buckets = [
        b["Name"]
        for page in s3.get_paginator("list_buckets").paginate()
        for b in page.get("Buckets", [])
    ]
    if not buckets:
        return []
    no_pab: list[str] = []
    no_enc: list[str] = []
    no_versioning: list[str] = []
    no_logging: list[str] = []
    public_policy: list[str] = []
    for b in buckets:
        try:
            pab = s3.get_public_access_block(Bucket=b)["PublicAccessBlockConfiguration"]
            if not all(
                pab.get(k)
                for k in (
                    "BlockPublicAcls",
                    "BlockPublicPolicy",
                    "IgnorePublicAcls",
                    "RestrictPublicBuckets",
                )
            ):
                no_pab.append(b)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "NoSuchPublicAccessBlockConfiguration":
                no_pab.append(b)
            elif code == "NoSuchBucket":
                continue  # deleted between the listing and the read: nothing left to judge
            elif not skip_if_refused(e, "s3:GetBucketPublicAccessBlock"):
                raise
        try:
            s3.get_bucket_encryption(Bucket=b)
        except ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "ServerSideEncryptionConfigurationNotFoundError":
                no_enc.append(b)
            elif code == "NoSuchBucket":
                continue
            elif not skip_if_refused(e, "s3:GetEncryptionConfiguration"):
                raise
        try:
            v = s3.get_bucket_versioning(Bucket=b)
            if v.get("Status") != "Enabled":
                no_versioning.append(b)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code", "") == "NoSuchBucket":
                continue
            if not skip_if_refused(e, "s3:GetBucketVersioning"):
                raise
        try:
            ls = s3.get_bucket_logging(Bucket=b)
            if not ls.get("LoggingEnabled"):
                no_logging.append(b)
        except ClientError as e:
            if e.response.get("Error", {}).get("Code", "") == "NoSuchBucket":
                continue
            if not skip_if_refused(e, "s3:GetBucketLogging"):
                raise
        try:
            ps = s3.get_bucket_policy_status(Bucket=b).get("PolicyStatus", {})
            if ps.get("IsPublic"):
                public_policy.append(b)
        except ClientError as e:
            # No bucket policy at all is the ordinary case and means not public.
            if e.response.get("Error", {}).get("Code", "") in (
                "NoSuchBucketPolicy",
                "NoSuchBucket",
            ):
                continue
            if not skip_if_refused(e, "s3:GetBucketPolicyStatus"):
                raise

    findings: list[Finding] = []

    if public_policy:
        findings.append(
            _candidate(
                finding_id="sec-s3-public-policy",
                severity_str="critical",
                title=f"{len(public_policy)} S3 bucket(s) with PUBLIC bucket policy",
                description=(
                    f"{len(public_policy)} bucket(s) have a bucket policy that grants public "
                    "access. For any bucket holding regulated or sensitive data, this is an "
                    "immediate breach-class condition."
                ),
                resource_type="aws:s3:bucket",
                resource_ids=public_policy,
                region=None,
                evidence_query="s3.get_bucket_policy_status filter IsPublic=true",
                evidence_raw=public_policy,
                rec_summary="Audit each public bucket immediately. Confirm intent (e.g., static-site asset bucket); for anything unintended, remove the public policy and apply strict PAB.",
                tags=["s3", "public-access", "compliance"],
                metadata={"compliance_signal": True},
            )
        )

    if no_pab:
        phi_hits = [b for b in no_pab if looks_phi_adjacent(b)]
        sev: Severity = "high" if phi_hits else "medium"
        findings.append(
            _candidate(
                finding_id="sec-s3-no-strict-pab",
                severity_str=sev,
                title=f"{len(no_pab)} S3 bucket(s) without strict Public Access Block",
                description=(
                    f"{len(no_pab)} bucket(s) lack at least one of the four PAB settings (BlockPublicAcls, "
                    "BlockPublicPolicy, IgnorePublicAcls, RestrictPublicBuckets). Without strict PAB, a future "
                    "ACL or policy change could accidentally make data public. "
                    + (
                        f"Buckets whose names suggest sensitive data: {len(phi_hits)}."
                        if phi_hits
                        else ""
                    )
                ),
                resource_type="aws:s3:bucket",
                resource_ids=no_pab,
                region=None,
                evidence_query="s3.get_public_access_block filter at_least_one_off",
                evidence_raw={"buckets": no_pab, "sensitive_name_matches": phi_hits},
                rec_summary="Apply the strict PAB on every bucket (put-public-access-block ... all-true). Use account-level PAB as a backstop.",
                tags=["s3", "pab", "public-access"],
                metadata={"compliance_signal": bool(phi_hits), "phi_signal": bool(phi_hits)},
            )
        )

    if no_enc:
        phi_hits = [b for b in no_enc if looks_phi_adjacent(b)]
        sev = bump_for_phi("high") if phi_hits else "medium"
        findings.append(
            _candidate(
                finding_id="sec-s3-no-default-encryption",
                severity_str=sev,
                title=f"{len(no_enc)} S3 bucket(s) without default encryption",
                description=(
                    f"{len(no_enc)} bucket(s) returned no default encryption configuration. S3 has "
                    "encrypted every new upload with SSE-S3 since January 5, 2023, including in buckets "
                    "with no configuration of their own, so objects stored before that date are the ones "
                    "that may be unencrypted."
                ),
                resource_type="aws:s3:bucket",
                resource_ids=no_enc,
                region=None,
                evidence_query="s3.get_bucket_encryption filter NoSuchConfiguration",
                evidence_raw={"buckets": no_enc, "sensitive_name_matches": phi_hits},
                rec_summary="Apply default encryption (put-bucket-encryption with SSE-KMS or SSE-S3) on every bucket.",
                tags=["s3", "encryption", "compliance"],
                metadata={"compliance_signal": bool(phi_hits), "phi_signal": bool(phi_hits)},
            )
        )

    if no_versioning:
        phi_hits = [b for b in no_versioning if looks_phi_adjacent(b)]
        sev = "medium" if phi_hits else "low"
        findings.append(
            _candidate(
                finding_id="sec-s3-no-versioning",
                severity_str=sev,
                title=f"{len(no_versioning)} S3 bucket(s) without versioning enabled",
                description=(
                    f"{len(no_versioning)} bucket(s) have versioning disabled. Without versioning, accidental "
                    "deletes and ransomware overwrites are unrecoverable. "
                    + (
                        f"Buckets whose names suggest sensitive data: {len(phi_hits)}."
                        if phi_hits
                        else ""
                    )
                ),
                resource_type="aws:s3:bucket",
                resource_ids=no_versioning,
                region=None,
                evidence_query="s3.get_bucket_versioning filter Status!=Enabled",
                evidence_raw={"buckets": no_versioning, "sensitive_name_matches": phi_hits},
                rec_summary="Enable versioning on buckets holding regulated or sensitive data first (put-bucket-versioning --versioning-configuration Status=Enabled). Pair with MFA Delete for highest-value buckets.",
                tags=["s3", "versioning", "data-protection"],
                metadata={"phi_signal": bool(phi_hits)},
            )
        )

    if no_logging:
        findings.append(
            _candidate(
                finding_id="sec-s3-no-access-logging",
                severity_str="low",
                title=f"{len(no_logging)} S3 bucket(s) without server access logging",
                description=(
                    f"{len(no_logging)} bucket(s) have S3 server access logging disabled. CloudTrail data events "
                    "may already cover this if enabled; either S3 server access logs or CloudTrail S3 "
                    "data events provide a record of requests against a bucket."
                ),
                resource_type="aws:s3:bucket",
                resource_ids=no_logging,
                region=None,
                evidence_query="s3.get_bucket_logging filter LoggingEnabled is None",
                evidence_raw=no_logging,
                rec_summary="Enable server access logging to a central log bucket (put-bucket-logging) OR ensure CloudTrail S3 data events cover the bucket.",
                tags=["s3", "logging", "compliance"],
            )
        )

    return findings


# ============ Tier 2: ECR posture (per-region) ============


def _registry_scan_covered_filters(ecr) -> set[str] | None:
    """Repository-name filters covered by a registry-level SCAN_ON_PUSH or CONTINUOUS_SCAN rule.

    Returns None when the registry configuration was refused, which the caller treats as
    "judge every repository by its own legacy flag", the exact pre-fix behaviour.

    Fails SOFT on a refusal, on purpose, and this is the case that matters:
    ecr:GetRegistryScanningConfiguration is new in this release, so an account that has not yet
    upgraded its CloudFormation stack has no grant for it. Raising would lose the whole ECR check
    for an account whose only error was upgrading late, which is the precedent #322 set for
    lambda:GetPolicy. The refusal is still recorded, so the check reads as not fully verified.
    Any other failure raises.
    """
    try:
        config = ecr.get_registry_scanning_configuration().get("scanningConfiguration") or {}
    except ClientError as e:
        if skip_if_refused(e, "ecr:GetRegistryScanningConfiguration"):
            return None
        raise
    filters: set[str] = set()
    for rule in config.get("rules") or []:
        # MANUAL means nobody is scanning on push, which is the gap this check is about.
        if rule.get("scanFrequency") not in ("SCAN_ON_PUSH", "CONTINUOUS_SCAN"):
            continue
        for repository_filter in rule.get("repositoryFilters") or []:
            if repository_filter.get("filterType") == "WILDCARD" and repository_filter.get(
                "filter"
            ):
                filters.add(repository_filter["filter"])
    return filters


def _covered_by_registry_rule(name: str, filters: set[str]) -> bool:
    """Whether a repository name matches any registry-level WILDCARD filter.

    An ECR wildcard filter matches on a PREFIX unless it carries an explicit `*`, so a filter
    with no wildcard is treated as `<filter>*`.
    """
    return any(fnmatch.fnmatchcase(name, f if "*" in f else f + "*") for f in filters)


def scan_ecr_posture(region: str, ecr) -> list[Finding]:
    repos: list[dict] = []
    try:
        for page in ecr.get_paginator("describe_repositories").paginate():
            repos.extend(page.get("repositories", []))
    except ClientError as e:
        if skip_if_refused(e, "ecr:DescribeRepositories"):
            return []
        raise
    if not repos:
        return []
    registry_filters = _registry_scan_covered_filters(ecr)
    mutable: list[str] = []
    no_scan: list[str] = []
    for r in repos:
        # MUTABLE_WITH_EXCLUSION is still substantially mutable: every tag that does not match
        # an exclusion filter can be overwritten, which is exactly the partial-mutability state
        # this check exists to catch. An exact match on the literal "MUTABLE" never saw it.
        # A membership test rather than a substring one, because IMMUTABLE_WITH_EXCLUSION
        # contains the word MUTABLE and is the opposite posture.
        if r.get("imageTagMutability") in ("MUTABLE", "MUTABLE_WITH_EXCLUSION"):
            mutable.append(r["repositoryName"])
        if not (r.get("imageScanningConfiguration") or {}).get("scanOnPush"):
            # A repository covered by a registry-level rule IS scanned, whatever its own legacy
            # per-repository flag says, and registry-level scanning is what AWS now prefers.
            # `registry_filters is None` means the configuration could not be read, so fall
            # back to judging on the per-repo flag alone.
            if registry_filters is not None and _covered_by_registry_rule(
                r["repositoryName"], registry_filters
            ):
                continue
            no_scan.append(r["repositoryName"])
    findings: list[Finding] = []
    if mutable:
        findings.append(
            _candidate(
                finding_id=f"sec-ecr-mutable-tags-{region}",
                severity_str="low",
                title=f"{len(mutable)} ECR repository(ies) with MUTABLE tag policy in {region}",
                description=(
                    f"{len(mutable)} ECR repos in {region} allow tag overwrites. Mutable tags are convenient for "
                    "`:latest`-style workflows but undermine immutable-deploy guarantees and complicate "
                    "supply-chain audit (a re-pushed `:0.1.0` swaps the underlying image silently)."
                ),
                resource_type="aws:ecr:repository",
                resource_ids=mutable,
                region=region,
                evidence_query=(
                    "ecr.describe_repositories filter imageTagMutability in "
                    "(MUTABLE, MUTABLE_WITH_EXCLUSION)"
                ),
                evidence_raw=mutable,
                rec_summary="Switch to IMMUTABLE (put-image-tag-mutability) on production repos, after moving CI off reused tags such as :latest; an immutable repository rejects pushing a tag that already exists.",
                tags=["ecr", "supply-chain", "tagging"],
            )
        )
    if no_scan:
        findings.append(
            _candidate(
                finding_id=f"sec-ecr-no-scan-on-push-{region}",
                severity_str="low",
                title=f"{len(no_scan)} ECR repository(ies) without scan-on-push in {region}",
                description=(
                    f"{len(no_scan)} ECR repos in {region} have scan-on-push disabled, so vulnerability scans only "
                    "happen on demand. Enable scan-on-push so every image build gets immediate CVE feedback."
                ),
                resource_type="aws:ecr:repository",
                resource_ids=no_scan,
                region=region,
                evidence_query=(
                    "ecr.describe_repositories scanOnPush=false, minus repositories matched by "
                    "a SCAN_ON_PUSH or CONTINUOUS_SCAN registry rule"
                ),
                evidence_raw=no_scan,
                rec_summary=(
                    "Enable scan-on-push for these repositories, either with a registry-level "
                    "scanning rule that matches them (put-registry-scanning-configuration), "
                    "which is what AWS recommends, or per repository with "
                    "put-image-scanning-configuration --image-scanning-configuration "
                    "scanOnPush=true. For continuous rescans, use ECR Enhanced Scanning via "
                    "Inspector at the registry level."
                ),
                tags=["ecr", "vulnerability-scanning", "supply-chain"],
            )
        )
    return findings


# ============ ElastiCache in-transit encryption (per-region) ============
#
# What this reads, and what it deliberately leaves out:
# - Serverless caches are never read. AWS: "All serverless caches have in-transit encryption
#   enabled", and it cannot be turned off, so a serverless cache cannot fail this check.
# - A cache cluster that belongs to a replication group is judged at the GROUP, where the setting
#   lives and where FSBP ElastiCache.5 judges it. Its member clusters only lend the group their
#   engine version, which decides whether the fix is a modify or a rebuild.
# - `preferred` mode is a gap, although FSBP ElastiCache.5 passes it. It accepts plaintext
#   connections beside TLS, and AWS's AUTH page says the mode "Must be `required` or omitted for
#   authentication and HIPAA eligibility". It is step one of AWS's two-step migration, so a group
#   left in it is a migration nobody finished.
# - Turning it on in place is supported for replication groups on Valkey 7.2+ and Redis OSS 7+.
#   Memcached takes it only at creation, and a Valkey or Redis OSS cluster outside a replication
#   group cannot have it at all.
# Sources: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/in-transit-encryption.html
# and .../dg/auth.html. Verified 2026-12-16.

# A resource deleted between the listing and its tag read has no tags left to read, and one
# mid-change answers InvalidReplicationGroupState; both are answers, and its name and
# description still feed the PHI signal.
_ELASTICACHE_TAG_ANSWER_CODES = frozenset(
    {"CacheClusterNotFound", "ReplicationGroupNotFoundFault", "InvalidReplicationGroupState"}
)


def _elasticache_tags(elasticache, arn: str | None) -> list[dict]:
    if not arn:
        return []
    try:
        return elasticache.list_tags_for_resource(ResourceName=arn).get("TagList", []) or []
    except ClientError as e:
        if e.response.get("Error", {}).get("Code", "") in _ELASTICACHE_TAG_ANSWER_CODES:
            return []
        if skip_if_refused(e, "elasticache:ListTagsForResource"):
            return []
        raise


def _modifiable_in_place(engine: str | None, version: str | None) -> bool | None:
    """Whether AWS lets a REPLICATION GROUP on this engine turn transit encryption on without a
    rebuild. None when the version cannot be read, which claims neither answer."""
    if engine == "valkey":
        return True  # every Valkey release ElastiCache offers is 7.2 or later
    if engine == "redis":
        try:
            return int(str(version).split(".")[0]) >= 7
        except ValueError:
            return None
    return None


def scan_elasticache_transit_encryption(region: str, elasticache) -> list[Finding]:
    """Node-based ElastiCache caches that accept unencrypted client connections."""
    clusters: list[dict] = []
    try:
        for page in elasticache.get_paginator("describe_cache_clusters").paginate():
            clusters.extend(page.get("CacheClusters", []))
    except ClientError as e:
        # Recorded, and the replication groups below are still judged: their verdict does not
        # need the clusters, only the in-place hint does, and that reads unknown without them.
        if not skip_if_refused(e, "elasticache:DescribeCacheClusters"):
            raise
    groups: list[dict] = []
    try:
        for page in elasticache.get_paginator("describe_replication_groups").paginate():
            groups.extend(page.get("ReplicationGroups", []))
    except ClientError as e:
        if not skip_if_refused(e, "elasticache:DescribeReplicationGroups"):
            raise

    version_of_group: dict[str, str] = {}
    for c in clusters:
        gid = c.get("ReplicationGroupId")
        if gid and c.get("EngineVersion"):
            version_of_group.setdefault(gid, c["EngineVersion"])

    plaintext_groups: list[dict] = []
    for g in groups:
        enabled = bool(g.get("TransitEncryptionEnabled"))
        mode = g.get("TransitEncryptionMode")
        if enabled and mode != "preferred":
            continue
        gid = g["ReplicationGroupId"]
        engine = g.get("Engine")
        version = version_of_group.get(gid)
        plaintext_groups.append(
            {
                "id": gid,
                "engine": engine,
                "engine_version": version,
                "transit_encryption_enabled": enabled,
                "transit_encryption_mode": mode,
                "modifiable_in_place": _modifiable_in_place(engine, version),
                "phi_adjacent": _tags_or_name_phi(
                    _elasticache_tags(elasticache, g.get("ARN")),
                    gid,
                    g.get("Description", "") or "",
                ),
            }
        )

    plaintext_clusters: list[dict] = []
    for c in clusters:
        if c.get("ReplicationGroupId") or c.get("TransitEncryptionEnabled"):
            continue
        cid = c["CacheClusterId"]
        plaintext_clusters.append(
            {
                "id": cid,
                "engine": c.get("Engine"),
                "engine_version": c.get("EngineVersion"),
                "transit_encryption_enabled": False,
                "modifiable_in_place": False,
                "phi_adjacent": _tags_or_name_phi(
                    _elasticache_tags(elasticache, c.get("ARN")), cid
                ),
            }
        )

    findings: list[Finding] = []
    if plaintext_groups:
        any_phi = any(g["phi_adjacent"] for g in plaintext_groups)
        findings.append(
            _candidate(
                finding_id=f"sec-elasticache-no-transit-encryption-{region}",
                severity_str="medium",
                title=(
                    f"{len(plaintext_groups)} ElastiCache replication group(s) accepting "
                    f"unencrypted connections in {region}"
                ),
                description=(
                    f"{len(plaintext_groups)} Valkey or Redis OSS replication group(s) in {region} "
                    "accept plaintext client connections: in-transit encryption is off, or in "
                    "`preferred` mode, which still accepts plaintext beside TLS. A client that "
                    "connects without TLS sends cached data and commands unencrypted, and AWS "
                    "requires transit encryption in `required` mode for AUTH and for HIPAA "
                    "eligibility, so a group with it off has no password of its own and rests on "
                    "its security groups alone."
                ),
                resource_type="aws:elasticache:replication-group",
                resource_ids=[g["id"] for g in plaintext_groups],
                region=region,
                evidence_query=(
                    "elasticache.describe_replication_groups filter TransitEncryptionEnabled=false "
                    "or TransitEncryptionMode=preferred (engine versions from describe_cache_clusters)"
                ),
                evidence_raw=plaintext_groups,
                rec_summary=(
                    "Where modifiable_in_place is true (Valkey 7.2+, Redis OSS 7+), run "
                    "modify-replication-group --transit-encryption-enabled "
                    "--transit-encryption-mode preferred, move every client to TLS, then set "
                    "--transit-encryption-mode required. On an older Redis OSS engine, upgrade the "
                    "engine first or create a new group with transit encryption enabled and move "
                    "clients to it."
                ),
                tags=["elasticache", "encryption-in-transit", "compliance"],
                metadata={"compliance_signal": True, "phi_signal": any_phi},
            )
        )
    if plaintext_clusters:
        any_phi = any(c["phi_adjacent"] for c in plaintext_clusters)
        findings.append(
            _candidate(
                finding_id=f"sec-elasticache-cluster-no-transit-encryption-{region}",
                severity_str="medium",
                title=(
                    f"{len(plaintext_clusters)} standalone ElastiCache cluster(s) without "
                    f"in-transit encryption in {region}"
                ),
                description=(
                    f"{len(plaintext_clusters)} ElastiCache cluster(s) in {region} that belong to "
                    "no replication group (Memcached, or a single-node Valkey or Redis OSS cluster) "
                    "have in-transit encryption off, so cached data and commands cross the network "
                    "unencrypted. Neither can be switched on in place: Memcached takes it only at "
                    "creation, and a Valkey or Redis OSS cluster takes it only inside a replication "
                    "group."
                ),
                resource_type="aws:elasticache:cluster",
                resource_ids=[c["id"] for c in plaintext_clusters],
                region=region,
                evidence_query=(
                    "elasticache.describe_cache_clusters filter ReplicationGroupId absent and "
                    "TransitEncryptionEnabled=false"
                ),
                evidence_raw=plaintext_clusters,
                rec_summary=(
                    "Create a replacement with transit encryption enabled (Memcached 1.6.12 or "
                    "later; for Valkey or Redis OSS, a replication group), move clients to it over "
                    "TLS, then delete the old cluster."
                ),
                tags=["elasticache", "encryption-in-transit", "compliance"],
                metadata={"compliance_signal": True, "phi_signal": any_phi},
            )
        )
    return findings
