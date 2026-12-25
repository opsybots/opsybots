# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import csv
import fnmatch
import io
import re
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any

import boto3
from botocore.exceptions import ClientError

from opsybots_agents.own_resources import OwnResources
from opsybots_agents.refusals import ScanRefused, is_access_denied, record_refusal
from opsybots_agents.schema import Evidence, Finding, Recommendation, Resource, Severity

from .severity import (
    severity_for_key_age,
    severity_for_stale_role,
    severity_for_stale_user,
)

UTC = timezone.utc


def _candidate(
    *,
    finding_id: str,
    severity_str: Severity,
    title: str,
    description: str,
    resource_type: str,
    resource_ids: list[str],
    region: str | None,
    evidence_query: str,
    evidence_raw: Any,
    rec_summary: str,
    rec_warning: str | None = None,
    confidence: str = "high",
    action_type: str = "manual_review",
    tags: list[str] | None = None,
    metadata: dict | None = None,
) -> Finding:
    return Finding(
        finding_id=finding_id,
        severity=severity_str,
        title=title,
        description=description,
        resource=Resource.capped(type=resource_type, ids=resource_ids, region=region),
        evidence=Evidence(query=evidence_query, raw=evidence_raw),
        recommendation=Recommendation(
            summary=rec_summary,
            warning=rec_warning,
            estimated_impact_usd_monthly=None,
            confidence=confidence,
            action_type=action_type,
        ),
        tags=tags or [],
        metadata=metadata,
    )


# ============ Context: prefetch IAM authorization detail + creds + ancillary state ============


@dataclass
class IamContext:
    account_id: str
    users: list[dict] = field(default_factory=list)
    groups: list[dict] = field(default_factory=list)
    roles: list[dict] = field(default_factory=list)
    managed_policies: list[dict] = field(default_factory=list)
    credential_rows: list[dict] = field(default_factory=list)
    virtual_mfa_devices: list[dict] = field(default_factory=list)
    oidc_providers: list[dict] = field(default_factory=list)
    saml_providers: list[dict] = field(default_factory=list)
    server_certificates: list[dict] = field(default_factory=list)
    account_summary: dict = field(default_factory=dict)
    password_policy: dict | None = None
    organization: dict | None = None
    org_policies: list[dict] = field(default_factory=list)
    # True when AWS does not let this account list the organization's policies: the normal answer
    # on a member account. `org_policies` is empty then, and that must never be read as "none".
    org_policies_hidden: bool = False
    access_analyzer_findings: list[dict] = field(default_factory=list)
    # Regions whose Access Analyzer read failed, for any reason. A region REFUSED is stored in
    # `refusals` and replayed by the scan, which still reports the findings that did come back.
    # A region that failed for any other reason goes into prefetch_errors, so the scan raises and
    # the check reads error: a region never read must not pass. Either way the regions are kept
    # here for the "lower bound" note.
    access_analyzer_failed_regions: list[str] = field(default_factory=list)
    # Source-keyed prefetch failures (e.g. "credential_report"). A scanner whose data
    # source is listed here must fail loudly rather than report a false all-clear.
    prefetch_errors: dict[str, str] = field(default_factory=dict)
    # Source-keyed REFUSED reads: source -> {IAM action: refused count}. build_context runs before
    # any planned scan, so it cannot record a refusal itself (there is no record to write to);
    # it stores them here and `_require` replays them into the running scan's record. Holds the
    # action only, never a resource id or message text.
    refusals: dict[str, dict[str, int]] = field(default_factory=dict)
    # The sources in `refusals` that came back with NO data at all because of the refusal (as
    # opposed to Access Analyzer refused in only some regions, where the rest is real data).
    refused_sources: set[str] = field(default_factory=set)
    # The IAM client build_context used, kept so a scanner can make a bounded number of
    # per-resource follow-up calls. None in a hand-built context, which every unit test uses,
    # and every consumer must treat that as "skip the enrichment".
    iam_client: Any | None = None


class PrefetchUnavailable(RuntimeError):
    """A scanner's required prefetched data could not be fetched, so the scanner refuses to
    run rather than silently returning no findings. A security auditor reporting a false
    all-clear is the one failure mode that must never ship: the customer's rational response
    to a clean report is to do nothing.

    Raised inside a scanner, it becomes a per-scanner error in the runner, which downgrades
    the run to ``partial`` and names the failure instead of hiding it.
    """


def _store_refusal(
    action: str, ctx: IamContext, source: str, count: int = 1, *, whole: bool = True
) -> None:
    """Store a refused prefetch read of `action` on the context, for `_require` to replay.

    `whole` says the source has no data because of it. Named `_refusal` with the action first so
    that `make check-agents` reads the literal action here, where it is written.
    """
    by_action = ctx.refusals.setdefault(source, {})
    by_action[action] = by_action.get(action, 0) + count
    if whole:
        ctx.refused_sources.add(source)


def _require(ctx: IamContext, *sources: str) -> None:
    """Gate a scan on the prefetched data it reads.

    Replays every stored refusal of the named sources into the running scan's record, so the
    check names the IAM action to grant. Then raises PrefetchUnavailable for any other failed
    source (a real failure, read as `error`), else ScanRefused when a source has no data because
    of a refusal. A source refused in only some regions replays its refusals and returns, so the
    scan still reports what it did read.
    """
    for s in sources:
        for action, count in ctx.refusals.get(s, {}).items():
            record_refusal(action, count)
    failed = [(s, ctx.prefetch_errors[s]) for s in sources if s in ctx.prefetch_errors]
    if failed:
        raise PrefetchUnavailable("; ".join(f"{s}: {err}" for s, err in failed))
    if any(s in ctx.refused_sources for s in sources):
        raise ScanRefused


def _credential_report_to_rows(content: bytes) -> list[dict]:
    text = content.decode("utf-8")
    return list(csv.DictReader(io.StringIO(text)))


def build_context(
    account_id: str,
    iam=None,
    organizations=None,
    access_analyzer=None,
    access_analyzer_by_region: dict[str, Any] | None = None,
) -> IamContext:
    """Build the shared IAM context.

    `access_analyzer_by_region` TAKES PRECEDENCE over `access_analyzer` when both are
    passed, and `access_analyzer` is then ignored entirely rather than merged in.
    `access_analyzer` is the single-client back-compatibility keyword kept so existing
    test call sites still work; `runner.py` is the only production caller and it passes
    the by-region form. The precedence is stated here because silent precedence between
    two keywords that mean the same thing is a trap: a caller passing both would
    otherwise have no way to know which one the scan actually used.
    """
    iam = iam or boto3.client("iam")
    ctx = IamContext(account_id=account_id)
    ctx.iam_client = iam

    # get-account-authorization-details: single call returns users/groups/roles/policies w/ attachments & inline
    # A refusal stores the action and leaves the four lists empty; every scan that reads them
    # requires "authorization_details", so an empty list can never read as a clean account.
    # Any other ClientError still raises out of build_context, unchanged.
    try:
        paginator = iam.get_paginator("get_account_authorization_details")
        for page in paginator.paginate(
            Filter=["User", "Group", "Role", "LocalManagedPolicy", "AWSManagedPolicy"]
        ):
            ctx.users.extend(page.get("UserDetailList", []))
            ctx.groups.extend(page.get("GroupDetailList", []))
            ctx.roles.extend(page.get("RoleDetailList", []))
            ctx.managed_policies.extend(page.get("Policies", []))
    except ClientError as e:
        if not is_access_denied(e):
            raise
        ctx.users, ctx.groups, ctx.roles, ctx.managed_policies = [], [], [], []
        _store_refusal("iam:GetAccountAuthorizationDetails", ctx, "authorization_details")

    # Credential report (sync — generate then read with brief retry). A failure here must be
    # recorded, not swallowed: it drives the entire Tier-1 credential-hygiene tier, and an
    # empty report would otherwise read as a clean account (issue #175).
    try:
        iam.generate_credential_report()
        for _ in range(8):
            try:
                resp = iam.get_credential_report()
                ctx.credential_rows = _credential_report_to_rows(resp["Content"])
                break
            except ClientError as e:
                if "ReportNotPresent" in str(e) or "ReportInProgress" in str(e):
                    time.sleep(1.0)
                    continue
                if is_access_denied(e):
                    _store_refusal("iam:GetCredentialReport", ctx, "credential_report")
                    break
                raise
        else:
            ctx.prefetch_errors["credential_report"] = "report not ready after retries"
    except ClientError as e:
        if is_access_denied(e):
            _store_refusal("iam:GenerateCredentialReport", ctx, "credential_report")
        else:
            ctx.prefetch_errors["credential_report"] = f"{type(e).__name__}: {e}"

    # Virtual MFA devices (assigned + unassigned)
    try:
        for page in iam.get_paginator("list_virtual_mfa_devices").paginate():
            ctx.virtual_mfa_devices.extend(page.get("VirtualMFADevices", []))
    except ClientError as e:
        if is_access_denied(e):
            _store_refusal("iam:ListVirtualMFADevices", ctx, "virtual_mfa_devices")
        else:
            ctx.prefetch_errors["virtual_mfa_devices"] = f"{type(e).__name__}: {e}"

    try:
        ctx.oidc_providers = iam.list_open_id_connect_providers().get(
            "OpenIDConnectProviderList", []
        )
    except ClientError as e:
        if is_access_denied(e):
            _store_refusal("iam:ListOpenIDConnectProviders", ctx, "oidc_providers")
        else:
            ctx.prefetch_errors["oidc_providers"] = f"{type(e).__name__}: {e}"
    try:
        ctx.saml_providers = iam.list_saml_providers().get("SAMLProviderList", [])
    except ClientError as e:
        if is_access_denied(e):
            _store_refusal("iam:ListSAMLProviders", ctx, "saml_providers")
        else:
            ctx.prefetch_errors["saml_providers"] = f"{type(e).__name__}: {e}"
    try:
        for page in iam.get_paginator("list_server_certificates").paginate():
            ctx.server_certificates.extend(page.get("ServerCertificateMetadataList", []))
    except ClientError as e:
        if is_access_denied(e):
            _store_refusal("iam:ListServerCertificates", ctx, "server_certificates")
        else:
            ctx.prefetch_errors["server_certificates"] = f"{type(e).__name__}: {e}"
    try:
        ctx.account_summary = iam.get_account_summary().get("SummaryMap", {})
    except ClientError as e:
        # Recorded, like every sibling prefetch above, rather than swallowed with a bare
        # `pass`. scan_root_account reads iam-root-access-keys-present, the only
        # unconditional critical this agent produces, entirely off this map: an empty map
        # reads as "no root access keys" and the finding is simply absent, which is
        # indistinguishable from a clean account. That is the #175 shape the
        # PrefetchUnavailable contract exists to prevent, and this one call site was never
        # wired into it. A refusal is stored with its action instead, and read as "not verified".
        if is_access_denied(e):
            _store_refusal("iam:GetAccountSummary", ctx, "account_summary")
        else:
            ctx.prefetch_errors["account_summary"] = f"{type(e).__name__}: {e}"

    try:
        ctx.password_policy = iam.get_account_password_policy().get("PasswordPolicy")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        # NoSuchEntity is the documented signal that no custom policy is configured, which is
        # real signal and must still produce the finding. Anything else is a failed READ, and
        # reporting "this account has no IAM password policy" because the read was denied is a
        # fabricated high-severity claim. boto3 puts `NoSuchEntity` in Error.Code while the
        # modelled exception class is NoSuchEntityException; accept both spellings.
        if code in ("NoSuchEntity", "NoSuchEntityException"):
            ctx.password_policy = None
        elif is_access_denied(e):
            _store_refusal("iam:GetAccountPasswordPolicy", ctx, "password_policy")
            ctx.password_policy = None
        else:
            ctx.prefetch_errors["password_policy"] = f"{type(e).__name__}: {e}"
            ctx.password_policy = None

    organizations = organizations or boto3.client("organizations")
    try:
        ctx.organization = organizations.describe_organization().get("Organization")
    except ClientError as e:
        code = e.response.get("Error", {}).get("Code", "")
        ctx.organization = None
        if code == "AWSOrganizationsNotInUseException":
            # The documented signal that this account is not in an organization: an answer.
            pass
        elif is_access_denied(e):
            _store_refusal("organizations:DescribeOrganization", ctx, "organization")
        else:
            ctx.prefetch_errors["organization"] = f"{type(e).__name__}: {e}"
    if ctx.organization is not None:
        try:
            for page in organizations.get_paginator("list_policies").paginate(
                Filter="SERVICE_CONTROL_POLICY"
            ):
                ctx.org_policies.extend(page.get("Policies", []))
        except ClientError as e:
            # Separate try, and that is the whole fix. AWS allows ListPolicies only from the
            # management account or a delegated Organizations administrator, while
            # DescribeOrganization can be called from any account in the organization. Sharing
            # one handler meant an ordinary member account's denied ListPolicies discarded a
            # successful DescribeOrganization and the account was told it is not part of an
            # organization at all, which is wrong on essentially every member account and can
            # send someone off to set up governance that already applies.
            ctx.org_policies = []
            if is_access_denied(e):
                # Told apart from DescribeOrganization's answer: only the management account
                # is certain to be allowed this read, so a refusal there is a real one, while
                # on any other account it is the expected answer and stays quiet.
                if ctx.organization.get("MasterAccountId") == account_id:
                    _store_refusal("organizations:ListPolicies", ctx, "org_policies")
                else:
                    ctx.org_policies_hidden = True
            else:
                ctx.prefetch_errors["org_policies"] = f"{type(e).__name__}: {e}"

    if access_analyzer_by_region is None:
        # Back-compatible shape for the existing single-client call sites, including every
        # unit test: one client, labelled with the region the runner used to hardcode.
        access_analyzer_by_region = {
            _DEFAULT_ANALYZER_REGION: access_analyzer or boto3.client("accessanalyzer")
        }
    last_error = ""
    failed_other: list[str] = []
    for aa_region, client in sorted(access_analyzer_by_region.items()):
        # A region is labelled ListFindings only once it reached an active analyzer.
        reading_findings = False
        try:
            analyzers = [
                a
                for page in client.get_paginator("list_analyzers").paginate()
                for a in page.get("analyzers", [])
            ]
            for a in analyzers:
                if a.get("status") != "ACTIVE":
                    continue
                reading_findings = True
                for page in client.get_paginator("list_findings").paginate(analyzerArn=a["arn"]):
                    for finding in page.get("findings", []):
                        # Tag the source region. scan_access_analyzer_findings set region=None
                        # uniformly, so before this there was nowhere to record which region a
                        # finding came from even once more than one was read.
                        ctx.access_analyzer_findings.append({**finding, "region": aa_region})
        except ClientError as e:
            ctx.access_analyzer_failed_regions.append(aa_region)
            if is_access_denied(e):
                # Stored per region and never as a whole-source loss here: the other regions'
                # findings are real, and the scan replays this count so the check cannot pass.
                if reading_findings:
                    _store_refusal(
                        "access-analyzer:ListFindings", ctx, "access_analyzer", whole=False
                    )
                else:
                    _store_refusal(
                        "access-analyzer:ListAnalyzers", ctx, "access_analyzer", whole=False
                    )
            else:
                failed_other.append(aa_region)
                last_error = f"{type(e).__name__}: {e}"
    if failed_other:
        # A region that failed for any reason but a refusal was never read, whether or not the
        # others were: passing over it is the false all-clear. Refusals are stored apart.
        ctx.prefetch_errors["access_analyzer"] = (
            f"{last_error} (failed in: {', '.join(failed_other)})"
        )
    elif ctx.access_analyzer_failed_regions and len(ctx.access_analyzer_failed_regions) == len(
        access_analyzer_by_region
    ):
        ctx.refused_sources.add("access_analyzer")

    return ctx


# ============ Helpers ============

ADMIN_MANAGED_POLICY_ARNS = {
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess",
}
SERVICE_LINKED_PREFIX = "AWSServiceRoleFor"
# Where a single-client caller's analyzer is assumed to live. Matches the region the runner
# hardcoded before Access Analyzer was read per region.
_DEFAULT_ANALYZER_REGION = "us-east-1"
AMPLIFY_ROLE_PATTERN = re.compile(r"^amplify-")
CDK_ROLE_PATTERN = re.compile(r"^cdk-")
TERRAFORM_ROLE_PATTERN = re.compile(r"^terraform-\d{14}")
IDENTITY_RESOURCE_TYPES = {"AWS::IAM::Role", "AWS::KMS::Key"}


def _now() -> datetime:
    return datetime.now(UTC)


def _days_ago(dt: datetime | None) -> int | None:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return (_now() - dt).days


def _parse_iso(value: str | None) -> datetime | None:
    if not value or value in {"N/A", "no_information", "not_supported", ""}:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def _principal_has_admin(attached_policies: list[dict], inline_policies: list[dict]) -> bool:
    for p in attached_policies or []:
        if p.get("PolicyArn") in ADMIN_MANAGED_POLICY_ARNS:
            return True
    for ip in inline_policies or []:
        doc = ip.get("PolicyDocument") or {}
        if _doc_has_full_admin(doc):
            return True
    return False


def _doc_has_full_admin(doc: dict) -> bool:
    """True if the policy document grants Action:* on Resource:* with no constraining condition."""
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for s in statements:
        if s.get("Effect") != "Allow":
            continue
        actions = s.get("Action")
        resources = s.get("Resource")
        if isinstance(actions, str):
            actions = [actions]
        if isinstance(resources, str):
            resources = [resources]
        if actions and resources and "*" in actions and "*" in resources and not s.get("Condition"):
            return True
    return False


def _action_matches(pattern: str, target_action: str) -> bool:
    """True when an IAM Action pattern covers `target_action`.

    IAM action wildcards are glob-shaped, not exact strings: `iam:Pass*` covers iam:PassRole
    exactly as `iam:*` and `*` do. Matching by equality caught only the three literal forms and
    missed every glob in between, which is a real privilege-escalation shape.

    Case-INSENSITIVE, because IAM action names are. A policy written `iam:passrole` or
    `IAM:PassRole` grants exactly what `iam:PassRole` grants, so a case-sensitive match would
    leave a real, if narrow, hole in the one check whose whole job is finding that grant.
    Both operands are casefolded rather than using fnmatchcase.
    """
    return fnmatch.fnmatchcase(target_action.casefold(), pattern.casefold())


def _doc_has_action_on_wildcard(doc: dict, target_action: str) -> bool:
    """True if doc has a statement granting target_action on Resource:*."""
    statements = doc.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for s in statements:
        if s.get("Effect") != "Allow":
            continue
        resources = s.get("Resource") or []
        if isinstance(resources, str):
            resources = [resources]
        if "*" not in resources:
            continue
        actions = s.get("Action")
        not_actions = s.get("NotAction")
        if actions is not None:
            if isinstance(actions, str):
                actions = [actions]
            if any(_action_matches(a, target_action) for a in actions):
                return True
        elif not_actions is not None:
            if isinstance(not_actions, str):
                not_actions = [not_actions]
            # NotAction INVERTS the match: an Allow with NotAction grants every action except
            # the ones listed, so the statement covers target_action unless something in the
            # list matches it. This function had no code path that looked at the key at all,
            # and a broad NotAction on Resource:* is the riskier of the two shapes precisely
            # because it is easy to write by accident.
            if not any(_action_matches(p, target_action) for p in not_actions):
                return True
    return False


def _principal_org_id_condition_matches(op_name: str, value: Any, own_org_id: str | None) -> bool:
    """True only for an exact-equality aws:PrincipalOrgID condition that constrains the
    caller to `own_org_id`, the scanned account's own AWS Organization.

    Deliberately scoped to the aws:PrincipalOrgID branch ONLY. sts:ExternalId shares this same
    operator-name blindness (the caller here never inspects `op_name` for it) but that is a
    separate, already-tracked finding: changing what it accepts would alter that check's
    behaviour on real accounts, which is out of scope here. If the two need to diverge further
    to keep ExternalId byte-identical, let them diverge.

    Exactly TWO operator names qualify, matched case-insensitively: `StringEquals` and
    `StringEqualsIgnoreCase`. They are equivalent for THIS key specifically because AWS
    generates organization ids matching `^o-[a-z0-9]{10,32}$`: always lowercase, never
    customer-chosen. A StringEqualsIgnoreCase comparison against our own org id therefore can
    never admit a value a plain StringEquals would reject, so refusing it would report a trust
    that IS properly constrained, which is a wrong finding, and removing wrong findings is
    what this check exists for. This is NOT the unknown-organization case: there we genuinely
    cannot verify the constraint, so reporting is correct; here we CAN verify it, so reporting
    would be wrong. The comparison is done case-insensitively (casefold both sides) only for
    StringEqualsIgnoreCase; StringEquals keeps an exact, case-sensitive comparison.

    Every other operator is refused, including ones that are not obviously wrong:
    - StringNotEquals on our own org id permits every organization EXCEPT ours, the exact
      inverse of a constraint.
    - Any `*IfExists` operator (StringEqualsIfExists, StringLikeIfExists, ...) evaluates to
      TRUE when the condition key is absent from the request entirely, so a caller with no
      organization at all passes it vacuously.
    - StringLike, and any `ForAnyValue:`/`ForAllValues:` prefixed operator (including on
      StringEquals or StringEqualsIgnoreCase), are refused even though this function performs
      no wildcard matching of its own: a literal string like "o-*" never equals `own_org_id`
      today, so StringLike is rejected by ACCIDENT rather than by design. Refusing the
      operator name outright means a later refactor that adds real glob matching cannot
      silently start accepting a pattern that matches every organization.
    We cannot show any operator other than these two actually constrains the caller to our
    own organization, and refusing everything else is the safe direction.
    """
    if own_org_id is None:
        return False
    op = op_name.lower()
    if op not in ("stringequals", "stringequalsignorecase"):
        return False
    values = value if isinstance(value, list) else [value]
    if not values:
        return False
    # AWS evaluates multiple values for ONE condition key with a logical OR: "If a single
    # condition operator includes multiple values for a context key, those values are
    # evaluated using a logical OR." So {"StringEquals": {"aws:PrincipalOrgID": ["o-ours",
    # "o-vendor999"]}} admits any caller in o-vendor999 just as surely as no constraint at
    # all would. Every value must match under this operator's own comparison, not merely one
    # of them, for both operators equally.
    if op == "stringequalsignorecase":
        target = own_org_id.casefold()
        return all(isinstance(v, str) and v.casefold() == target for v in values)
    return all(v == own_org_id for v in values)


def _trust_doc_external_principals_without_extid(trust: dict, own_org_id: str | None) -> list[str]:
    """External-account ARNs trusted for sts:AssumeRole without an effective constraint.

    An effective constraint is sts:ExternalId, or aws:PrincipalOrgID whose VALUE matches
    `own_org_id`, the scanned account's own AWS Organization id (see
    _principal_org_id_condition_matches for the operator-name rules that govern that branch).
    A raw "does this trust name aws:PrincipalOrgID at all" check is not enough: a trust gated
    on a third party's own multi-tenant org id would clear the finding while providing no
    confused-deputy protection whatsoever, which is the exact attack sts:ExternalId exists to
    prevent.

    `own_org_id` is None whenever the organization id is unknown or unreadable: no
    organization, ctx.organization absent, or a denied DescribeOrganization. In that case
    aws:PrincipalOrgID is NEVER accepted, regardless of the value the trust names. Two
    reasons: an org id this scanner cannot verify is exactly the case this defect is about,
    and refusing to accept it is also the PRE-L4b behaviour (aws:PrincipalOrgID was not
    accepted at all before L4b), so this direction is fail-soft rather than fail-open.
    Reporting a trust we cannot clear is a visible false positive; clearing one we cannot
    verify is an invisible false negative, and that is the kind this check exists to remove.

    aws:SourceArn and aws:SourceAccount are NOT effective here and used to be accepted: AWS
    documents both as present in the request context "only when the call to your resource is
    being made directly by an AWS service principal", and an sts:AssumeRole from another
    account's user or role never is. A StringEquals on either can therefore never evaluate
    true, which locks the vendor out entirely, and a StringEqualsIfExists evaluates as though
    the condition were absent. The recommendation this finding already ships tells customers
    exactly that, so accepting them meant the scanner closed the finding for a change its own
    text calls ineffective.
    """
    external: list[str] = []
    statements = (trust or {}).get("Statement", []) or []
    if isinstance(statements, dict):
        statements = [statements]
    for stmt in statements:
        if stmt.get("Effect") != "Allow":
            continue
        principal = stmt.get("Principal") or {}
        aws_p = principal.get("AWS") if isinstance(principal, dict) else None
        principals = aws_p if isinstance(aws_p, list) else ([aws_p] if aws_p else [])
        for prin in principals:
            if not isinstance(prin, str) or prin == "*":
                continue
            if "arn:aws:iam::" in prin:
                acct = prin.split(":")[4]
                if not acct:
                    continue
                cond = stmt.get("Condition") or {}
                has_constraint = False
                # Iterate (operator_name, {key: value}) pairs, not just the value dicts: the
                # aws:PrincipalOrgID branch needs the operator name (see
                # _principal_org_id_condition_matches) while sts:ExternalId deliberately still
                # ignores it, unchanged from before this fix.
                for op_name, op_dict in cond.items():
                    if not isinstance(op_dict, dict):
                        continue
                    for k, v in op_dict.items():
                        kl = k.lower()
                        if "externalid" in kl:
                            has_constraint = True
                            break
                        if "principalorgid" in kl and _principal_org_id_condition_matches(
                            op_name, v, own_org_id
                        ):
                            has_constraint = True
                            break
                    if has_constraint:
                        break
                if not has_constraint:
                    external.append(prin)
    return external


def _is_service_linked(role: dict) -> bool:
    """True only for a role AWS itself owns.

    `/service-role/` used to count here and does not any more. That path is the convention for
    a CUSTOMER-managed service role, one a console flow creates for Lambda, CodeBuild or Glue
    and an administrator can edit and misconfigure, whereas a genuine service-linked role is
    always created by AWS under /aws-service-role/<service-principal>/ and its permissions
    cannot be edited at all. Conflating the two meant three scanners
    (scan_wildcard_admin_attachments, scan_passrole_wildcard, scan_unused_roles) silently
    skipped every role under that path.
    """
    if role.get("RoleName", "").startswith(SERVICE_LINKED_PREFIX):
        return True
    return role.get("Path", "/").startswith("/aws-service-role/")


def _credential_row_for(ctx: IamContext, username: str) -> dict | None:
    for row in ctx.credential_rows:
        if row.get("user") == username:
            return row
    return None


def _has_other_active_credentials(iam, username: str) -> bool:
    """True when a user still holds an active SSH public key or service-specific credential.

    Both are real, separately-active credential types, and neither appears in the credential
    report, so a user with no password and no access keys was reported as a fully dormant
    zombie safe to delete outright while still holding working CodeCommit or SFTP access.

    Called only for users that already cleared the password and access-key check, so the added
    call count is bounded by the number of zombie candidates rather than by the user count.
    A refused read is recorded and answers True: a user whose credentials could not be read is
    not provably a zombie, and "safe to delete outright" must not be said about one. A user
    deleted mid-scan (NoSuchEntity) is an answer. Anything else, throttling included, raises.

    list_ssh_public_keys IS paginated in botocore (Marker/MaxItems/IsTruncated); a single call
    reads only the first page, which check-agents' Check 9 catches. list_service_specific_credentials
    is not paginated, so it stays a single call.
    """
    try:
        keys = [
            k
            for page in iam.get_paginator("list_ssh_public_keys").paginate(UserName=username)
            for k in page.get("SSHPublicKeys", [])
        ]
        if any(k.get("Status") == "Active" for k in keys):
            return True
    except ClientError as e:
        if is_access_denied(e):
            record_refusal("iam:ListSSHPublicKeys")
            return True
        if e.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise
    try:
        creds = (
            iam.list_service_specific_credentials(UserName=username).get(
                "ServiceSpecificCredentials"
            )
            or []
        )
        if any(c.get("Status") == "Active" for c in creds):
            return True
    except ClientError as e:
        if is_access_denied(e):
            record_refusal("iam:ListServiceSpecificCredentials")
            return True
        if e.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise
    return False


# ============ Tier 1: Root account ============


def scan_root_account(ctx: IamContext) -> list[Finding]:
    # account_summary as well as credential_report: the access-key sub-check is read entirely
    # off the summary, and failing the WHOLE check loudly is the same trade this module already
    # makes for the credential report. A half-silent root check is the one outcome to avoid.
    _require(ctx, "credential_report", "account_summary")
    row = _credential_row_for(ctx, "<root_account>")
    if not row:
        return []
    findings: list[Finding] = []

    pwd_last_used = _parse_iso(row.get("password_last_used"))
    pwd_age_days = _days_ago(pwd_last_used)
    root_keys_present = ctx.account_summary.get("AccountAccessKeysPresent", 0) == 1
    mfa_active = row.get("mfa_active") == "true"
    # AWS Organizations can remove root credentials from a member account centrally, and that is
    # the posture AWS recommends. The credential report then reports password_enabled="false" on
    # the root row, against "true" where a root password still exists. Confirmed against two real
    # accounts in opposite states. Matching only an explicit "false" is deliberate: any other
    # value leaves the findings in place, so an unexpected report shape makes this scanner
    # noisier rather than quieter, which is the only safe direction for a security check.
    root_removed = row.get("password_enabled") == "false"
    # Both certificate slots. The root user can carry two active X.509 signing certificates and
    # only the first was ever evaluated, on the one check whose whole purpose is catching stray
    # legacy root credentials.
    stale_certs: list[dict] = []
    for n in (1, 2):
        if row.get(f"cert_{n}_active") != "true":
            continue
        age = _days_ago(_parse_iso(row.get(f"cert_{n}_last_rotated")))
        if age is not None and age >= 365:
            stale_certs.append(
                {
                    "index": n,
                    "last_rotated": row.get(f"cert_{n}_last_rotated"),
                    "days_old": age,
                }
            )

    if root_keys_present:
        findings.append(
            _candidate(
                finding_id="iam-root-access-keys-present",
                severity_str="critical",
                title="Root account has active access keys",
                description=(
                    "The AWS root account has one or more access keys present. AWS strongly recommends deleting all "
                    "root access keys; anyone who obtains one gets the root user's complete access to every service "
                    "and resource in the account."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query="iam.get_account_summary -> AccountAccessKeysPresent",
                evidence_raw={"AccountAccessKeysPresent": 1},
                rec_summary=(
                    "Verify no automation references them, then delete every root access key: sign in as "
                    "the root user and use Security credentials, or, for an Organizations member account "
                    "with centralized root access, delete the root user credentials from the management "
                    "account."
                ),
                confidence="high",
                action_type="manual_review",
                tags=["iam", "root", "compliance", "critical-control"],
                metadata={"compliance_signal": True},
            )
        )

    if not mfa_active and not root_removed:
        findings.append(
            _candidate(
                finding_id="iam-root-mfa-disabled",
                severity_str="critical",
                title="Root account MFA is not enabled",
                description=(
                    "The AWS root account does not have MFA enabled. CIS AWS Foundations Benchmark "
                    "v3.0 control 1.5 (1.4 in v5.0) requires MFA on the root user."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query="credential_report.<root_account>.{mfa_active,password_enabled}",
                evidence_raw={
                    "mfa_active": False,
                    "password_enabled": row.get("password_enabled"),
                },
                rec_summary="Enable a hardware MFA token (preferred) or virtual MFA on the root user via the root sign-in flow.",
                tags=["iam", "root", "compliance", "mfa", "critical-control"],
                metadata={"compliance_signal": True},
            )
        )

    if pwd_age_days is not None and root_removed:
        findings.append(
            _candidate(
                finding_id="iam-root-recent-login",
                severity_str="info",
                title=f"Root last signed in {pwd_age_days}d ago, before its credentials were removed",
                description=(
                    "This account has no root password, so root sign-in is not possible and this "
                    "timestamp predates the removal. It is recorded because the credential report "
                    "keeps password_last_used through the removal, which makes an old sign-in read "
                    "as current. Removing root credentials from an Organizations member account is "
                    "the configuration AWS recommends, so this is a note rather than a risk."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query=(
                    "credential_report.<root_account>.{password_last_used,password_enabled}"
                ),
                evidence_raw={
                    "password_last_used": row.get("password_last_used"),
                    "days_ago": pwd_age_days,
                    "password_enabled": row.get("password_enabled"),
                },
                rec_summary=(
                    "No action needed. If this timestamp is LATER than the date root credentials "
                    "were removed from this account, check the sign-in event in CloudTrail: that "
                    "would mean root was used while it still existed."
                ),
                tags=["iam", "root", "organizations"],
            )
        )
    elif pwd_age_days is not None and pwd_age_days < 30:
        findings.append(
            _candidate(
                finding_id="iam-root-recent-login",
                severity_str="high",
                title=f"Root account password used recently ({pwd_age_days}d ago)",
                description=(
                    "The root account password was used in the last 30 days. Root sign-in should be reserved for the "
                    "narrow set of tasks that require it, such as changing a standalone account's root email or "
                    "password, closing a standalone account, or restoring permissions after the only IAM "
                    "administrator revoked their own. Routine use indicates IAM principals are missing for daily "
                    "admin work."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query=(
                    "credential_report.<root_account>.{password_last_used,password_enabled}"
                ),
                evidence_raw={
                    "password_last_used": row.get("password_last_used"),
                    "days_ago": pwd_age_days,
                    "password_enabled": row.get("password_enabled"),
                },
                rec_summary="Audit recent root sign-in event in CloudTrail; if avoidable, create a scoped IAM role for the operation and lock root behind a hardware MFA + password reset.",
                tags=["iam", "root", "compliance"],
                metadata={"compliance_signal": True},
            )
        )
    elif pwd_age_days is not None and pwd_age_days < 365:
        findings.append(
            _candidate(
                finding_id="iam-root-recent-login",
                severity_str="medium",
                title=f"Root account password used in the last year ({pwd_age_days}d ago)",
                description=(
                    "Root sign-in occurred within the last year. Routine root use is discouraged; verify the event in "
                    "CloudTrail was a documented break-glass operation."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query=(
                    "credential_report.<root_account>.{password_last_used,password_enabled}"
                ),
                evidence_raw={
                    "password_last_used": row.get("password_last_used"),
                    "days_ago": pwd_age_days,
                    "password_enabled": row.get("password_enabled"),
                },
                rec_summary="Cross-check the sign-in event in CloudTrail against your break-glass log. Move any recurring task off root onto a scoped IAM role.",
                tags=["iam", "root", "compliance"],
                metadata={"compliance_signal": True},
            )
        )

    if stale_certs:
        oldest = max(c["days_old"] for c in stale_certs)
        findings.append(
            _candidate(
                # Unchanged on purpose: a finding_id is the suppression key, so the second
                # certificate joins the existing finding rather than opening a new one.
                finding_id="iam-root-old-signing-cert",
                severity_str="medium",
                title=(
                    f"Root account has {len(stale_certs)} active signing certificate(s), "
                    f"oldest {oldest}d since rotation"
                ),
                description=(
                    f"The root account has {len(stale_certs)} active X.509 signing "
                    "certificate(s) that have not been rotated in over a year. Signing "
                    "certificates were used for early SOAP-style API auth and are almost never "
                    "legitimately needed today; an active stale cert is a residual attack "
                    "surface."
                ),
                resource_type="aws:iam:root",
                resource_ids=["root"],
                region=None,
                evidence_query="credential_report.<root_account>.cert_{1,2}_last_rotated",
                evidence_raw={"certificates": stale_certs},
                rec_summary=(
                    "Verify nothing depends on the certificates (they should not), then "
                    "deactivate and delete each as the root user, or, for an Organizations "
                    "member account with centralized root access, delete the root user "
                    "credentials from the management account."
                ),
                tags=["iam", "root", "signing-cert", "compliance"],
                metadata={"compliance_signal": True},
            )
        )

    return findings


# ============ Tier 1: User credential hygiene ============


def scan_stale_users(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details", "credential_report")
    stale: list[dict] = []
    for row in ctx.credential_rows:
        username = row.get("user", "")
        if username == "<root_account>":
            continue
        if row.get("password_enabled") != "true":
            continue
        last_used = _parse_iso(row.get("password_last_used"))
        days = _days_ago(last_used)
        if days is None or days < 90:
            continue
        user_detail = next((u for u in ctx.users if u.get("UserName") == username), None)
        has_admin = bool(
            user_detail
            and _principal_has_admin(
                user_detail.get("AttachedManagedPolicies", []),
                user_detail.get("UserPolicyList", []),
            )
        )
        # BASE severity only. The compliance bump fires on the same condition (`metadata`
        # below sets compliance_signal from admin_count) and is applied once, in
        # output_contract (#380).
        sev = severity_for_stale_user(days, has_admin=has_admin)
        stale.append(
            {
                "username": username,
                "days_since_login": days,
                "last_login": row.get("password_last_used"),
                "has_admin": has_admin,
                "_severity": sev,
            }
        )
    if not stale:
        return []

    worst: Severity = max(
        (s["_severity"] for s in stale),
        key=lambda x: ["info", "low", "medium", "high", "critical"].index(x),
    )
    admin_count = sum(1 for s in stale if s["has_admin"])
    findings: list[Finding] = []
    findings.append(
        _candidate(
            finding_id="iam-users-stale-console",
            severity_str=worst,
            title=f"{len(stale)} IAM users with console access not used in >90 days",
            description=(
                f"Found {len(stale)} console-enabled IAM users whose passwords have not been used in 90+ days. "
                f"{admin_count} of these have administrator-equivalent permissions. Stale credentials with admin "
                "power are a top-tier compromise vector."
            ),
            resource_type="aws:iam:user",
            resource_ids=[s["username"] for s in stale],
            region=None,
            evidence_query="credential_report filtered password_enabled=true and password_last_used < now-90d",
            evidence_raw=stale,
            rec_summary="Disable console access (delete-login-profile) on retired users; for active humans on extended leave, document the exception instead.",
            confidence="high",
            action_type="manual_review",
            tags=["iam", "users", "stale", "credential-hygiene"],
            metadata={"compliance_signal": admin_count > 0},
        )
    )
    return findings


def scan_deprovisioned_users(ctx: IamContext) -> list[Finding]:
    """Users with no active credentials (no password, no active keys) but the user object still exists.

    Zombies: their group memberships and policy attachments persist, so re-enabling the password
    instantly grants whatever access they had. Better to delete the user object outright.
    """
    _require(ctx, "authorization_details", "credential_report")
    zombies: list[dict] = []
    for row in ctx.credential_rows:
        username = row.get("user", "")
        if username == "<root_account>":
            continue
        password_active = row.get("password_enabled") == "true"
        key1_active = row.get("access_key_1_active") == "true"
        key2_active = row.get("access_key_2_active") == "true"
        if password_active or key1_active or key2_active:
            continue
        # An active X.509 signing certificate is a live credential sitting in the same
        # credential-report row this check already reads, and it was never looked at.
        if row.get("cert_1_active") == "true" or row.get("cert_2_active") == "true":
            continue
        if ctx.iam_client is not None and _has_other_active_credentials(ctx.iam_client, username):
            continue
        user_detail = next((u for u in ctx.users if u.get("UserName") == username), None)
        if not user_detail:
            continue
        groups = user_detail.get("GroupList", []) or []
        attached = user_detail.get("AttachedManagedPolicies", []) or []
        inline = user_detail.get("UserPolicyList", []) or []
        has_mfa = row.get("mfa_active") == "true"
        zombies.append(
            {
                "username": username,
                "groups": groups,
                "attached_managed_policy_count": len(attached),
                "inline_policy_count": len(inline),
                "has_mfa_device": has_mfa,
                "password_last_used": row.get("password_last_used"),
            }
        )
    if not zombies:
        return []
    sev: Severity = (
        "medium"
        if any(z["attached_managed_policy_count"] > 0 or z["groups"] for z in zombies)
        else "low"
    )
    return [
        _candidate(
            finding_id="iam-users-deprovisioned-zombie",
            severity_str=sev,
            title=f"{len(zombies)} IAM user(s) with no password or active access key but user object still present",
            description=(
                f"{len(zombies)} users have no console password and no active access keys, but the user object, "
                "group memberships, and policy attachments persist. Anyone with iam:CreateLoginProfile, "
                "iam:CreateAccessKey or iam:UpdateAccessKey (which reactivates an inactive key) rights can "
                "resurrect these accounts with full prior privileges. "
                "Better to delete the user outright as part of offboarding."
            ),
            resource_type="aws:iam:user",
            resource_ids=[z["username"] for z in zombies],
            region=None,
            evidence_query="credential_report filtered all-credentials-inactive cross-referenced with user_detail",
            evidence_raw=zombies,
            rec_summary=(
                "Remove group memberships, detach managed policies, delete inline policies, delete the "
                "user's inactive access keys, signing certificates, SSH public keys and service-specific "
                "credentials, and deactivate the MFA device (deleting it too if it is virtual), then run "
                "delete-user; it fails while any of these remain."
            ),
            confidence="high",
            action_type="manual_review",
            tags=["iam", "users", "deprovisioning", "credential-hygiene"],
        )
    ]


def scan_users_without_mfa(ctx: IamContext) -> list[Finding]:
    _require(ctx, "credential_report")
    offenders: list[dict] = []
    for row in ctx.credential_rows:
        if row.get("user") == "<root_account>":
            continue
        if row.get("password_enabled") != "true":
            continue
        if row.get("mfa_active") == "true":
            continue
        offenders.append(
            {
                "username": row.get("user"),
                "password_last_used": row.get("password_last_used"),
            }
        )
    if not offenders:
        return []
    return [
        _candidate(
            finding_id="iam-users-no-mfa",
            severity_str="high",
            title=f"{len(offenders)} console-enabled IAM users without MFA",
            description=(
                f"{len(offenders)} IAM users have console passwords enabled but no active MFA device. CIS AWS "
                "Foundations Benchmark v3.0 control 1.10 (1.9 in v5.0) requires MFA for every IAM user that "
                "has a console password."
            ),
            resource_type="aws:iam:user",
            resource_ids=[o["username"] for o in offenders],
            region=None,
            evidence_query="credential_report filtered password_enabled=true and mfa_active=false",
            evidence_raw=offenders,
            rec_summary="Require MFA with an explicit-deny policy on non-MFA sessions that exempts the self-service MFA actions from AWS's published example policy, so users can still enroll, then notify each user to enroll a virtual or hardware token.",
            tags=["iam", "users", "mfa", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


def scan_old_access_keys(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details", "credential_report")
    rows: list[dict] = []
    for row in ctx.credential_rows:
        if row.get("user") == "<root_account>":
            continue
        username = row.get("user", "")
        user_detail = next((u for u in ctx.users if u.get("UserName") == username), None)
        has_admin = bool(
            user_detail
            and _principal_has_admin(
                user_detail.get("AttachedManagedPolicies", []),
                user_detail.get("UserPolicyList", []),
            )
        )
        for n in (1, 2):
            active = row.get(f"access_key_{n}_active") == "true"
            if not active:
                continue
            rotated = _parse_iso(row.get(f"access_key_{n}_last_rotated"))
            age = _days_ago(rotated)
            if age is None or age < 180:
                continue
            sev = severity_for_key_age(age, on_admin_principal=has_admin)
            rows.append(
                {
                    "username": username,
                    "key_index": n,
                    "age_days": age,
                    "last_rotated": row.get(f"access_key_{n}_last_rotated"),
                    "last_used": row.get(f"access_key_{n}_last_used_date"),
                    "has_admin": has_admin,
                    "_severity": sev,
                }
            )
    if not rows:
        return []
    worst: Severity = max(
        (r["_severity"] for r in rows),
        key=lambda x: ["info", "low", "medium", "high", "critical"].index(x),
    )
    # BASE severity only; `metadata.compliance_signal` below carries the same
    # `any(has_admin)` condition and output_contract applies the bump once (#380).
    return [
        _candidate(
            finding_id="iam-access-keys-stale",
            severity_str=worst,
            title=f"{len(rows)} IAM access keys not rotated in >180 days",
            description=(
                f"{len(rows)} active access keys have not been rotated in >180 days "
                f"(of those, {sum(1 for r in rows if r['age_days'] >= 365)} are >365d, "
                f"{sum(1 for r in rows if r['age_days'] >= 730)} are >2y). "
                f"{sum(1 for r in rows if r['has_admin'])} belong to admin-equivalent principals."
            ),
            resource_type="aws:iam:access-key",
            resource_ids=[f"{r['username']}#{r['key_index']}" for r in rows],
            region=None,
            evidence_query="credential_report filtered access_key_*_last_rotated > 180d",
            evidence_raw=rows,
            rec_summary=(
                "Rotate keys >180d on a schedule (90d for admin principals). Where possible, move "
                "workloads to IAM roles with temporary credentials, and people who use keys from the "
                "CLI to IAM Identity Center."
            ),
            rec_warning=(
                "Anything still using an old key stops working once that key is deactivated or "
                "deleted, and a deleted key cannot be restored. Switch everything to the new key "
                "first, then deactivate the old one before deleting it."
            ),
            confidence="high",
            action_type="manual_review",
            tags=["iam", "access-keys", "rotation", "credential-hygiene"],
            metadata={"compliance_signal": any(r["has_admin"] for r in rows)},
        )
    ]


def scan_unused_access_keys(ctx: IamContext, threshold_days: int = 90) -> list[Finding]:
    _require(ctx, "credential_report")
    rows: list[dict] = []
    for row in ctx.credential_rows:
        if row.get("user") == "<root_account>":
            continue
        for n in (1, 2):
            active = row.get(f"access_key_{n}_active") == "true"
            if not active:
                continue
            rotated = _parse_iso(row.get(f"access_key_{n}_last_rotated"))
            last_used = _parse_iso(row.get(f"access_key_{n}_last_used_date"))
            age_days = _days_ago(rotated) or 0
            unused_days = _days_ago(last_used)
            never_used = last_used is None and age_days >= threshold_days
            stale_use = unused_days is not None and unused_days >= threshold_days
            if not (never_used or stale_use):
                continue
            rows.append(
                {
                    "username": row.get("user"),
                    "key_index": n,
                    "last_rotated": row.get(f"access_key_{n}_last_rotated"),
                    "last_used": row.get(f"access_key_{n}_last_used_date") or "never",
                    "age_days": age_days,
                    "unused_days": unused_days,
                    "never_used": never_used,
                }
            )
    if not rows:
        return []
    severity: Severity = "medium" if len(rows) > 2 or any(r["never_used"] for r in rows) else "low"
    return [
        _candidate(
            finding_id="iam-access-keys-unused",
            severity_str=severity,
            title=f"{len(rows)} active IAM access keys unused for >{threshold_days} days",
            description=(
                f"{len(rows)} access keys are active but have not been used in >{threshold_days} days "
                f"({sum(1 for r in rows if r['never_used'])} have never been used at all). "
                "Active-but-idle keys widen the credential exposure surface for no operational benefit."
            ),
            resource_type="aws:iam:access-key",
            resource_ids=[f"{r['username']}#{r['key_index']}" for r in rows],
            region=None,
            evidence_query=f"credential_report filtered access_key_*_active=true and (last_used is None or last_used > {threshold_days}d)",
            evidence_raw=rows,
            rec_summary="Deactivate the keys (update-access-key --status Inactive); confirm no impact for one rotation cycle, then delete.",
            confidence="high",
            tags=["iam", "access-keys", "unused", "credential-hygiene"],
        )
    ]


def scan_password_age(ctx: IamContext, threshold_days: int = 365) -> list[Finding]:
    _require(ctx, "credential_report")
    rows: list[dict] = []
    for row in ctx.credential_rows:
        if row.get("user") == "<root_account>":
            continue
        if row.get("password_enabled") != "true":
            continue
        changed = _parse_iso(row.get("password_last_changed"))
        age = _days_ago(changed)
        if age is None or age < threshold_days:
            continue
        rows.append(
            {
                "username": row.get("user"),
                "password_last_changed": row.get("password_last_changed"),
                "age_days": age,
            }
        )
    if not rows:
        return []
    return [
        _candidate(
            finding_id="iam-passwords-old",
            severity_str="low",
            title=f"{len(rows)} IAM users with passwords older than {threshold_days} days",
            description=(
                f"{len(rows)} active console users have not changed their password in >{threshold_days} days. "
                "NIST SP 800-63B says not to require periodic password changes, only a change when there is "
                "evidence of compromise, but organizational policy may still mandate it; flagged for review."
            ),
            resource_type="aws:iam:user",
            resource_ids=[r["username"] for r in rows],
            region=None,
            evidence_query=f"credential_report filtered password_last_changed > {threshold_days}d",
            evidence_raw=rows,
            rec_summary="If your org requires periodic rotation, prompt these users; otherwise document the exception in your IAM policy.",
            confidence="medium",
            action_type="informational",
            tags=["iam", "users", "password-age", "policy-dependent"],
        )
    ]


# ============ Tier 1: Trust + privilege anomalies ============


def scan_cross_account_trust_no_extid(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details")
    # None whenever the org id is unknown or unreadable (no organization, or a denied
    # DescribeOrganization already leaves ctx.organization None). See
    # _trust_doc_external_principals_without_extid for why that must never accept
    # aws:PrincipalOrgID.
    own_org_id = (ctx.organization or {}).get("Id")
    # Unknown on the same terms, and then the management account is reported like any other. So is
    # one that only pays the bill (consolidated billing): it governs nothing here.
    org = ctx.organization or {}
    management_id = org.get("MasterAccountId") if org.get("FeatureSet") == "ALL" else None
    hits: list[dict] = []
    management: list[dict] = []
    for r in ctx.roles:
        externals = _trust_doc_external_principals_without_extid(
            r.get("AssumeRolePolicyDocument") or {}, own_org_id
        )
        externals = [
            e
            for e in externals
            if not e.endswith(f"::{ctx.account_id}:root") and ctx.account_id not in e
        ]
        if not externals:
            continue
        has_admin = _principal_has_admin(
            r.get("AttachedManagedPolicies", []),
            r.get("RolePolicyList", []),
        )
        last_used = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
        for rows, principals in (
            (hits, [e for e in externals if e.split(":")[4] != management_id]),
            (management, [e for e in externals if e.split(":")[4] == management_id]),
        ):
            if principals:
                rows.append(
                    {
                        "role_name": r.get("RoleName"),
                        "external_principals": principals,
                        "has_admin": has_admin,
                        "last_used": last_used.isoformat() if last_used else None,
                    }
                )
    findings = _management_account_trust(management)
    if not hits:
        return findings
    sev: Severity = "critical" if any(h["has_admin"] for h in hits) else "high"
    return [
        _candidate(
            finding_id="iam-roles-cross-account-no-externalid",
            severity_str=sev,
            title=(
                "1 IAM role trusts an external account without ExternalId"
                if len(hits) == 1
                else f"{len(hits)} IAM roles trust external accounts without ExternalId"
            ),
            description=(
                f"{'1 role allows' if len(hits) == 1 else f'{len(hits)} roles allow'} "
                "sts:AssumeRole from another AWS account without an "
                "effective constraint: an sts:ExternalId condition, or an aws:PrincipalOrgID "
                "condition whose value matches this account's own AWS Organization. "
                "aws:SourceArn and aws:SourceAccount do NOT count here: AWS populates both "
                "only when an AWS service principal makes the call, never for another "
                "account's user or role, so a condition on either is silently ineffective. "
                "When the trusted account is a third party that also serves other customers, "
                "an ExternalId is what stops one of those customers from getting the third "
                "party to assume your role for them (the confused deputy problem). It is not "
                "a secret, so it does not protect against the trusted account itself being "
                "compromised. "
                f"{sum(1 for h in hits if h['has_admin'])} of these have administrator-equivalent permissions."
            ),
            resource_type="aws:iam:role",
            resource_ids=[h["role_name"] for h in hits],
            region=None,
            evidence_query="get_account_authorization_details Role.AssumeRolePolicyDocument scan",
            evidence_raw=hits,
            rec_summary=(
                "For a third party that serves other customers (Snowflake, Datadog, SecureFrame, etc.), "
                "add an sts:ExternalId condition with the value it gives you, coordinating with it before "
                "changing. For an account inside your OWN AWS Organization, add an "
                "aws:PrincipalOrgID condition set to your organization's id instead of listing every "
                "account individually; a value naming a different organization does not satisfy this "
                "check. Do not add aws:SourceArn or aws:SourceAccount to these trusts: they are present "
                "only when an AWS service principal makes the request, never for another account's user "
                "or role."
            ),
            rec_warning=(
                "A caller that does not meet the new condition can no longer assume the role once it "
                "is saved, although sessions already open last until they expire, so agree the "
                "external ID with the third party first."
            ),
            confidence="high",
            tags=["iam", "roles", "trust", "cross-account", "compliance", "confused-deputy"],
            metadata={"compliance_signal": True},
        ),
        *findings,
    ]


def _management_account_trust(rows: list[dict]) -> list[Finding]:
    """The roles that trust the organization's own management account, as information.

    AWS creates one of these, OrganizationAccountAccessRole, in every account an organization
    creates. The management account already governs this one, so there is no confused deputy and
    nothing for an ExternalId to stop. The ceiling holds it at info: the review's own rubric reads
    "trusts another account, no ExternalId, administrator" as critical.
    """
    if not rows:
        return []
    one = len(rows) == 1
    return [
        _candidate(
            finding_id="iam-roles-trust-management-account",
            severity_str="info",
            title=(
                f"{len(rows)} IAM {'role trusts' if one else 'roles trust'} "
                "your organization's management account"
            ),
            description=(
                f"{'This role lets' if one else 'These roles let'} the management account of your "
                "AWS Organization into this account. AWS creates one, usually named "
                "OrganizationAccountAccessRole, in each account an organization creates. The "
                "management account is not an outsider, so an ExternalId adds nothing here. "
                "Whoever can use the role from the management account has its permissions in this "
                "account."
            ),
            resource_type="aws:iam:role",
            resource_ids=[r["role_name"] for r in rows],
            region=None,
            evidence_query="get_account_authorization_details Role.AssumeRolePolicyDocument scan",
            evidence_raw=rows,
            rec_summary=(
                "No change needed in this account. In the management account, limit who can assume "
                "this role."
            ),
            confidence="high",
            action_type="informational",
            tags=["iam", "roles", "trust", "organizations", "info"],
            metadata={"severity_ceiling": "info"},
        )
    ]


_INLINE_REMOVAL_WARNING = (
    "Removing the inline policy cuts off anything the replacement does not allow. Testing with both "
    "attached hides those gaps, so check the replacement on its own first."
)


def scan_wildcard_admin_attachments(ctx: IamContext) -> list[Finding]:
    """Find inline policies on roles/users that grant Action:* Resource:* without conditions."""
    _require(ctx, "authorization_details")
    user_inlines: list[dict] = []
    role_inlines: list[dict] = []
    for u in ctx.users:
        for p in u.get("UserPolicyList", []) or []:
            if _doc_has_full_admin(p.get("PolicyDocument") or {}):
                user_inlines.append(
                    {
                        "username": u.get("UserName"),
                        "policy_name": p.get("PolicyName"),
                    }
                )
    for r in ctx.roles:
        if _is_service_linked(r):
            continue
        for p in r.get("RolePolicyList", []) or []:
            if _doc_has_full_admin(p.get("PolicyDocument") or {}):
                role_inlines.append(
                    {
                        "role_name": r.get("RoleName"),
                        "policy_name": p.get("PolicyName"),
                    }
                )
    group_inlines: list[dict] = []
    for g in ctx.groups:
        for p in g.get("GroupPolicyList", []) or []:
            if _doc_has_full_admin(p.get("PolicyDocument") or {}):
                # A group inline policy grants full admin to every member of the group, and
                # GroupPolicyList was never inspected, so an "Administrators" group carrying
                # one rather than the AWS-managed policy was invisible to this check.
                group_inlines.append(
                    {"group_name": g.get("GroupName"), "policy_name": p.get("PolicyName")}
                )
    if not user_inlines and not role_inlines and not group_inlines:
        return []
    sev: Severity = "critical" if user_inlines else "high"
    ids = (
        [f"user:{x['username']}#{x['policy_name']}" for x in user_inlines]
        + [f"role:{x['role_name']}#{x['policy_name']}" for x in role_inlines]
        + [f"group:{x['group_name']}#{x['policy_name']}" for x in group_inlines]
    )
    return [
        _candidate(
            finding_id="iam-inline-wildcard-admin",
            severity_str=sev,
            title=(
                f"{len(user_inlines) + len(role_inlines) + len(group_inlines)} principals with "
                "inline `*:*` admin policies"
            ),
            description=(
                f"{len(user_inlines)} IAM user(s), {len(role_inlines)} role(s) and "
                f"{len(group_inlines)} group(s) carry inline policies granting Action:* on "
                "Resource:* with no condition. A group policy grants that to every member. "
                "Inline admin policies are an audit smell: the standard AWS managed "
                "`AdministratorAccess` policy is preferred for genuine admins, and most "
                "callers should have a least-privilege scope."
            ),
            resource_type="aws:iam:principal",
            resource_ids=ids,
            region=None,
            evidence_query="authz_details scan inline policy docs for Effect=Allow Action:* Resource:*",
            evidence_raw={
                "user_inlines": user_inlines,
                "role_inlines": role_inlines,
                "group_inlines": group_inlines,
            },
            rec_summary="Replace each inline admin policy with the AWS managed `AdministratorAccess` (if truly admin) or a scoped least-privilege policy. Inline `*:*` makes audit and rotation harder.",
            rec_warning=_INLINE_REMOVAL_WARNING,
            confidence="high",
            tags=["iam", "wildcard", "admin", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


def scan_passrole_wildcard(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details")
    hits: list[dict] = []

    def _check_doc(owner_kind: str, owner_name: str, policy_name: str, doc: dict) -> None:
        if _doc_has_action_on_wildcard(doc, "iam:PassRole"):
            hits.append({"owner_kind": owner_kind, "owner": owner_name, "policy": policy_name})

    # managed policies (only check default version doc)
    for mp in ctx.managed_policies:
        if mp.get("Arn", "").startswith("arn:aws:iam::aws:"):
            continue
        for v in mp.get("PolicyVersionList", []) or []:
            if v.get("IsDefaultVersion"):
                _check_doc(
                    "managed_policy", mp.get("PolicyName", ""), "default", v.get("Document") or {}
                )
                break

    for u in ctx.users:
        for p in u.get("UserPolicyList", []) or []:
            _check_doc(
                "user_inline",
                u.get("UserName", ""),
                p.get("PolicyName", ""),
                p.get("PolicyDocument") or {},
            )
    for r in ctx.roles:
        if _is_service_linked(r):
            continue
        for p in r.get("RolePolicyList", []) or []:
            _check_doc(
                "role_inline",
                r.get("RoleName", ""),
                p.get("PolicyName", ""),
                p.get("PolicyDocument") or {},
            )

    if not hits:
        return []
    return [
        _candidate(
            finding_id="iam-passrole-wildcard",
            severity_str="high",
            title=f"{len(hits)} policies grant `iam:PassRole` on Resource:*",
            description=(
                f"{len(hits)} policies (managed or inline) grant `iam:PassRole` with Resource:*. This is a privilege-"
                "escalation hazard: any caller of the policy can pass any role to any service that consumes it (Lambda, "
                "EC2, ECS, CodeBuild, etc.), effectively assuming roles they shouldn't be able to."
            ),
            resource_type="aws:iam:policy",
            resource_ids=[f"{h['owner_kind']}:{h['owner']}#{h['policy']}" for h in hits],
            region=None,
            evidence_query="policy doc scan for Action contains iam:PassRole and Resource=*",
            evidence_raw=hits,
            rec_summary="Constrain Resource to specific role ARNs (or a path-prefix pattern) and add an iam:PassedToService condition where possible.",
            rec_warning=(
                "Anything that passes a role the narrower policy leaves out stops working, so test "
                "each workflow that passes one."
            ),
            tags=["iam", "passrole", "privilege-escalation"],
            metadata={"compliance_signal": True},
        )
    ]


# ============ Tier 2: Roles & policies hygiene ============


def scan_unattached_managed_policies(
    ctx: IamContext, age_threshold_days: int = 30
) -> list[Finding]:
    _require(ctx, "authorization_details")
    cutoff = _now() - timedelta(days=age_threshold_days)
    unattached: list[dict] = []
    for mp in ctx.managed_policies:
        if mp.get("Arn", "").startswith("arn:aws:iam::aws:"):
            continue
        # AttachmentCount alone is not "unused". A policy used only as a permissions boundary
        # has AttachmentCount 0 and is very much in active use, and removing it out from under
        # the principals that reference it is a real operational change this finding gave no
        # warning about. PermissionsBoundaryUsageCount is already in the same
        # GetAccountAuthorizationDetails response this scanner consumes.
        if mp.get("AttachmentCount", 0) != 0 or mp.get("PermissionsBoundaryUsageCount", 0) != 0:
            continue
        created = mp.get("CreateDate")
        if isinstance(created, datetime):
            if created.tzinfo is None:
                created = created.replace(tzinfo=UTC)
            if created > cutoff:
                continue
        unattached.append(
            {
                "policy_name": mp.get("PolicyName"),
                "create_date": created.isoformat() if isinstance(created, datetime) else None,
                "update_date": mp.get("UpdateDate").isoformat()
                if isinstance(mp.get("UpdateDate"), datetime)
                else None,
            }
        )
    if not unattached:
        return []
    sev: Severity = "medium" if len(unattached) > 50 else "low"
    return [
        _candidate(
            finding_id="iam-policies-unattached",
            severity_str=sev,
            title=f"{len(unattached)} customer-managed IAM policies unattached",
            description=(
                f"{len(unattached)} customer-managed policies have AttachmentCount=0 and were created more than "
                f"{age_threshold_days} days ago. Unused policies are a hygiene problem: they clutter audits and "
                "occasionally hold sensitive permissions that a future operator might re-attach by mistake."
            ),
            resource_type="aws:iam:policy",
            resource_ids=[u["policy_name"] for u in unattached],
            region=None,
            evidence_query=(
                "get_account_authorization_details Policies filtered AttachmentCount=0 and "
                "PermissionsBoundaryUsageCount=0"
            ),
            evidence_raw=unattached[:50],
            rec_summary=(
                "Audit the list, then delete each policy once no IaC reference survives and it is not "
                "in use as a permissions boundary; delete-policy fails until the policy's non-default "
                "versions are removed with delete-policy-version."
            ),
            confidence="medium",
            action_type="manual_review",
            tags=["iam", "policies", "hygiene", "cleanup"],
        )
    ]


def _classify_role(role: dict) -> str:
    name = role.get("RoleName", "")
    if _is_service_linked(role):
        return "service-linked"
    if AMPLIFY_ROLE_PATTERN.match(name):
        return "amplify"
    if CDK_ROLE_PATTERN.match(name):
        return "cdk"
    if TERRAFORM_ROLE_PATTERN.match(name):
        return "terraform-temporary"
    return "human-managed"


def _own_unused_roles_finding(members: list[dict], threshold_days: int) -> Finding:
    return _candidate(
        finding_id="iam-roles-stale-opsybots",
        severity_str="info",
        title=(f"{len(members)} of OpsyBots' own roles unused for >{threshold_days} days"),
        description=(
            "OpsyBots created these roles. It uses some of them only when it is installed, updated "
            "or uninstalled, so months without use are normal."
        ),
        resource_type="aws:iam:role",
        resource_ids=[m["role_name"] for m in members],
        region=None,
        evidence_query=(
            "get_account_authorization_details Role.RoleLastUsed.LastUsedDate older than "
            f"{threshold_days}d, OpsyBots' own roles"
        ),
        evidence_raw=members[:50],
        rec_summary=(
            "Keep these roles. OpsyBots needs them for its next update, and uninstalling it "
            "removes them."
        ),
        action_type="informational",
        tags=["iam", "roles", "opsybots", "info"],
        metadata={"severity_ceiling": "info"},
    )


def scan_unused_roles(
    ctx: IamContext, threshold_days: int = 180, own: OwnResources = OwnResources()
) -> list[Finding]:
    _require(ctx, "authorization_details")
    findings: list[Finding] = []
    clusters: dict[str, list[dict]] = defaultdict(list)
    for r in ctx.roles:
        last_used_dt = (r.get("RoleLastUsed") or {}).get("LastUsedDate")
        days = _days_ago(last_used_dt)
        if days is None:
            # Never invoked. Age it from CreateDate rather than treating it as unused forever:
            # the skip guard below never fired for None, so the role was titled "unused for
            # >180 days" whatever its age, and severity_for_stale_role reads None as 10,000
            # days, so a role created yesterday with admin-equivalent permissions drafted high
            # on day one. Accounts that provision roles through CI or IaC hit this constantly.
            days = _days_ago(r.get("CreateDate"))
        if days is not None and days < threshold_days:
            continue
        if _is_service_linked(r):
            continue
        klass = "opsybots" if own.named(r.get("RoleName")) else _classify_role(r)
        has_admin = _principal_has_admin(
            r.get("AttachedManagedPolicies", []),
            r.get("RolePolicyList", []),
        )
        entry = {
            "role_name": r.get("RoleName"),
            "create_date": r.get("CreateDate").isoformat()
            if isinstance(r.get("CreateDate"), datetime)
            else None,
            "last_used": last_used_dt.isoformat() if isinstance(last_used_dt, datetime) else None,
            "days_unused": days,
            "has_admin": has_admin,
        }
        clusters[klass].append(entry)

    for klass, members in clusters.items():
        if not members:
            continue
        if klass == "opsybots":
            findings.append(_own_unused_roles_finding(members, threshold_days))
            continue
        if klass in {"amplify", "cdk", "terraform-temporary"}:
            sev: Severity = "low"
            tags = ["iam", "roles", "iac-managed", klass, "cluster"]
            rec = f"These roles are managed by {klass}; cleanup happens automatically when their owning stack is destroyed. Verify each cluster's owning app/stack still exists; otherwise prune."
        else:
            worst = "info"
            for m in members:
                sev_m = severity_for_stale_role(m["days_unused"])
                if ["info", "low", "medium", "high", "critical"].index(sev_m) > [
                    "info",
                    "low",
                    "medium",
                    "high",
                    "critical",
                ].index(worst):
                    worst = sev_m
            sev = worst  # type: ignore[assignment]
            tags = ["iam", "roles", "stale", "human-managed"]
            rec = (
                "Verify each role is genuinely retired; for confirmed unused, delete-role after "
                "detaching managed policies, deleting inline policies and removing it from any "
                "instance profile."
            )
        admin_count = sum(1 for m in members if m["has_admin"])
        title_qual = f"{klass} role(s)"
        findings.append(
            _candidate(
                finding_id=f"iam-roles-stale-{klass}",
                severity_str=sev,
                title=f"{len(members)} {title_qual} unused for >{threshold_days} days",
                description=(
                    f"{len(members)} {title_qual} have not been used in over {threshold_days} days "
                    f"({admin_count} have admin-equivalent permissions). "
                    + (
                        "This cluster is auto-managed by IaC; cleanup typically follows stack destruction. "
                        if klass in {"amplify", "cdk", "terraform-temporary"}
                        else "Stale human-managed roles widen the privilege surface and complicate audits."
                    )
                ),
                resource_type="aws:iam:role",
                resource_ids=[m["role_name"] for m in members],
                region=None,
                evidence_query=f"get_account_authorization_details Role.RoleLastUsed.LastUsedDate older than {threshold_days}d",
                evidence_raw=members[:50],
                rec_summary=rec,
                confidence="medium",
                tags=tags,
                # BASE severity only: admin-ness is compliance_signal, added once in
                # output_contract, so an admin-equivalent member lands this group on `high`.
                # severity_ceiling holds it there. The draft used to be `high` for an admin
                # member as well, counting admin-ness twice and landing on critical, and a review
                # can still read the group as `high` by itself. A dormant role still needs an
                # existing foothold with sts:AssumeRole to reach, so it is not the same class as
                # an already-exposed resource, and grading the whole group critical overstates
                # the non-admin members that make up most of it.
                metadata={"compliance_signal": admin_count > 0, "severity_ceiling": "high"}
                if klass == "human-managed"
                else None,
            )
        )
    return findings


def scan_user_inline_policies(ctx: IamContext) -> list[Finding]:
    """Inline policies on USERS (not roles) are an anti-pattern — unmanageable at scale."""
    _require(ctx, "authorization_details")
    offenders: list[dict] = []
    for u in ctx.users:
        inlines = u.get("UserPolicyList", []) or []
        if inlines:
            offenders.append(
                {
                    "username": u.get("UserName"),
                    "inline_policy_names": [p.get("PolicyName") for p in inlines],
                }
            )
    if not offenders:
        return []
    return [
        _candidate(
            finding_id="iam-users-inline-policies",
            severity_str="low",
            title=f"{len(offenders)} IAM users with inline policies attached",
            description=(
                f"{len(offenders)} users have inline policies. Inline policies are tied to the principal lifecycle and "
                "can't be reused or audited as a unit; AWS guidance is to use group memberships or managed policies "
                "for everything except one-off, principal-specific carve-outs."
            ),
            resource_type="aws:iam:user",
            resource_ids=[o["username"] for o in offenders],
            region=None,
            evidence_query="get_account_authorization_details User.UserPolicyList non-empty",
            evidence_raw=offenders,
            rec_summary="Convert each inline policy to a managed policy (or absorb into the user's group's policy), then delete the inline policy.",
            rec_warning=_INLINE_REMOVAL_WARNING,
            confidence="high",
            action_type="manual_review",
            tags=["iam", "users", "inline-policies", "hygiene"],
        )
    ]


def scan_service_users_with_passwords(ctx: IamContext) -> list[Finding]:
    """Service-style usernames with console passwords enabled = anti-pattern.

    Heuristic: name matches /-?(svc|service|app|bot|sys|notifications?|smtp|logger|export|sync)/ or
    has password_enabled=true AND no human-shaped credentials (no MFA, password never used).
    """
    _require(ctx, "credential_report")
    hits: list[dict] = []
    pattern = re.compile(
        r"(svc|service|app|bot|sys|notifications?|smtp|logger|export|sync|reporting)", re.IGNORECASE
    )
    for row in ctx.credential_rows:
        username = row.get("user", "")
        if username == "<root_account>":
            continue
        if row.get("password_enabled") != "true":
            continue
        looks_service = bool(pattern.search(username))
        password_never_used = row.get("password_last_used") in {"N/A", "no_information", None, ""}
        if looks_service or (password_never_used and row.get("mfa_active") != "true"):
            hits.append(
                {
                    "username": username,
                    "password_enabled": True,
                    "password_last_used": row.get("password_last_used"),
                    "mfa_active": row.get("mfa_active") == "true",
                    "matched_service_pattern": looks_service,
                }
            )
    if not hits:
        return []
    return [
        _candidate(
            finding_id="iam-service-users-with-passwords",
            severity_str="medium",
            title=f"{len(hits)} likely service IAM user(s) with console passwords enabled",
            description=(
                f"{len(hits)} IAM users appear to be service identities (matching name pattern, or with console enabled "
                "but never used) yet have console passwords enabled. Service identities should not have console access; "
                "remove the login profile to shrink the credential surface."
            ),
            resource_type="aws:iam:user",
            resource_ids=[h["username"] for h in hits],
            region=None,
            evidence_query="credential_report cross-referenced with naming heuristic",
            evidence_raw=hits,
            rec_summary="Verify each user is truly a service identity, then run delete-login-profile to remove console access. Keep the access keys (these are the actual credentials).",
            confidence="medium",
            tags=["iam", "users", "service-identity", "credential-hygiene"],
        )
    ]


# ============ Tier 2: ancillary state ============


def scan_orphan_virtual_mfa(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details", "virtual_mfa_devices")
    orphans: list[dict] = []
    for d in ctx.virtual_mfa_devices:
        user = d.get("User") or {}
        # The root account's device carries a User block with an :root ARN and NO UserName,
        # because root is not an IAM user. Skip it. Root MFA enabled is the desired state, and
        # the recommendation below would otherwise tell the operator to delete it.
        if str(user.get("Arn") or "").endswith(":root"):
            continue
        username = user.get("UserName")
        # An "orphan" device is unassigned (no User block) OR assigned to a user that no longer exists
        if not username:
            orphans.append({"serial": d.get("SerialNumber"), "assigned_user": None})
            continue
        if not any(u.get("UserName") == username for u in ctx.users):
            orphans.append(
                {"serial": d.get("SerialNumber"), "assigned_user": username, "user_missing": True}
            )
    if not orphans:
        return []
    return [
        _candidate(
            finding_id="iam-mfa-orphans",
            severity_str="low",
            title=f"{len(orphans)} orphan virtual MFA device(s)",
            description=(
                f"{len(orphans)} virtual MFA devices exist with no current user assignment (or assigned to a user that "
                "no longer exists). Orphan MFA serials are a hygiene problem: they don't grant access on their own but "
                "they clutter the device list and may resurface during an account audit."
            ),
            resource_type="aws:iam:mfa-device",
            resource_ids=[o["serial"] for o in orphans],
            region=None,
            evidence_query="iam.list_virtual_mfa_devices cross-referenced with current users",
            evidence_raw=orphans,
            rec_summary=(
                "Run delete-virtual-mfa-device on each unassigned serial. For a device still bound to a "
                "username, confirm with that user first, then run deactivate-mfa-device before deleting "
                "it, since AWS will not delete an assigned device."
            ),
            confidence="high",
            tags=["iam", "mfa", "hygiene", "orphans"],
        )
    ]


def scan_server_certificates(ctx: IamContext) -> list[Finding]:
    _require(ctx, "server_certificates")
    soon: list[dict] = []
    expired: list[dict] = []
    cutoff_30 = _now() + timedelta(days=30)
    for c in ctx.server_certificates:
        exp = c.get("Expiration")
        if not isinstance(exp, datetime):
            continue
        if exp.tzinfo is None:
            exp = exp.replace(tzinfo=UTC)
        if exp < _now():
            expired.append({"name": c.get("ServerCertificateName"), "expiration": exp.isoformat()})
        elif exp < cutoff_30:
            soon.append({"name": c.get("ServerCertificateName"), "expiration": exp.isoformat()})
    if not (soon or expired):
        return []
    sev: Severity = "high" if expired else "medium"
    rows = expired + soon
    return [
        _candidate(
            finding_id="iam-server-certs-expiring",
            severity_str=sev,
            title=f"{len(expired)} expired and {len(soon)} expiring IAM server certificates",
            description=(
                f"{len(expired)} IAM server certificates are past their expiration date and {len(soon)} expire within 30 days. "
                "IAM server certs are typically used by ELB classic load balancers and CloudFront distributions; "
                "expiration causes downstream TLS handshake failures."
            ),
            resource_type="aws:iam:server-certificate",
            resource_ids=[r["name"] for r in rows],
            region=None,
            evidence_query="iam.list_server_certificates filtered by Expiration",
            evidence_raw=rows,
            rec_summary="Migrate to ACM-managed certs where possible (CloudFront, ALB). For workloads that genuinely need IAM server certs, schedule rotation before each expiry.",
            confidence="high",
            tags=["iam", "server-certificates", "tls", "expiration"],
        )
    ]


def scan_password_policy(ctx: IamContext) -> list[Finding]:
    # A RECORDED failure means the read did not happen, so nothing can be said about the
    # policy. A genuine NoSuchEntity is not recorded and still falls through to the finding
    # below, which is the real signal this check exists for.
    _require(ctx, "password_policy")
    if ctx.password_policy is None:
        return [
            _candidate(
                finding_id="iam-password-policy-missing",
                # The same draft as a weak policy: the AWS default then applies, and a custom
                # policy can be weaker than that.
                severity_str="medium",
                title="Account has no IAM password policy configured",
                description=(
                    "No custom account password policy is set, so IAM user passwords only have to meet the AWS "
                    "default policy: at least 8 characters, using three of the four character types. The CIS "
                    "AWS Foundations Benchmark requires a minimum length of 14 and prevention of reuse of the "
                    "last 24 passwords."
                ),
                resource_type="aws:iam:account-password-policy",
                resource_ids=["account-password-policy"],
                region=None,
                evidence_query="iam.get_account_password_policy",
                evidence_raw={"PasswordPolicy": None},
                rec_summary="Apply a baseline policy (14+ chars, all character classes, reuse prevention of exactly 24) via update-account-password-policy.",
                tags=["iam", "password-policy", "compliance"],
                metadata={"compliance_signal": True},
            )
        ]
    pol = ctx.password_policy
    issues: list[str] = []
    if pol.get("MinimumPasswordLength", 0) < 14:
        issues.append(f"min length {pol.get('MinimumPasswordLength')} (<14)")
    if not pol.get("RequireSymbols"):
        issues.append("symbols not required")
    if not pol.get("RequireNumbers"):
        issues.append("numbers not required")
    if not pol.get("RequireUppercaseCharacters"):
        issues.append("uppercase not required")
    if not pol.get("RequireLowercaseCharacters"):
        issues.append("lowercase not required")
    if pol.get("PasswordReusePrevention") != 24:
        issues.append(
            f"reuse prevention {pol.get('PasswordReusePrevention')} (CIS requires exactly 24)"
        )
    if not issues:
        return []
    return [
        _candidate(
            finding_id="iam-password-policy-weak",
            severity_str="medium",
            title=f"IAM password policy has {len(issues)} weak setting(s)",
            description=(
                f"The account password policy is configured but does not meet a strong baseline: {', '.join(issues)}. "
                "Password rules complement MFA, and both should be in place."
            ),
            resource_type="aws:iam:account-password-policy",
            resource_ids=["account-password-policy"],
            region=None,
            evidence_query="iam.get_account_password_policy",
            evidence_raw={"issues": issues},
            rec_summary="Tighten the policy via update-account-password-policy: minimum length 14+, all character classes, reuse prevention of exactly 24.",
            tags=["iam", "password-policy", "compliance"],
            metadata={"compliance_signal": True},
        )
    ]


# ============ Tier 3: inventory / info ============


def scan_identity_providers(ctx: IamContext) -> list[Finding]:
    _require(ctx, "oidc_providers", "saml_providers")
    if not ctx.oidc_providers and not ctx.saml_providers:
        return []
    return [
        _candidate(
            finding_id="iam-identity-providers-inventory",
            severity_str="info",
            title=(
                f"{len(ctx.oidc_providers)} OIDC + {len(ctx.saml_providers)} SAML identity provider(s) configured"
            ),
            description=(
                f"Account has {len(ctx.oidc_providers)} OIDC and {len(ctx.saml_providers)} SAML providers registered. "
                "Each provider grants federated principals a path into the account; review periodically that each one "
                "is still in use (Cognito user pools, CI/CD OIDC, IAM Identity Center, third-party SAML)."
            ),
            resource_type="aws:iam:identity-provider",
            resource_ids=[p.get("Arn", "?") for p in ctx.oidc_providers + ctx.saml_providers],
            region=None,
            evidence_query="iam.list_open_id_connect_providers + iam.list_saml_providers",
            evidence_raw={
                "oidc": [p.get("Arn") for p in ctx.oidc_providers],
                "saml": [
                    {
                        "arn": p.get("Arn"),
                        "valid_until": p.get("ValidUntil").isoformat()
                        if isinstance(p.get("ValidUntil"), datetime)
                        else None,
                    }
                    for p in ctx.saml_providers
                ],
            },
            rec_summary="Confirm each IdP is still in use; deregister any orphans. For OIDC providers tied to retired Cognito user pools, delete via delete-open-id-connect-provider.",
            confidence="high",
            action_type="informational",
            tags=["iam", "identity-providers", "inventory"],
        )
    ]


def scan_groups_inventory(ctx: IamContext) -> list[Finding]:
    _require(ctx, "authorization_details")
    if not ctx.groups:
        return []
    members_by_group: dict[str, list[str]] = {g.get("GroupName"): [] for g in ctx.groups}
    for u in ctx.users:
        for g in u.get("GroupList", []) or []:
            members_by_group.setdefault(g, []).append(u.get("UserName"))
    rows = []
    admin_groups = []
    for g in ctx.groups:
        gname = g.get("GroupName")
        has_admin = _principal_has_admin(
            g.get("AttachedManagedPolicies", []),
            g.get("GroupPolicyList", []),
        )
        members = members_by_group.get(gname, [])
        rows.append(
            {
                "name": gname,
                "members": members,
                "member_count": len(members),
                "has_admin": has_admin,
            }
        )
        if has_admin:
            admin_groups.append(gname)
    return [
        _candidate(
            finding_id="iam-groups-inventory",
            severity_str="info",
            title=f"{len(ctx.groups)} IAM groups ({len(admin_groups)} with admin equivalence)",
            description=(
                f"{len(ctx.groups)} groups in scope; {len(admin_groups)} grant administrator-equivalent permissions. "
                "Group membership is the audit unit for permissions in this account."
            ),
            resource_type="aws:iam:group",
            resource_ids=[g.get("GroupName") for g in ctx.groups],
            region=None,
            evidence_query="get_account_authorization_details Groups + UserList.GroupList",
            evidence_raw={"groups": rows, "admin_groups": admin_groups},
            rec_summary="No action required. Use as the membership reference for the next access review.",
            confidence="high",
            action_type="informational",
            tags=["iam", "groups", "inventory"],
        )
    ]


def scan_organization_state(ctx: IamContext) -> list[Finding]:
    _require(ctx, "organization", "org_policies")
    if ctx.organization is None:
        return [
            _candidate(
                finding_id="iam-organization-not-enabled",
                severity_str="info",
                title="AWS Organizations not enabled",
                description=(
                    "This account is not part of an AWS Organization. SCPs cannot be applied; if multi-account growth "
                    "is on the roadmap, enabling Organizations early simplifies governance."
                ),
                resource_type="aws:organizations:organization",
                resource_ids=["organization"],
                region=None,
                evidence_query="organizations.describe_organization (no organization)",
                evidence_raw={},
                rec_summary="No action unless multi-account architecture is planned.",
                confidence="high",
                action_type="informational",
                tags=["organizations", "info"],
            )
        ]
    org = ctx.organization
    is_master = org.get("MasterAccountId") == ctx.account_id
    intro = (
        f"This account is {'the management' if is_master else 'a member'} account of organization "
        f"{org.get('Id')} (feature set: {org.get('FeatureSet')}). "
    )
    if ctx.org_policies_hidden:
        title = f"Member of AWS Organization {org.get('Id')}"
        policies = (
            "AWS does not let this account list the organization's service control policies, so "
            "this scan does not know whether any apply here."
        )
        advice = (
            "No action needed in this account. Review the organization's service control policies "
            "from its management account."
        )
    else:
        n = len(ctx.org_policies)
        noun = "policy" if n == 1 else "policies"
        title = f"AWS Organization {org.get('Id')}, {n} service control {noun}"
        policies = (
            f"{n} service control {noun} defined. SCPs are an optional last-line defense against "
            "insider error or compromised admin sessions."
        )
        advice = (
            "If you have a single account today but plan to grow, codify a baseline-deny SCP "
            "(e.g., deny disable of CloudTrail/Config) before onboarding additional accounts."
        )
    return [
        _candidate(
            finding_id="iam-organization-info",
            severity_str="info",
            title=title,
            description=intro + policies,
            resource_type="aws:organizations:organization",
            resource_ids=[org.get("Id")],
            region=None,
            evidence_query="organizations.describe_organization + list_policies(SERVICE_CONTROL_POLICY)",
            evidence_raw={
                "organization": {
                    # Allowlist only the fields used downstream; never emit
                    # MasterAccountEmail (PII) or MasterAccountArn.
                    k: org.get(k)
                    for k in ("Id", "FeatureSet", "MasterAccountId")
                },
                "scps": None
                if ctx.org_policies_hidden
                else [{"name": p.get("Name"), "id": p.get("Id")} for p in ctx.org_policies],
            },
            rec_summary=advice,
            confidence="high",
            action_type="informational",
            tags=["organizations", "scp", "info"],
        )
    ]


def scan_access_analyzer_findings(ctx: IamContext) -> list[Finding]:
    _require(ctx, "access_analyzer")
    if not ctx.access_analyzer_findings:
        return []
    actives = [
        f
        for f in ctx.access_analyzer_findings
        if f.get("status") == "ACTIVE" and f.get("resourceType") in IDENTITY_RESOURCE_TYPES
    ]
    if not actives:
        return []
    rows = [
        {
            "id": f.get("id"),
            "region": f.get("region"),
            "resource": f.get("resource"),
            "resourceType": f.get("resourceType"),
            "isPublic": f.get("isPublic"),
            "principal": f.get("principal"),
            "action": f.get("action"),
        }
        for f in actives
    ]
    public = [r for r in rows if r.get("isPublic")]
    sev: Severity = "high" if public else "medium"
    return [
        _candidate(
            finding_id="iam-access-analyzer-active",
            severity_str=sev,
            title=f"{len(actives)} active IAM Access Analyzer findings ({len(public)} publicly accessible)",
            description=(
                f"IAM Access Analyzer reports {len(actives)} active findings on identity "
                f"resources (IAM roles, KMS keys); {len(public)} allow public "
                "(internet-anonymous) access. Data-exposure resources (SNS, SQS, Secrets "
                "Manager, Lambda, ECR, EFS) are reported per-resource by the security-scanner."
                + (
                    " Access Analyzer could not be read in "
                    f"{', '.join(ctx.access_analyzer_failed_regions)}, so this is a lower bound."
                    if ctx.access_analyzer_failed_regions
                    else ""
                )
            ),
            resource_type="aws:access-analyzer:finding",
            resource_ids=[r["id"] for r in rows],
            region=None,
            evidence_query="accessanalyzer.list_findings (status=ACTIVE)",
            evidence_raw=rows[:50],
            rec_summary="Triage in the Access Analyzer console; for public findings, prioritize. Use Archive Rules for known-acceptable cross-account shares.",
            confidence="high",
            tags=["iam", "access-analyzer", "external-access"],
        )
    ]
