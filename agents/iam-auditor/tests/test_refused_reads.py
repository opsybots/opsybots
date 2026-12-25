# SPDX-License-Identifier: Apache-2.0
"""A refused AWS read must read "not verified", never "pass" (#903).

iam-auditor reads most of its data once, up front, in `build_context`, outside any planned scan,
so a refusal there cannot go to the per-scan record directly. It is stored on the `IamContext`
and each dependent scan replays it into its own record through `_require`.
"""

from __future__ import annotations

import pytest
from botocore.exceptions import ClientError

from iam_auditor import runner, scanners
from iam_auditor.scanners import IamContext, PrefetchUnavailable, build_context
from opsybots_agents.refusals import ScanRefused, capture_refusals
from opsybots_agents.scanning import PlannedScan, build_check_results, run_scan

from tests.test_prefetch_failfast import (
    FakeAccessAnalyzer,
    FakeIam,
    FakeOrganizations,
    FakeSession,
    _FakePaginator,
    _RaisingPaginator,
)

ACCT = "111111111111"


def _err(code: str, op: str) -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": f"{code} for {op}"}}, op)


class RefusingIam(FakeIam):
    """FakeIam where the named operations answer with `code` (AccessDenied by default)."""

    def __init__(self, refuse=(), code="AccessDenied", **kw):
        super().__init__(**kw)
        self._refuse = set(refuse)
        self._code = code

    def _maybe(self, op):
        if op in self._refuse:
            raise _err(self._code, op)

    def get_paginator(self, name):
        if name in self._refuse:
            return _RaisingPaginator(_err(self._code, name))
        return _FakePaginator()

    def generate_credential_report(self):
        self._maybe("generate_credential_report")
        return super().generate_credential_report()

    def get_credential_report(self):
        self._maybe("get_credential_report")
        return super().get_credential_report()

    def list_open_id_connect_providers(self):
        self._maybe("list_open_id_connect_providers")
        return super().list_open_id_connect_providers()

    def list_saml_providers(self):
        self._maybe("list_saml_providers")
        return super().list_saml_providers()

    def get_account_summary(self):
        self._maybe("get_account_summary")
        return super().get_account_summary()

    def get_account_password_policy(self):
        self._maybe("get_account_password_policy")
        return super().get_account_password_policy()


def _ctx(iam):
    return build_context(
        ACCT, iam=iam, organizations=FakeOrganizations(), access_analyzer=FakeAccessAnalyzer()
    )


# (refused operation, dependent scan, the IAM action the record must name)
PREFETCH_REFUSALS = [
    ("generate_credential_report", scanners.scan_stale_users, "iam:GenerateCredentialReport"),
    ("get_credential_report", scanners.scan_stale_users, "iam:GetCredentialReport"),
    ("list_virtual_mfa_devices", scanners.scan_orphan_virtual_mfa, "iam:ListVirtualMFADevices"),
    (
        "list_open_id_connect_providers",
        scanners.scan_identity_providers,
        "iam:ListOpenIDConnectProviders",
    ),
    ("list_saml_providers", scanners.scan_identity_providers, "iam:ListSAMLProviders"),
    ("list_server_certificates", scanners.scan_server_certificates, "iam:ListServerCertificates"),
    ("get_account_summary", scanners.scan_root_account, "iam:GetAccountSummary"),
    ("get_account_password_policy", scanners.scan_password_policy, "iam:GetAccountPasswordPolicy"),
]


@pytest.mark.parametrize("op, scan, action", PREFETCH_REFUSALS)
def test_a_refused_prefetch_read_is_replayed_into_the_dependent_scan(op, scan, action):
    ctx = _ctx(RefusingIam(refuse={op}))
    # a refusal is not a prefetch failure: it is stored with its action, with no message text
    assert ctx.prefetch_errors == {}
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scan(ctx)
    assert rec == {action: 1}


def test_a_refused_prefetch_makes_the_check_read_not_verified():
    ctx = _ctx(RefusingIam(refuse={"get_account_password_policy"}))
    result = run_scan(
        PlannedScan("password_policy", None, lambda: scanners.scan_password_policy(ctx))
    )
    assert result.error is None
    assert result.unread == {"iam:GetAccountPasswordPolicy": 1}
    (check,) = build_check_results([result], [], [])
    assert check.status == "error"
    assert check.error_kind == "AccessDenied"
    assert check.unread == {"iam:GetAccountPasswordPolicy": 1}


def test_every_scan_sharing_a_refused_source_replays_it():
    ctx = _ctx(RefusingIam(refuse={"get_credential_report"}))
    for scan in (scanners.scan_stale_users, scanners.scan_old_access_keys):
        with capture_refusals() as rec:
            with pytest.raises(ScanRefused):
                scan(ctx)
        assert rec == {"iam:GetCredentialReport": 1}


@pytest.mark.parametrize("op, scan, _action", PREFETCH_REFUSALS)
def test_throttling_in_a_prefetch_read_is_still_a_prefetch_failure(op, scan, _action):
    ctx = _ctx(RefusingIam(refuse={op}, code="ThrottlingException"))
    assert ctx.prefetch_errors
    with capture_refusals() as rec:
        with pytest.raises(PrefetchUnavailable):
            scan(ctx)
    assert rec == {}


def test_a_missing_password_policy_is_still_an_answer_not_a_refusal():
    ctx = _ctx(RefusingIam(refuse={"get_account_password_policy"}, code="NoSuchEntity"))
    with capture_refusals() as rec:
        findings = scanners.scan_password_policy(ctx)
    assert [f.finding_id for f in findings] == ["iam-password-policy-missing"]
    assert rec == {}


# ---- the account authorization details (users, groups, roles, managed policies) ----

AUTH_DETAIL_SCANS = [
    scanners.scan_stale_users,
    scanners.scan_deprovisioned_users,
    scanners.scan_old_access_keys,
    scanners.scan_cross_account_trust_no_extid,
    scanners.scan_wildcard_admin_attachments,
    scanners.scan_passrole_wildcard,
    scanners.scan_unattached_managed_policies,
    scanners.scan_unused_roles,
    scanners.scan_user_inline_policies,
    scanners.scan_orphan_virtual_mfa,
    scanners.scan_groups_inventory,
]


@pytest.mark.parametrize("scan", AUTH_DETAIL_SCANS, ids=lambda f: f.__name__)
def test_a_scan_reading_the_authorization_details_is_not_verified_when_they_were_refused(scan):
    ctx = _ctx(RefusingIam(refuse={"get_account_authorization_details"}))
    assert ctx.prefetch_errors == {}
    assert ctx.users == ctx.groups == ctx.roles == ctx.managed_policies == []
    result = run_scan(PlannedScan("c", None, lambda: scan(ctx)))
    assert result.error is None
    assert result.findings == []
    assert result.unread["iam:GetAccountAuthorizationDetails"] == 1
    (check,) = build_check_results([result], [], [])
    assert check.status == "error"
    assert check.error_kind == "AccessDenied"


def test_throttling_on_the_authorization_details_still_raises_out_of_build_context():
    with pytest.raises(ClientError):
        _ctx(RefusingIam(refuse={"get_account_authorization_details"}, code="ThrottlingException"))


# ---- Access Analyzer, read per region --------------------------------------


class _RefusedAnalyzer:
    def __init__(self, op="ListAnalyzers", code="AccessDeniedException"):
        self._op = op
        self._code = code

    def get_paginator(self, name):
        raise _err(self._code, self._op)


class _FindingsRefusedAnalyzer:
    def get_paginator(self, name):
        if name == "list_analyzers":
            return _FakePaginator(
                [
                    {
                        "analyzers": [
                            {
                                "arn": "arn:aws:access-analyzer:eu-west-1:1:analyzer/a",
                                "status": "ACTIVE",
                            }
                        ]
                    }
                ]
            )
        return _RaisingPaginator(_err("AccessDeniedException", "ListFindings"))


def _aa_ctx(by_region):
    return build_context(
        ACCT,
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer_by_region=by_region,
    )


def test_access_analyzer_refused_in_one_of_two_regions_is_not_a_pass():
    ctx = _aa_ctx({"us-east-1": FakeAccessAnalyzer(), "eu-west-1": _RefusedAnalyzer()})
    result = run_scan(
        PlannedScan("access_analyzer", None, lambda: scanners.scan_access_analyzer_findings(ctx))
    )
    assert result.error is None
    assert result.findings == []
    assert result.unread == {"access-analyzer:ListAnalyzers": 1}
    (check,) = build_check_results([result], [], [])
    assert check.status == "error"
    assert check.error_kind == "AccessDenied"


def test_access_analyzer_refused_in_every_region_counts_each_region():
    ctx = _aa_ctx({"us-east-1": _RefusedAnalyzer(), "eu-west-1": _RefusedAnalyzer()})
    assert ctx.prefetch_errors == {}
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scanners.scan_access_analyzer_findings(ctx)
    assert rec == {"access-analyzer:ListAnalyzers": 2}


def test_access_analyzer_findings_read_refused_names_list_findings():
    ctx = _aa_ctx({"eu-west-1": _FindingsRefusedAnalyzer()})
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scanners.scan_access_analyzer_findings(ctx)
    assert rec == {"access-analyzer:ListFindings": 1}


def test_access_analyzer_throttled_in_one_of_two_regions_is_an_error_not_a_pass():
    ctx = _aa_ctx(
        {
            "us-east-1": FakeAccessAnalyzer(),
            "eu-west-1": _RefusedAnalyzer(code="ThrottlingException"),
        }
    )
    assert "eu-west-1" in ctx.prefetch_errors["access_analyzer"]
    result = run_scan(
        PlannedScan("access_analyzer", None, lambda: scanners.scan_access_analyzer_findings(ctx))
    )
    assert result.error is not None
    (check,) = build_check_results([result], [], [])
    assert check.status == "error"


def test_access_analyzer_throttled_in_every_region_is_a_prefetch_failure():
    throttled = _RefusedAnalyzer(code="ThrottlingException")
    ctx = _aa_ctx({"us-east-1": throttled, "eu-west-1": throttled})
    with capture_refusals() as rec:
        with pytest.raises(PrefetchUnavailable):
            scanners.scan_access_analyzer_findings(ctx)
    assert rec == {}


# ---- Organizations ----------------------------------------------------------


class _RefusedDescribeOrganizations:
    def __init__(self, code="AccessDeniedException"):
        self._code = code

    def describe_organization(self):
        raise _err(self._code, "DescribeOrganization")

    def get_paginator(self, name):
        return _FakePaginator()


class _ListPoliciesRefused:
    def __init__(self, master_account_id, code="AccessDeniedException"):
        self._master = master_account_id
        self._code = code

    def describe_organization(self):
        return {
            "Organization": {"Id": "o-abc123", "FeatureSet": "ALL", "MasterAccountId": self._master}
        }

    def get_paginator(self, name):
        return _RaisingPaginator(_err(self._code, "ListPolicies"))


class _ListPoliciesEmpty(_ListPoliciesRefused):
    def get_paginator(self, name):
        return _FakePaginator()


def _org_ctx(orgs):
    return build_context(
        ACCT, iam=FakeIam(), organizations=orgs, access_analyzer=FakeAccessAnalyzer()
    )


def test_a_refused_describe_organization_is_a_refusal_not_standalone():
    ctx = _org_ctx(_RefusedDescribeOrganizations())
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scanners.scan_organization_state(ctx)
    assert rec == {"organizations:DescribeOrganization": 1}


def test_a_refused_list_policies_on_the_management_account_is_a_refusal():
    ctx = _org_ctx(_ListPoliciesRefused(master_account_id=ACCT))
    with capture_refusals() as rec:
        with pytest.raises(ScanRefused):
            scanners.scan_organization_state(ctx)
    assert rec == {"organizations:ListPolicies": 1}


def test_a_refused_list_policies_on_a_member_account_stays_an_answer():
    ctx = _org_ctx(_ListPoliciesRefused(master_account_id="222233334444"))
    with capture_refusals() as rec:
        findings = scanners.scan_organization_state(ctx)
    assert [f.finding_id for f in findings] == ["iam-organization-info"]
    assert rec == {}


def test_a_member_account_is_told_its_policies_cannot_be_read_never_that_there_are_none():
    """AWS lets only the management account or a delegated administrator list them, so a zero
    here was a number the scan never read."""
    ctx = _org_ctx(_ListPoliciesRefused(master_account_id="222233334444"))
    found = scanners.scan_organization_state(ctx)[0]
    assert found.title == "Member of AWS Organization o-abc123"
    assert "0 service control" not in found.description
    assert "AWS does not let this account list the organization's service control policies" in (
        found.description
    )
    assert found.evidence.raw["scps"] is None
    assert "onboarding additional accounts" not in found.recommendation.summary


def test_a_management_account_with_no_policies_is_told_so():
    ctx = _org_ctx(_ListPoliciesEmpty(master_account_id=ACCT))
    found = scanners.scan_organization_state(ctx)[0]
    assert found.title == "AWS Organization o-abc123, 0 service control policies"
    assert found.evidence.raw["scps"] == []


def test_throttled_organizations_reads_are_prefetch_failures():
    for orgs in (
        _RefusedDescribeOrganizations(code="ThrottlingException"),
        _ListPoliciesRefused(master_account_id=ACCT, code="ThrottlingException"),
    ):
        ctx = _org_ctx(orgs)
        with capture_refusals() as rec:
            with pytest.raises(PrefetchUnavailable):
                scanners.scan_organization_state(ctx)
        assert rec == {}


# ---- _has_other_active_credentials (the zombie-user check) ------------------


class _CredsIam:
    """ssh/service errors are {username: code}; a user absent from the map reads clean."""

    def __init__(self, ssh_errors=None, service_errors=None):
        self._ssh = ssh_errors or {}
        self._svc = service_errors or {}

    def get_paginator(self, name):
        assert name == "list_ssh_public_keys"
        outer = self

        class _P:
            def paginate(self, UserName):
                if UserName in outer._ssh:
                    return _RaisingPaginator(
                        _err(outer._ssh[UserName], "ListSSHPublicKeys")
                    ).paginate()
                return iter([{"SSHPublicKeys": []}])

        return _P()

    def list_service_specific_credentials(self, UserName):
        if UserName in self._svc:
            raise _err(self._svc[UserName], "ListServiceSpecificCredentials")
        return {"ServiceSpecificCredentials": []}


def _zombie_ctx(users, iam):
    ctx = IamContext(account_id=ACCT)
    base = {
        "password_enabled": "false",
        "access_key_1_active": "false",
        "access_key_2_active": "false",
        "cert_1_active": "false",
        "cert_2_active": "false",
        "mfa_active": "false",
        "password_last_used": "N/A",
    }
    ctx.credential_rows = [{"user": u, **base} for u in users]
    ctx.users = [{"UserName": u, "GroupList": [], "AttachedManagedPolicies": []} for u in users]
    ctx.iam_client = iam
    return ctx


def test_every_ssh_key_read_refused_reports_no_zombie_and_records_each():
    ctx = _zombie_ctx(["a", "b"], _CredsIam(ssh_errors={"a": "AccessDenied", "b": "AccessDenied"}))
    with capture_refusals() as rec:
        assert scanners.scan_deprovisioned_users(ctx) == []
    assert rec == {"iam:ListSSHPublicKeys": 2}


def test_every_service_credential_read_refused_reports_no_zombie_and_records_each():
    ctx = _zombie_ctx(
        ["a", "b"], _CredsIam(service_errors={"a": "AccessDenied", "b": "AccessDenied"})
    )
    with capture_refusals() as rec:
        assert scanners.scan_deprovisioned_users(ctx) == []
    assert rec == {"iam:ListServiceSpecificCredentials": 2}


def test_one_refused_user_among_many_leaves_the_others_verdict_unchanged():
    ctx = _zombie_ctx(["a", "b"], _CredsIam(ssh_errors={"a": "AccessDenied"}))
    with capture_refusals() as rec:
        findings = scanners.scan_deprovisioned_users(ctx)
    assert [f.finding_id for f in findings] == ["iam-users-deprovisioned-zombie"]
    assert findings[0].resource.ids == ["b"]
    assert rec == {"iam:ListSSHPublicKeys": 1}


@pytest.mark.parametrize("which", ["ssh_errors", "service_errors"])
def test_throttling_on_an_extra_credential_read_propagates(which):
    ctx = _zombie_ctx(["a"], _CredsIam(**{which: {"a": "ThrottlingException"}}))
    with capture_refusals():
        with pytest.raises(ClientError):
            scanners.scan_deprovisioned_users(ctx)


def test_a_user_deleted_mid_scan_is_an_answer_not_a_refusal():
    ctx = _zombie_ctx(["a", "b"], _CredsIam(ssh_errors={"a": "NoSuchEntity"}))
    with capture_refusals() as rec:
        findings = scanners.scan_deprovisioned_users(ctx)
    assert findings[0].resource.ids == ["a", "b"]
    assert rec == {}


# ---- the whole run ----------------------------------------------------------


def test_a_run_where_every_prefetch_is_refused_completes_partial_without_a_crash():
    """build_context runs outside run_scan, so recording there would raise NoScanRunning."""
    refuse_all = {
        "get_account_authorization_details",
        "generate_credential_report",
        "list_virtual_mfa_devices",
        "list_open_id_connect_providers",
        "list_saml_providers",
        "list_server_certificates",
        "get_account_summary",
        "get_account_password_policy",
    }

    session = FakeSession(
        iam=RefusingIam(refuse=refuse_all),
        organizations=_RefusedDescribeOrganizations(),
        access_analyzer=_RefusedAnalyzer(),
    )
    run, results = runner.run_account(ACCT, use_llm=False, findings_bucket=None, session=session)

    assert run.run_status == "partial"
    assert not any(r.error and "NoScanRunning" in r.error for r in results)
    checks = {c.name: c for c in run.checks}
    for name in (
        "root_account",
        "users_stale",
        "mfa_orphans",
        "server_certs",
        "password_policy",
        "identity_providers",
        "organization",
        "access_analyzer",
    ):
        assert checks[name].status == "error", name
        assert checks[name].error_kind == "AccessDenied", name
        assert checks[name].unread, name
    for name in (
        "users_stale",
        "users_deprovisioned_zombie",
        "access_keys_stale",
        "cross_account_trust_no_extid",
        "inline_wildcard_admin",
        "passrole_wildcard",
        "policies_unattached",
        "roles_unused",
        "users_inline_policies",
        "mfa_orphans",
        "groups_inventory",
    ):
        assert checks[name].status == "error", name
        assert checks[name].unread["iam:GetAccountAuthorizationDetails"] == 1, name
    assert checks["password_policy"].unread == {"iam:GetAccountPasswordPolicy": 1}
    assert checks["organization"].unread == {"organizations:DescribeOrganization": 1}
    assert "iam:GenerateCredentialReport" in checks["root_account"].unread
    assert run.run_error and "iam:GetAccountPasswordPolicy" in run.run_error
