# SPDX-License-Identifier: Apache-2.0
"""A security auditor must never read as clean when it simply could not fetch the data.

These tests pin issue #175: when the credential-report prefetch (or a sibling prefetch)
fails, the dependent scanners must fail loudly (per-scanner error -> run status ``partial``)
instead of iterating an empty list and returning no findings (a false all-clear).
"""

import pytest
from botocore.exceptions import ClientError

from iam_auditor import runner, scanners
from iam_auditor.scanners import IamContext, PrefetchUnavailable, build_context
from opsybots_agents.refusals import ScanRefused, capture_refusals


def _client_error(code: str, op: str = "GenerateCredentialReport") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": f"{code} for {op}"}}, op)


# ---- fakes: minimal boto3-client stand-ins for build_context ----------------


class _FakePaginator:
    def __init__(self, pages=None):
        # Default: one empty page, so every page.get(key, []) yields [].
        self._pages = pages if pages is not None else [{}]

    def paginate(self, **kwargs):
        return iter(self._pages)


class _RaisingPaginator:
    """get_paginator() succeeds; the error surfaces once pages are consumed, which is how
    real botocore paginators behave and where the scanner's try/except has to catch it."""

    def __init__(self, error):
        self._error = error

    def paginate(self, **kwargs):
        def _pages():
            raise self._error
            yield  # pragma: no cover

        return _pages()


class FakeIam:
    """generate/get_credential_report are individually controllable; every other call is
    a benign empty success so only the credential report is the variable under test."""

    def __init__(
        self,
        *,
        generate_error=None,
        get_error=None,
        rows_csv=None,
        summary_error=None,
        password_policy_error=None,
        summary_map=None,
    ):
        self._generate_error = generate_error
        self._get_error = get_error
        self._rows_csv = rows_csv or b"user,arn\n<root_account>,arn:aws:iam::111111111111:root\n"
        self._summary_error = summary_error
        self._password_policy_error = password_policy_error
        self._summary_map = summary_map if summary_map is not None else {}

    def get_paginator(self, name):
        return _FakePaginator()

    def generate_credential_report(self):
        if self._generate_error:
            raise self._generate_error
        return {"State": "COMPLETE"}

    def get_credential_report(self):
        if self._get_error:
            raise self._get_error
        return {"Content": self._rows_csv}

    def list_open_id_connect_providers(self):
        return {"OpenIDConnectProviderList": []}

    def list_saml_providers(self):
        return {"SAMLProviderList": []}

    def get_account_summary(self):
        if self._summary_error:
            raise self._summary_error
        return {"SummaryMap": self._summary_map}

    def get_account_password_policy(self):
        if self._password_policy_error:
            raise self._password_policy_error
        return {"PasswordPolicy": {"MinimumPasswordLength": 14}}


class FakeOrganizations:
    def describe_organization(self):
        raise _client_error("AWSOrganizationsNotInUseException", "DescribeOrganization")

    def get_paginator(self, name):
        return _FakePaginator()


class FakeMemberOrganizations:
    """An ordinary Organizations MEMBER account: DescribeOrganization succeeds, because any
    account in an organization may call it, and ListPolicies is denied, because AWS allows it
    only from the management account or a delegated administrator."""

    def __init__(self, org=None):
        self._org = org or {
            "Id": "o-abc123",
            "FeatureSet": "ALL",
            "MasterAccountId": "222233334444",
        }

    def describe_organization(self):
        return {"Organization": self._org}

    def get_paginator(self, name):
        assert name == "list_policies"
        return _RaisingPaginator(_client_error("AccessDeniedException", "ListPolicies"))


class FakeAccessAnalyzer:
    def __init__(self, analyzer_pages=None, findings_by_arn=None):
        # analyzer_pages: list of pages, each a list of analyzer dicts.
        self._analyzer_pages = analyzer_pages if analyzer_pages is not None else [[]]
        self._findings_by_arn = findings_by_arn or {}

    def get_paginator(self, name):
        if name == "list_analyzers":
            return _FakePaginator([{"analyzers": p} for p in self._analyzer_pages])
        if name == "list_findings":
            return _FindingsPaginator(self._findings_by_arn)
        return _FakePaginator()


class _FindingsPaginator:
    def __init__(self, findings_by_arn):
        self._findings_by_arn = findings_by_arn

    def paginate(self, analyzerArn):
        return iter([{"findings": self._findings_by_arn.get(analyzerArn, [])}])


class FakeSession:
    def __init__(self, iam, organizations, access_analyzer):
        self._clients = {
            "iam": iam,
            "organizations": organizations,
            "accessanalyzer": access_analyzer,
        }

    def client(self, name, **kwargs):
        return self._clients[name]


# ---- guard: dependent scanners refuse to run on a recorded prefetch failure -


@pytest.mark.parametrize(
    "scanner",
    [
        scanners.scan_root_account,
        scanners.scan_stale_users,
        scanners.scan_users_without_mfa,
        scanners.scan_deprovisioned_users,
        scanners.scan_old_access_keys,
        scanners.scan_unused_access_keys,
        scanners.scan_password_age,
        scanners.scan_service_users_with_passwords,
    ],
)
def test_credential_scanner_fails_loud_when_report_unavailable(scanner):
    ctx = IamContext(account_id="111111111111")
    ctx.prefetch_errors["credential_report"] = "AccessDenied: not authorized"
    with pytest.raises(PrefetchUnavailable):
        scanner(ctx)


def test_credential_scanner_runs_when_report_present_but_empty():
    # A genuinely empty (but successfully fetched) report is a legitimate clean result,
    # NOT a failure: the scanner must return, never raise.
    ctx = IamContext(account_id="111111111111")
    assert scanners.scan_stale_users(ctx) == []


@pytest.mark.parametrize(
    "scanner, source",
    [
        (scanners.scan_access_analyzer_findings, "access_analyzer"),
        (scanners.scan_orphan_virtual_mfa, "virtual_mfa_devices"),
        (scanners.scan_server_certificates, "server_certificates"),
    ],
)
def test_sibling_scanner_fails_loud_when_its_prefetch_failed(scanner, source):
    ctx = IamContext(account_id="111111111111")
    ctx.prefetch_errors[source] = "AccessDenied"
    with pytest.raises(PrefetchUnavailable):
        scanner(ctx)


# ---- build_context records the failure instead of swallowing it -------------


def test_build_context_records_credential_report_access_denied():
    iam = FakeIam(generate_error=_client_error("AccessDenied"))
    ctx = build_context(
        "111111111111",
        iam=iam,
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    # A refusal is stored with its IAM action, not as a message string (#903).
    assert ctx.refusals["credential_report"] == {"iam:GenerateCredentialReport": 1}
    assert "credential_report" in ctx.refused_sources
    assert "credential_report" not in ctx.prefetch_errors
    assert ctx.credential_rows == []


def test_build_context_records_retry_exhaustion(monkeypatch):
    # The report never becomes ready: the loop exhausts without an exception at all.
    monkeypatch.setattr(scanners.time, "sleep", lambda *_: None)
    iam = FakeIam(get_error=_client_error("ReportInProgress", "GetCredentialReport"))
    ctx = build_context(
        "111111111111",
        iam=iam,
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert "credential_report" in ctx.prefetch_errors


def test_build_context_no_error_recorded_on_success():
    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert "credential_report" not in ctx.prefetch_errors
    assert len(ctx.credential_rows) == 1  # the <root_account> row


# ---- end-to-end: a failed credential report is a partial run, never a clean success ----


def test_run_account_is_partial_not_false_clean_when_credential_report_fails():
    session = FakeSession(
        iam=FakeIam(generate_error=_client_error("AccessDenied")),
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    run, _results = runner.run_account(
        "111111111111", use_llm=False, findings_bucket=None, session=session
    )
    assert run.run_status != "success"  # the anti-false-clean invariant
    assert run.run_status == "partial"
    assert run.run_error and "credential" in run.run_error.lower()


# ---- list_analyzers pagination: an analyzer on page two must not be dropped ----


def test_build_context_collects_findings_for_active_analyzer_on_second_page():
    # An ACTIVE analyzer that only shows up on page two of list_analyzers must still have its
    # findings pulled in, not silently dropped by reading page one only.
    active_arn = "arn:aws:access-analyzer:us-east-1:111111111111:analyzer/active"
    analyzer_pages = [
        [
            {
                "arn": "arn:aws:access-analyzer:us-east-1:111111111111:analyzer/archived",
                "status": "ARCHIVED",
            }
        ],
        [{"arn": active_arn, "status": "ACTIVE"}],
    ]
    findings_by_arn = {
        active_arn: [
            {
                "id": "f-1",
                "status": "ACTIVE",
                "resourceType": "AWS::IAM::Role",
                "isPublic": False,
                "resource": "arn:aws:iam::111111111111:role/example",
                "principal": {"AWS": "222222222222"},
                "action": ["sts:AssumeRole"],
            }
        ],
    }
    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(
            analyzer_pages=analyzer_pages, findings_by_arn=findings_by_arn
        ),
    )
    findings = scanners.scan_access_analyzer_findings(ctx)
    assert len(findings) == 1
    assert findings[0].evidence.raw[0]["id"] == "f-1"


# ---- L1: a member account is in an organization even when ListPolicies is denied ----


def test_member_account_keeps_its_organization_when_list_policies_is_denied():
    """One try wrapped both calls, so a denied ListPolicies discarded a SUCCESSFUL
    DescribeOrganization and the account was told it is not part of an organization. That is
    the majority shape for any estate with more than a handful of accounts."""
    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeMemberOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert ctx.organization is not None
    assert ctx.organization["Id"] == "o-abc123"
    assert ctx.org_policies == []
    findings = scanners.scan_organization_state(ctx)
    assert [f.finding_id for f in findings] == ["iam-organization-info"]


def test_a_genuinely_standalone_account_still_reports_no_organization():
    """The negative control: FakeOrganizations raises AWSOrganizationsNotInUseException on
    DescribeOrganization itself, which is the real standalone-account signal."""
    ctx = build_context(
        "111111111111",
        iam=FakeIam(),
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert ctx.organization is None
    findings = scanners.scan_organization_state(ctx)
    assert [f.finding_id for f in findings] == ["iam-organization-not-enabled"]


# ---- L6: a failed account-summary read must not pass the root access-key check ----


def test_build_context_records_an_account_summary_failure():
    ctx = build_context(
        "111111111111",
        iam=FakeIam(summary_error=_client_error("AccessDenied", "GetAccountSummary")),
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert ctx.refusals["account_summary"] == {"iam:GetAccountSummary": 1}
    assert "account_summary" in ctx.refused_sources
    assert "account_summary" not in ctx.prefetch_errors


def test_root_account_fails_loud_when_the_account_summary_is_unavailable():
    """iam-root-access-keys-present is this agent's only unconditional critical, and it is
    read entirely off the account summary. With the summary empty it was never appended, which
    is indistinguishable from a clean account and left no trace in the run."""
    ctx = IamContext(account_id="111111111111")
    ctx.prefetch_errors["account_summary"] = "AccessDenied: not authorized"
    with pytest.raises(PrefetchUnavailable):
        scanners.scan_root_account(ctx)


# ---- L7: only NoSuchEntity means "no password policy" ----


def test_password_policy_access_denied_fails_loud_instead_of_fabricating_missing():
    iam = FakeIam(password_policy_error=_client_error("AccessDenied", "GetAccountPasswordPolicy"))
    ctx = build_context(
        "111111111111",
        iam=iam,
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert ctx.refusals["password_policy"] == {"iam:GetAccountPasswordPolicy": 1}
    with capture_refusals():
        with pytest.raises(ScanRefused):
            scanners.scan_password_policy(ctx)


def test_password_policy_genuinely_absent_still_produces_the_finding():
    """NoSuchEntity is the documented "no policy is configured" signal and is real signal, not
    a failure. The finding must survive the fix."""
    iam = FakeIam(password_policy_error=_client_error("NoSuchEntity", "GetAccountPasswordPolicy"))
    ctx = build_context(
        "111111111111",
        iam=iam,
        organizations=FakeOrganizations(),
        access_analyzer=FakeAccessAnalyzer(),
    )
    assert "password_policy" not in ctx.prefetch_errors
    findings = scanners.scan_password_policy(ctx)
    assert [f.finding_id for f in findings] == ["iam-password-policy-missing"]
