# SPDX-License-Identifier: Apache-2.0
from botocore.exceptions import ClientError

from iam_auditor import scanners
from iam_auditor.scanners import IamContext
from opsybots_agents.refusals import capture_refusals

_ADMIN_DOC = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}],
}


def _ctx(**kwargs):
    ctx = IamContext(account_id="111111111111")
    for key, value in kwargs.items():
        setattr(ctx, key, value)
    return ctx


# --- L3: /service-role/ is a CUSTOMER-managed role, not a service-linked one -------------------


def test_a_customer_managed_service_role_is_not_treated_as_service_linked():
    """A true service-linked role always lives under /aws-service-role/. /service-role/ is the
    convention for a console-created Lambda, CodeBuild or Glue role, which an administrator
    creates, edits and can misconfigure. Conflating them hid three checks at once."""
    role = {
        "RoleName": "my-lambda-role",
        "Path": "/service-role/",
        "RolePolicyList": [{"PolicyName": "inline-admin", "PolicyDocument": _ADMIN_DOC}],
    }
    assert scanners._is_service_linked(role) is False
    findings = scanners.scan_wildcard_admin_attachments(_ctx(roles=[role]))
    assert [f.finding_id for f in findings] == ["iam-inline-wildcard-admin"]


def test_a_real_service_linked_role_is_still_skipped():
    """The negative control: AWS owns these and an administrator cannot edit their
    permissions, so flagging them is pure noise."""
    role = {
        "RoleName": "AWSServiceRoleForAutoScaling",
        "Path": "/aws-service-role/autoscaling.amazonaws.com/",
        "RolePolicyList": [{"PolicyName": "inline-admin", "PolicyDocument": _ADMIN_DOC}],
    }
    assert scanners._is_service_linked(role) is True
    assert scanners.scan_wildcard_admin_attachments(_ctx(roles=[role])) == []


# --- L9 (narrow): a group inline policy grants admin to every member ---------------------------


def test_a_group_with_an_inline_admin_policy_is_flagged():
    """An "Administrators" IAM group carrying an inline policy rather than the AWS-managed one
    is a common real-world pattern and was invisible to this check entirely."""
    ctx = _ctx(
        groups=[
            {
                "GroupName": "Administrators",
                "GroupPolicyList": [{"PolicyName": "full", "PolicyDocument": _ADMIN_DOC}],
            }
        ]
    )
    findings = scanners.scan_wildcard_admin_attachments(ctx)
    assert [f.finding_id for f in findings] == ["iam-inline-wildcard-admin"]
    assert findings[0].resource.ids == ["group:Administrators#full"]


def test_a_group_without_an_inline_admin_policy_is_not_flagged():
    ctx = _ctx(
        groups=[
            {
                "GroupName": "Readers",
                "GroupPolicyList": [
                    {
                        "PolicyName": "ro",
                        "PolicyDocument": {
                            "Statement": [
                                {"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}
                            ]
                        },
                    }
                ],
            }
        ]
    )
    assert scanners.scan_wildcard_admin_attachments(ctx) == []


# --- L12: action globs and NotAction ------------------------------------------------------------


def _policy_ctx(doc):
    return _ctx(
        users=[{"UserName": "u", "UserPolicyList": [{"PolicyName": "p", "PolicyDocument": doc}]}]
    )


def test_an_action_glob_covering_passrole_is_matched():
    """iam:Pass* is a valid IAM action wildcard that covers PassRole. Exact-string matching
    caught only "*", "iam:PassRole" and "iam:*"."""
    doc = {"Statement": [{"Effect": "Allow", "Action": "iam:Pass*", "Resource": "*"}]}
    findings = scanners.scan_passrole_wildcard(_policy_ctx(doc))
    assert [f.finding_id for f in findings] == ["iam-passrole-wildcard"]


def test_a_not_action_grant_covering_passrole_is_matched():
    """NotAction inverts the match: an Allow with NotAction grants every action EXCEPT those
    listed, so this grants iam:PassRole on Resource:*. The function had no code path that even
    looked at the key."""
    doc = {"Statement": [{"Effect": "Allow", "NotAction": ["s3:DeleteBucket"], "Resource": "*"}]}
    findings = scanners.scan_passrole_wildcard(_policy_ctx(doc))
    assert [f.finding_id for f in findings] == ["iam-passrole-wildcard"]


def test_a_not_action_that_excludes_passrole_is_not_matched():
    """The inversion has to be got right in both directions, which is why NotAction needs its
    own predicate rather than reusing the Action one."""
    doc = {"Statement": [{"Effect": "Allow", "NotAction": ["iam:PassRole"], "Resource": "*"}]}
    assert scanners.scan_passrole_wildcard(_policy_ctx(doc)) == []


def test_a_not_action_glob_that_excludes_passrole_is_not_matched():
    doc = {"Statement": [{"Effect": "Allow", "NotAction": ["iam:*"], "Resource": "*"}]}
    assert scanners.scan_passrole_wildcard(_policy_ctx(doc)) == []


def test_an_unrelated_action_is_still_not_matched():
    doc = {"Statement": [{"Effect": "Allow", "Action": "s3:*", "Resource": "*"}]}
    assert scanners.scan_passrole_wildcard(_policy_ctx(doc)) == []


def test_a_scoped_passrole_is_still_not_matched():
    """Resource:* is half the predicate and must stay that way."""
    doc = {
        "Statement": [
            {"Effect": "Allow", "Action": "iam:PassRole", "Resource": "arn:aws:iam::1:role/app"}
        ]
    }
    assert scanners.scan_passrole_wildcard(_policy_ctx(doc)) == []


# --- L8: a zombie user holding another credential type is not dormant --------------------------


class _SSHPaginator:
    """get_paginator() succeeds; a configured error surfaces once pages are consumed, matching
    how real botocore paginators behave (see test_prefetch_failfast._RaisingPaginator)."""

    def __init__(self, ssh_by_user, error=None):
        self._ssh_by_user = ssh_by_user
        self._error = error

    def paginate(self, UserName):
        if self._error is not None:

            def _pages():
                raise self._error
                yield  # pragma: no cover

            return _pages()
        return iter([{"SSHPublicKeys": self._ssh_by_user.get(UserName, [])}])


class _FakeIamCreds:
    def __init__(self, ssh=None, service=None, errors=()):
        self._ssh = ssh or {}
        self._service = service or {}
        self._errors = set(errors)

    def get_paginator(self, name):
        assert name == "list_ssh_public_keys"
        error = (
            ClientError({"Error": {"Code": "AccessDenied"}}, "ListSSHPublicKeys")
            if "ssh" in self._errors
            else None
        )
        return _SSHPaginator(self._ssh, error)

    def list_service_specific_credentials(self, UserName):
        if "service" in self._errors:
            raise ClientError({"Error": {"Code": "AccessDenied"}}, "ListServiceSpecificCredentials")
        return {"ServiceSpecificCredentials": self._service.get(UserName, [])}


def _zombie_row(user="ghost", **overrides):
    row = {
        "user": user,
        "password_enabled": "false",
        "access_key_1_active": "false",
        "access_key_2_active": "false",
        "cert_1_active": "false",
        "cert_2_active": "false",
        "mfa_active": "false",
        "password_last_used": "N/A",
    }
    row.update(overrides)
    return row


def _zombie_ctx(row, iam_client=None):
    ctx = IamContext(account_id="111111111111")
    ctx.credential_rows = [row]
    ctx.users = [{"UserName": row["user"], "GroupList": [], "AttachedManagedPolicies": []}]
    ctx.iam_client = iam_client
    return ctx


def test_a_user_with_an_active_signing_certificate_is_not_a_zombie():
    """cert_1_active is in the same credential-report row the check already reads and was
    never looked at, so a user holding a working signing certificate was reported as safe to
    delete outright."""
    ctx = _zombie_ctx(_zombie_row(cert_1_active="true"), _FakeIamCreds())
    assert scanners.scan_deprovisioned_users(ctx) == []


def test_a_user_with_an_active_ssh_public_key_is_not_a_zombie():
    ctx = _zombie_ctx(
        _zombie_row(), _FakeIamCreds(ssh={"ghost": [{"SSHPublicKeyId": "k", "Status": "Active"}]})
    )
    assert scanners.scan_deprovisioned_users(ctx) == []


def test_a_user_with_an_active_service_specific_credential_is_not_a_zombie():
    ctx = _zombie_ctx(
        _zombie_row(),
        _FakeIamCreds(service={"ghost": [{"ServiceUserName": "cc", "Status": "Active"}]}),
    )
    assert scanners.scan_deprovisioned_users(ctx) == []


def test_a_user_with_only_inactive_extra_credentials_is_still_a_zombie():
    """The negative control: an inactive key is not standing access."""
    ctx = _zombie_ctx(
        _zombie_row(), _FakeIamCreds(ssh={"ghost": [{"SSHPublicKeyId": "k", "Status": "Inactive"}]})
    )
    findings = scanners.scan_deprovisioned_users(ctx)
    assert [f.finding_id for f in findings] == ["iam-users-deprovisioned-zombie"]


def test_a_denied_extra_credential_read_is_recorded_and_the_user_is_not_called_a_zombie():
    """A refused read means the user is not provably dormant, so the scanner records the refusal
    (the check reads "not verified") instead of saying "safe to delete outright". Whole-refusal
    and one-among-many shapes live in test_refused_reads."""
    for errors, action in (
        (("ssh",), "iam:ListSSHPublicKeys"),
        (("service",), "iam:ListServiceSpecificCredentials"),
    ):
        ctx = _zombie_ctx(_zombie_row(), _FakeIamCreds(errors=errors))
        with capture_refusals() as rec:
            assert scanners.scan_deprovisioned_users(ctx) == []
        assert rec == {action: 1}


def test_no_iam_client_skips_the_extra_credential_check():
    """Every existing test builds a bare IamContext, so the enrichment must be optional."""
    ctx = _zombie_ctx(_zombie_row(), None)
    findings = scanners.scan_deprovisioned_users(ctx)
    assert [f.finding_id for f in findings] == ["iam-users-deprovisioned-zombie"]
