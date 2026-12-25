# SPDX-License-Identifier: Apache-2.0
from datetime import datetime, timedelta, timezone

from iam_auditor import scanners
from iam_auditor.scanners import IamContext

UTC = timezone.utc


def _ctx(**kwargs):
    ctx = IamContext(account_id="111111111111")
    for key, value in kwargs.items():
        setattr(ctx, key, value)
    return ctx


def _role(name, trust, **extra):
    return {"RoleName": name, "AssumeRolePolicyDocument": trust, **extra}


def _trust(principal, condition=None):
    stmt = {"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}
    if condition is not None:
        stmt["Condition"] = condition
    return {"Version": "2012-10-17", "Statement": [stmt]}


_VENDOR = "arn:aws:iam::222222222222:root"


# --- L4a: SourceArn and SourceAccount do not constrain an AssumeRole ---------------------------


def test_source_account_no_longer_satisfies_the_external_id_check():
    """Both keys are present only when an AWS SERVICE principal makes the request, never on an
    sts:AssumeRole from another account's user or role, so a StringEquals on either can never
    evaluate true (it blocks the vendor outright) and a StringEqualsIfExists evaluates as if
    the condition were absent. The shipped recommendation text already says not to use them
    here, so the scanner and its own text disagreed."""
    ctx = _ctx(
        roles=[
            _role(
                "vendor", _trust(_VENDOR, {"StringEquals": {"aws:SourceAccount": "222222222222"}})
            )
        ]
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]
    assert findings[0].resource.ids == ["vendor"]


def test_source_arn_no_longer_satisfies_the_external_id_check():
    ctx = _ctx(
        roles=[
            _role(
                "vendor",
                _trust(_VENDOR, {"ArnLike": {"aws:SourceArn": "arn:aws:sns:us-east-1:2:topic"}}),
            )
        ]
    )
    assert len(scanners.scan_cross_account_trust_no_extid(ctx)) == 1


def test_an_external_id_condition_still_satisfies_the_check():
    """The negative control. This is the one constraint that works for this shape."""
    ctx = _ctx(
        roles=[_role("vendor", _trust(_VENDOR, {"StringEquals": {"sts:ExternalId": "abc"}}))]
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


# --- L4b: an intra-organization trust is not a third-party vendor trust ------------------------


def test_a_principal_org_id_condition_is_accepted():
    """AWS's documented alternative to listing every account in an organization. A central
    logging or CI account assuming into workload accounts was flagged identically to an
    unrelated third party, and the only workaround was a per-finding suppression. The
    condition's value ("o-abc") must match this scanned account's own organization id, set
    below on ctx.organization: a value this scanner cannot verify against the real
    organization must never clear the finding (see the vendor-org-id defect test below)."""
    ctx = _ctx(
        organization={"Id": "o-abc"},
        roles=[
            _role("central-ci", _trust(_VENDOR, {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}))
        ],
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


def test_an_unconstrained_external_trust_is_still_flagged():
    ctx = _ctx(roles=[_role("wide-open", _trust(_VENDOR))])
    assert len(scanners.scan_cross_account_trust_no_extid(ctx)) == 1


# --- Defect 2 (fix round 1): aws:PrincipalOrgID must match the scanned account's OWN org ------


def test_a_principal_org_id_equal_to_the_scanned_accounts_own_organization_is_not_reported():
    """Defect-2 case (a), the fix's positive path. aws:PrincipalOrgID clears the finding only
    when its value equals ctx.organization["Id"], the scanned account's own AWS Organization.
    If this regresses to accepting any org id shape again rather than comparing the value,
    the vendor-org-id defect below (case b) comes back."""
    ctx = _ctx(
        organization={"Id": "o-realorg"},
        roles=[
            _role(
                "shared-services",
                _trust(_VENDOR, {"StringEquals": {"aws:PrincipalOrgID": "o-realorg"}}),
            )
        ],
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


def test_a_third_party_vendor_org_id_does_not_satisfy_the_check():
    """The defect this fix closes: aws:PrincipalOrgID used to be accepted for ANY value, never
    compared against the scanned account's own organization id. A trust gated on a
    third-party vendor's own multi-tenant org id ("o-vendor...") cleared the finding while
    providing no confused-deputy protection whatsoever, which is the exact attack ExternalId
    exists to prevent. This is the test that matters most in this batch."""
    ctx = _ctx(
        organization={"Id": "o-abc"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringEquals": {"aws:PrincipalOrgID": "o-vendor999"}}),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]
    assert findings[0].resource.ids == ["central-ci"]


def test_an_unknown_organization_still_reports_the_trust():
    """Regression guard on the fail DIRECTION: do not force this test red. When this
    scanned account's own organization id is unknown or unreadable (ctx.organization is
    None here, the IamContext default), aws:PrincipalOrgID must never be accepted, no
    matter what value the trust names. An unverified org id is exactly the case the defect
    above is about, and this is also the PRE-L4b behaviour, since aws:PrincipalOrgID was not
    accepted at all before L4b existed. Reporting a trust we cannot clear is a visible false
    positive; clearing one we cannot verify is an invisible false negative, and this whole
    release exists to remove the second kind."""
    ctx = _ctx(
        roles=[
            _role("central-ci", _trust(_VENDOR, {"StringEquals": {"aws:PrincipalOrgID": "o-abc"}}))
        ]
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]


# --- Fix round 2: AWS's own OR-of-list and operator-name rules for aws:PrincipalOrgID ----------


def test_a_single_element_org_id_list_matching_our_own_organization_is_accepted():
    """A single-element list is a legitimate way to write this condition; IAM condition
    values are always a string or a list of strings, so wrapping the one true value in a
    list must not by itself defeat the match."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci", _trust(_VENDOR, {"StringEquals": {"aws:PrincipalOrgID": ["o-ours"]}})
            )
        ],
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


def test_a_multi_value_org_id_list_including_a_vendor_org_is_still_reported():
    """Fix round 1's reopened hole. AWS evaluates multiple values for ONE condition key with
    a logical OR, so {"StringEquals": {"aws:PrincipalOrgID": ["o-ours", "o-vendor999"]}}
    admits any caller in o-vendor999 just as surely as no constraint at all: `own_org_id in
    values` accepted this because "o-ours" is present, ignoring that "o-vendor999" is too.
    Every value must equal our own org id, not merely one of them. This is the test that
    matters most in this fix round."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(
                    _VENDOR, {"StringEquals": {"aws:PrincipalOrgID": ["o-ours", "o-vendor999"]}}
                ),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]
    assert findings[0].resource.ids == ["central-ci"]


def test_a_string_not_equals_org_id_condition_is_still_reported():
    """StringNotEquals on our own org id permits every organization EXCEPT ours, the exact
    inverse of a constraint. Accepting any operator whose key merely CONTAINS
    "PrincipalOrgID" would accept this too, which is why the operator name itself must be
    checked."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringNotEquals": {"aws:PrincipalOrgID": "o-ours"}}),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]


def test_a_string_equals_if_exists_org_id_condition_is_still_reported():
    """An *IfExists operator evaluates to TRUE when the condition key is absent from the
    request entirely, so a caller with no organization at all would pass this vacuously.
    Only a bare StringEquals is an effective constraint."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringEqualsIfExists": {"aws:PrincipalOrgID": "o-ours"}}),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]


def test_a_string_like_org_id_condition_is_still_reported():
    """Regression guard, not a red-first case: do not force this one red either. StringLike
    is rejected TODAY only because this function does a literal equality compare and "o-*"
    never equals a real org id, an accident rather than a design choice. It must be refused
    DELIBERATELY by operator name, or a later refactor that adds real glob matching would
    silently start accepting a pattern that matches every organization."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringLike": {"aws:PrincipalOrgID": "o-*"}}),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]


# --- Fix round 3: StringEqualsIgnoreCase is equivalent to StringEquals for THIS key ------------


def test_a_string_equals_ignore_case_org_id_condition_is_accepted():
    """AWS-generated organization ids always match ^o-[a-z0-9]{10,32}$: lowercase, never
    customer-chosen. A StringEqualsIgnoreCase comparison against our own org id can therefore
    never admit a value StringEquals would reject, so for THIS key the two operators are
    equivalent and refusing StringEqualsIgnoreCase would report a trust that IS properly
    constrained, a wrong finding."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringEqualsIgnoreCase": {"aws:PrincipalOrgID": "o-ours"}}),
            )
        ],
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


def test_a_string_equals_ignore_case_org_id_condition_matches_case_insensitively():
    """The subtlety a half-done fix gets wrong: accepting the OPERATOR name is not enough if
    the VALUE comparison stays exact. StringEqualsIgnoreCase genuinely constrains the caller
    at runtime even when written with an uppercase value, so the comparison itself must
    casefold both sides for this operator, unlike the exact comparison StringEquals keeps."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(_VENDOR, {"StringEqualsIgnoreCase": {"aws:PrincipalOrgID": "O-OURS"}}),
            )
        ],
    )
    assert scanners.scan_cross_account_trust_no_extid(ctx) == []


def test_a_string_equals_ignore_case_org_id_list_including_a_vendor_org_is_still_reported():
    """The all-values-must-match rule from fix round 2 applies identically under this new
    operator: a list containing a vendor org id alongside our own is still an OR that admits
    the vendor, whichever operator name introduced the list."""
    ctx = _ctx(
        organization={"Id": "o-ours"},
        roles=[
            _role(
                "central-ci",
                _trust(
                    _VENDOR,
                    {"StringEqualsIgnoreCase": {"aws:PrincipalOrgID": ["o-ours", "o-vendor999"]}},
                ),
            )
        ],
    )
    findings = scanners.scan_cross_account_trust_no_extid(ctx)
    assert [f.finding_id for f in findings] == ["iam-roles-cross-account-no-externalid"]


# --- L2: a role that has never been invoked is aged from CreateDate ----------------------------


def _days_ago(n):
    return datetime.now(UTC) - timedelta(days=n)


def test_a_brand_new_never_invoked_role_is_not_reported_as_unused_for_180_days():
    """With no RoleLastUsed the skip guard never fired, so the role was titled "unused for
    >180 days" whatever its age, and severity_for_stale_role read None as 10,000 days, so a
    day-old admin-equivalent role drafted high on day one."""
    ctx = _ctx(roles=[{"RoleName": "fresh", "CreateDate": _days_ago(5), "Path": "/"}])
    assert scanners.scan_unused_roles(ctx) == []


def test_an_old_never_invoked_role_is_still_reported():
    """The negative control: the check is about genuinely accumulated unused identities."""
    ctx = _ctx(roles=[{"RoleName": "ancient", "CreateDate": _days_ago(400), "Path": "/"}])
    findings = scanners.scan_unused_roles(ctx)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["ancient"]


def test_a_recently_used_role_is_still_skipped():
    ctx = _ctx(
        roles=[
            {
                "RoleName": "busy",
                "CreateDate": _days_ago(400),
                "Path": "/",
                "RoleLastUsed": {"LastUsedDate": _days_ago(3)},
            }
        ]
    )
    assert scanners.scan_unused_roles(ctx) == []


# --- L10: a permissions-boundary-only policy is in active use ----------------------------------


def test_a_boundary_only_policy_is_not_reported_as_unattached():
    """AttachmentCount is 0 for a policy used only as a permissions boundary, but removing it
    out from under the principals that reference it is a real operational change, and the
    finding recommended deleting it."""
    ctx = _ctx(
        managed_policies=[
            {
                "PolicyName": "boundary",
                "Arn": "arn:aws:iam::111111111111:policy/boundary",
                "AttachmentCount": 0,
                "PermissionsBoundaryUsageCount": 3,
                "CreateDate": _days_ago(200),
            }
        ]
    )
    assert scanners.scan_unattached_managed_policies(ctx) == []


def test_a_genuinely_unattached_policy_is_still_reported():
    ctx = _ctx(
        managed_policies=[
            {
                "PolicyName": "orphan",
                "Arn": "arn:aws:iam::111111111111:policy/orphan",
                "AttachmentCount": 0,
                "PermissionsBoundaryUsageCount": 0,
                "CreateDate": _days_ago(200),
            }
        ]
    )
    findings = scanners.scan_unattached_managed_policies(ctx)
    assert len(findings) == 1 and findings[0].resource.ids == ["orphan"]
