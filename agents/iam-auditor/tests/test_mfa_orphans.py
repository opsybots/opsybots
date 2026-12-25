# SPDX-License-Identifier: Apache-2.0
ROOT_DEVICE = {
    "SerialNumber": "arn:aws:iam::111111111111:mfa/root-account-mfa-device",
    "User": {
        "UserId": "111111111111",
        "Arn": "arn:aws:iam::111111111111:root",
        "CreateDate": "2018-12-28T15:04:40+00:00",
    },
    "EnableDate": "2022-07-15T17:01:06+00:00",
}


def test_root_mfa_device_is_not_an_orphan():
    """Root has no UserName because it is not an IAM user. Flagging it penalizes the
    CIS-recommended state, and the recommendation would have the customer delete root MFA."""
    from iam_auditor.scanners import scan_orphan_virtual_mfa, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.virtual_mfa_devices = [ROOT_DEVICE]
    assert scan_orphan_virtual_mfa(ctx) == []


def test_truly_unassigned_device_is_still_an_orphan():
    from iam_auditor.scanners import scan_orphan_virtual_mfa, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.virtual_mfa_devices = [
        {
            "SerialNumber": "arn:aws:iam::111111111111:mfa/leftover",
            "EnableDate": "2024-01-01T00:00:00+00:00",
        },
    ]
    findings = scan_orphan_virtual_mfa(ctx)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["arn:aws:iam::111111111111:mfa/leftover"]


def test_device_bound_to_deleted_user_is_still_an_orphan():
    from iam_auditor.scanners import scan_orphan_virtual_mfa, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.users = [{"UserName": "alive"}]
    ctx.virtual_mfa_devices = [
        {
            "SerialNumber": "arn:aws:iam::111111111111:mfa/ghost",
            "User": {"UserName": "deleted", "Arn": "arn:aws:iam::111111111111:user/deleted"},
            "EnableDate": "2024-01-01T00:00:00+00:00",
        },
    ]
    findings = scan_orphan_virtual_mfa(ctx)
    assert len(findings) == 1
    assert findings[0].evidence.raw[0]["user_missing"] is True


def test_root_device_alongside_a_real_orphan_reports_only_the_orphan():
    from iam_auditor.scanners import scan_orphan_virtual_mfa, IamContext

    ctx = IamContext(account_id="111111111111")
    ctx.virtual_mfa_devices = [
        ROOT_DEVICE,
        {
            "SerialNumber": "arn:aws:iam::111111111111:mfa/leftover",
            "EnableDate": "2024-01-01T00:00:00+00:00",
        },
    ]
    findings = scan_orphan_virtual_mfa(ctx)
    assert len(findings) == 1
    assert findings[0].resource.ids == ["arn:aws:iam::111111111111:mfa/leftover"]
    assert "1 orphan" in findings[0].title
