# SPDX-License-Identifier: Apache-2.0
"""Root findings must know whether the account still has a root user.

AWS Organizations can remove root credentials from a member account centrally, and that is the
posture AWS recommends. `scan_root_account` read the credential report's `<root_account>` row
and never asked, so an account with no root user was told, at critical, to "enable a hardware
MFA token via the root sign-in flow" it does not have, and told again that a sign-in from
before the removal was ongoing risk. Both carry `compliance_signal`, so both also take the
deterministic SIGNAL_BUMPS escalation: as loud as this product gets, on the correct
configuration.

The discriminator is `password_enabled`, already in the row the scanner holds. Confirmed
against two real accounts in opposite states (ids replaced with placeholders below, this tree
ships public):

    root removed   password_enabled=false  password_last_changed=N/A
    root present   password_enabled=true   password_last_changed=2024-03-19

The header and row shapes are those reports verbatim; only the account ids and the dates are
substituted, so the day arithmetic does not rot. Related: #404, the root MFA device reported as
an orphan.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from iam_auditor.scanners import IamContext, _credential_report_to_rows, scan_root_account

HEADER = (
    "user,arn,user_creation_time,password_enabled,password_last_used,password_last_changed,"
    "password_next_rotation,mfa_active,access_key_1_active,access_key_1_last_rotated,"
    "access_key_1_last_used_date,access_key_1_last_used_region,access_key_1_last_used_service,"
    "access_key_2_active,access_key_2_last_rotated,access_key_2_last_used_date,"
    "access_key_2_last_used_region,access_key_2_last_used_service,cert_1_active,"
    "cert_1_last_rotated,cert_2_active,cert_2_last_rotated"
)

TAIL = "false,N/A,N/A,N/A,N/A,false,N/A,N/A,N/A,N/A,false,N/A,false,N/A"

ACCOUNT_ROOT_REMOVED = "123456789012"
ACCOUNT_ROOT_PRESENT = "111122223333"


def _days_back(days: int) -> str:
    return (datetime.now(timezone.utc) - timedelta(days=days, hours=1)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )


def _ctx(
    *,
    password_enabled: str,
    last_used_days: int | None,
    mfa_active: str,
    account_id: str = ACCOUNT_ROOT_REMOVED,
) -> IamContext:
    """One `<root_account>` row, through the real CSV parser."""
    last_used = _days_back(last_used_days) if last_used_days is not None else "N/A"
    changed = "N/A" if password_enabled == "false" else "2024-03-19T16:21:20Z"
    row = (
        f"<root_account>,arn:aws:iam::{account_id}:root,2018-12-28T15:04:40Z,"
        f"{password_enabled},{last_used},{changed},not_supported,{mfa_active},{TAIL}"
    )
    csv = f"{HEADER}\n{row}\n".encode()
    return IamContext(
        account_id=account_id,
        credential_rows=_credential_report_to_rows(csv),
        account_summary={"AccountAccessKeysPresent": 0},
    )


def _root_removed(last_used_days: int | None = 9) -> IamContext:
    """Root credentials removed centrally; the sign-in timestamp is retained through it."""
    return _ctx(
        password_enabled="false",
        last_used_days=last_used_days,
        mfa_active="false",
        account_id=ACCOUNT_ROOT_REMOVED,
    )


def _root_present(last_used_days: int | None = 45, mfa_active: str = "true") -> IamContext:
    """Root exists with MFA on, last used 45 days ago. The control the fix must not break."""
    return _ctx(
        password_enabled="true",
        last_used_days=last_used_days,
        mfa_active=mfa_active,
        account_id=ACCOUNT_ROOT_PRESENT,
    )


def _ids(ctx: IamContext) -> list[str]:
    return [f.finding_id for f in scan_root_account(ctx)]


def _one(ctx: IamContext, finding_id: str):
    return next(f for f in scan_root_account(ctx) if f.finding_id == finding_id)


class TestAnAccountWithNoRootUser:
    def test_it_does_not_ask_for_mfa_on_a_principal_that_does_not_exist(self):
        assert "iam-root-mfa-disabled" not in _ids(_root_removed())

    def test_the_historical_sign_in_is_not_a_current_risk(self):
        """password_last_used survives the removal, so the data is right and only the
        conclusion was stale. Kept as a fact, not an alarm."""
        assert _one(_root_removed(), "iam-root-recent-login").severity == "info"

    def test_the_historical_sign_in_says_the_credentials_are_gone(self):
        """Both halves have to be on the page: that root cannot sign in now, and that the
        timestamp is from before that was true. Either alone still reads as a live risk."""
        description = _one(_root_removed(), "iam-root-recent-login").description.lower()

        assert "no root password" in description
        assert "predates the removal" in description

    def test_it_carries_no_compliance_signal(self):
        """The signal drives a deterministic +1. A finding this account cannot act on must not
        take it."""
        f = _one(_root_removed(), "iam-root-recent-login")

        assert not (f.metadata or {}).get("compliance_signal")

    def test_the_advice_is_not_to_go_and_use_root(self):
        summary = _one(_root_removed(), "iam-root-recent-login").recommendation.summary.lower()

        assert "password reset" not in summary
        assert "hardware mfa" not in summary

    def test_a_never_used_root_reports_nothing_at_all(self):
        assert _ids(_root_removed(last_used_days=None)) == []


class TestAnAccountThatStillHasRoot:
    def test_missing_mfa_is_still_critical(self):
        ctx = _root_present(mfa_active="false")

        assert _one(ctx, "iam-root-mfa-disabled").severity == "critical"

    def test_missing_mfa_still_carries_the_compliance_signal(self):
        ctx = _root_present(mfa_active="false")

        assert _one(ctx, "iam-root-mfa-disabled").metadata["compliance_signal"] is True

    def test_a_sign_in_inside_thirty_days_is_still_high(self):
        assert _one(_root_present(last_used_days=9), "iam-root-recent-login").severity == "high"

    def test_a_forty_five_day_sign_in_is_still_medium(self):
        """The control case: a real finding on a real account, which must survive the fix."""
        assert _one(_root_present(), "iam-root-recent-login").severity == "medium"

    def test_enabled_mfa_produces_no_finding(self):
        assert "iam-root-mfa-disabled" not in _ids(_root_present())


class TestTheDiscriminatorFailsSafe:
    def test_an_unrecognised_password_enabled_value_assumes_root_exists(self):
        """Only an explicit "false" counts as removal. If AWS ever reports something else, this
        scanner gets noisier rather than quieter, which is the only safe direction for a
        security check to break in."""
        ctx = _ctx(password_enabled="not_supported", last_used_days=9, mfa_active="false")

        assert "iam-root-mfa-disabled" in _ids(ctx)
        assert _one(ctx, "iam-root-recent-login").severity == "high"

    def test_the_deciding_field_is_recorded_in_evidence(self):
        """#449: a draft severity computed from something the evidence does not record makes the
        stored run unanalysable, and this field now decides two findings."""
        assert _one(_root_removed(), "iam-root-recent-login").evidence.raw["password_enabled"] == (
            "false"
        )

    def test_the_deciding_field_is_recorded_when_root_is_present_too(self):
        ctx = _root_present(mfa_active="false")

        assert _one(ctx, "iam-root-mfa-disabled").evidence.raw["password_enabled"] == "true"
