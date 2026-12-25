# SPDX-License-Identifier: Apache-2.0
"""A finding grades the same whether or not the review ran.

With no review (`[LLM_FALLBACK]`, `--no-llm`), `bump_candidates` raises the scanner's DRAFT by the
finding's signals. With a review, the contract raises the model's BASE by the same signals. So
the draft has to be the rubric's base, or one account reads two ways depending on whether
Bedrock answered. Until this was fixed, an admin console user unused for 120 days read `medium`
on a fallback run and `critical` on a reviewed one, and a non-admin role unused for 200 days
read `low` and `medium`.

Each case runs the real scanner, then both real paths: `bump_candidates` for the fallback, and
`apply_review` with the rubric's base as the verdict, standing in for a model that follows the
rubric. Both must show the same grade. `make golden` measures whether the model does follow it.
"""

from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

import pytest

from iam_auditor import AGENT_ID, scanners
from iam_auditor.scanners import IamContext
from opsybots_agents.output_contract import apply_review, bump_candidates

UTC = timezone.utc
NOW = datetime(2026, 12, 1, 12, 0, tzinfo=UTC)
ADMIN = [
    {
        "PolicyName": "AdministratorAccess",
        "PolicyArn": "arn:aws:iam::aws:policy/AdministratorAccess",
    }
]
READ_ONLY = [
    {"PolicyName": "ReadOnlyAccess", "PolicyArn": "arn:aws:iam::aws:policy/ReadOnlyAccess"}
]


@dataclass
class _Verdict:
    finding_id: str
    severity: str
    recommendation_summary: str = "Review the finding."
    tags: list[str] = field(default_factory=list)


@dataclass
class _Review:
    finding_reviews: list[_Verdict]
    narrative: str = "Stale credentials are the main gap."


@pytest.fixture(autouse=True)
def _pinned_clock(monkeypatch):
    monkeypatch.setattr(scanners, "_now", lambda: NOW)


def _iso(days_ago: int) -> str:
    return (NOW - timedelta(days=days_ago)).isoformat()


def _row(user: str, **cols: str) -> dict:
    base = {
        "user": user,
        "password_enabled": "false",
        "password_last_used": "N/A",
        "access_key_1_active": "false",
        "access_key_1_last_rotated": "N/A",
        "access_key_2_active": "false",
        "access_key_2_last_rotated": "N/A",
    }
    return {**base, **cols}


def _user(name: str, admin: bool) -> dict:
    return {
        "UserName": name,
        "AttachedManagedPolicies": ADMIN if admin else READ_ONLY,
        "UserPolicyList": [],
    }


def _both_paths(candidate) -> tuple[str, str]:
    """(fallback grade, reviewed grade) for one candidate whose draft is the rubric base."""
    fallback = bump_candidates(AGENT_ID, [candidate])[0].severity
    verdict = _Verdict(finding_id=candidate.finding_id, severity=candidate.severity)
    reviewed = apply_review(AGENT_ID, [candidate], _Review([verdict])).findings[0].severity
    return fallback, reviewed


class TestStaleConsoleUsers:
    """Rubric: critical for console users with admin power unused >90d; medium without admin."""

    @pytest.mark.parametrize(
        ("days", "admin", "base", "shown"),
        [
            (120, True, "critical", "critical"),
            (200, True, "critical", "critical"),
            (400, True, "critical", "critical"),
            (120, False, "medium", "medium"),
            (200, False, "medium", "medium"),
            (400, False, "medium", "medium"),
        ],
    )
    def test_both_paths_show_the_rubric_grade(self, days, admin, base, shown):
        ctx = IamContext(
            account_id="111122223333",
            users=[_user("operator", admin)],
            credential_rows=[
                _row("operator", password_enabled="true", password_last_used=_iso(days))
            ],
        )
        [finding] = scanners.scan_stale_users(ctx)

        assert finding.finding_id == "iam-users-stale-console"
        assert finding.severity == base
        assert _both_paths(finding) == (shown, shown)


class TestOldAccessKeys:
    """Rubric: high for keys >365d on admin; medium for any other key past 180 days."""

    @pytest.mark.parametrize(
        ("days", "admin", "base", "shown"),
        [
            (200, False, "medium", "medium"),
            (400, False, "medium", "medium"),
            (800, False, "medium", "medium"),
            (200, True, "medium", "high"),
            (400, True, "high", "critical"),
            (800, True, "high", "critical"),
        ],
    )
    def test_both_paths_show_the_rubric_grade(self, days, admin, base, shown):
        ctx = IamContext(
            account_id="111122223333",
            users=[_user("ci-deployer", admin)],
            credential_rows=[
                _row(
                    "ci-deployer",
                    access_key_1_active="true",
                    access_key_1_last_rotated=_iso(days),
                )
            ],
        )
        [finding] = scanners.scan_old_access_keys(ctx)

        assert finding.finding_id == "iam-access-keys-stale"
        assert finding.severity == base
        assert _both_paths(finding) == (shown, shown)


class TestUnusedHumanManagedRoles:
    """Rubric: medium for a role unused >180d, admin-equivalent or not; the signal adds admin."""

    @pytest.mark.parametrize(
        ("days", "admin", "base", "shown"),
        [
            (200, False, "medium", "medium"),
            (400, False, "medium", "medium"),
            (200, True, "medium", "high"),
            (400, True, "medium", "high"),
        ],
    )
    def test_both_paths_show_the_rubric_grade(self, days, admin, base, shown):
        role = {
            "RoleName": "reporting-batch",
            "Path": "/",
            "CreateDate": NOW - timedelta(days=days + 30),
            "RoleLastUsed": {"LastUsedDate": NOW - timedelta(days=days)},
            "AssumeRolePolicyDocument": {"Statement": []},
            "AttachedManagedPolicies": ADMIN if admin else READ_ONLY,
            "RolePolicyList": [],
        }
        ctx = IamContext(account_id="111122223333", roles=[role])
        [finding] = scanners.scan_unused_roles(ctx)

        assert finding.finding_id == "iam-roles-stale-human-managed"
        assert finding.severity == base
        assert _both_paths(finding) == (shown, shown)
