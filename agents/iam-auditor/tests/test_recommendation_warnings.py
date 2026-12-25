# SPDX-License-Identifier: Apache-2.0
"""Recommendations whose fix can cut off access end with a warning that says so."""

import json

import boto3
import pytest
from opsybots_agents.output_contract import bump_candidates, check_recommendation
from opsybots_agents.scanning import PlannedScan
from opsybots_agents.schema import Finding

from iam_auditor.agent import _candidate_payload
from iam_auditor import runner, scanners
from iam_auditor.scanners import IamContext

WARNINGS = {
    "iam-inline-wildcard-admin": (
        "Removing the inline policy cuts off anything the replacement does not allow. Testing with both attached hides those gaps, so check the replacement on its own first."
    ),
    "iam-passrole-wildcard": (
        "Anything that passes a role the narrower policy leaves out stops working, so test each workflow that passes one."
    ),
    "iam-roles-cross-account-no-externalid": (
        "A caller that does not meet the new condition can no longer assume the role once it is saved, although sessions already open last until they expire, so agree the external ID with the third party first."
    ),
    "iam-access-keys-stale": (
        "Anything still using an old key stops working once that key is deactivated or deleted, and a deleted key cannot be restored. Switch everything to the new key first, then deactivate the old one before deleting it."
    ),
    "iam-users-inline-policies": (
        "Removing the inline policy cuts off anything the replacement does not allow. Testing with both attached hides those gaps, so check the replacement on its own first."
    ),
}


def _role(name: str, policy_name: str, action: str) -> dict:
    return {
        "RoleName": name,
        "Path": "/",
        "RolePolicyList": [
            {
                "PolicyName": policy_name,
                "PolicyDocument": {
                    "Version": "2012-10-17",
                    "Statement": [{"Effect": "Allow", "Action": action, "Resource": "*"}],
                },
            }
        ],
    }


def _vendor_role() -> dict:
    """A role another account can assume with no condition at all."""
    return {
        "RoleName": "vendor-readonly",
        "Path": "/",
        "AssumeRolePolicyDocument": {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": "arn:aws:iam::222222222222:root"},
                    "Action": "sts:AssumeRole",
                }
            ],
        },
    }


def warned_candidates() -> dict[str, Finding]:
    ctx = IamContext(account_id="111122223333")
    ctx.roles = [
        _role("release-pipeline", "deploy-everything", "*"),
        _role("batch-job-launcher", "pass-task-roles", "iam:PassRole"),
        _vendor_role(),
    ]
    ctx.users = [
        {"UserName": "deploy-bot", "UserPolicyList": [{"PolicyName": "read-orders"}]},
    ]
    ctx.credential_rows = [
        {
            "user": "deploy-bot",
            "access_key_1_active": "true",
            "access_key_1_last_rotated": "2020-01-15T00:00:00+00:00",
        }
    ]
    findings = [
        *scanners.scan_old_access_keys(ctx),
        *scanners.scan_user_inline_policies(ctx),
        *scanners.scan_wildcard_admin_attachments(ctx),
        *scanners.scan_passrole_wildcard(ctx),
        *scanners.scan_cross_account_trust_no_extid(ctx),
    ]
    return {f.finding_id: f for f in findings}


@pytest.mark.parametrize("finding_id, warning", WARNINGS.items())
def test_the_warning_is_added_after_the_review_and_the_model_never_reads_it(finding_id, warning):
    draft = warned_candidates()[finding_id]
    assert draft.recommendation.warning == warning
    (stored,) = bump_candidates("iam-auditor", [draft])
    summary = stored.recommendation.summary
    assert summary == f"{draft.recommendation.summary} {warning}"
    assert check_recommendation(summary) == (summary, {})
    assert warning not in json.dumps(_candidate_payload([draft]))


def _stored_run(monkeypatch, use_llm: bool) -> tuple[str, str]:
    """The stored summary of a whole run, and what it has to be."""
    draft = warned_candidates()["iam-passrole-wildcard"]
    plan = PlannedScan("fake", None, lambda: [draft])
    monkeypatch.setattr(runner, "_build_plan", lambda *a, **k: [plan])
    monkeypatch.setattr(
        runner.scanners,
        "build_context",
        lambda *a, **k: IamContext(account_id="111122223333"),
    )
    run, _results = runner.run_account(
        "111122223333",
        use_llm=use_llm,
        session=boto3.Session(region_name="us-east-1"),
    )
    (finding,) = run.findings
    return finding.recommendation.summary, (
        f"{draft.recommendation.summary} {WARNINGS['iam-passrole-wildcard']}"
    )


def test_a_run_without_the_model_stores_the_warning(monkeypatch):
    stored, expected = _stored_run(monkeypatch, use_llm=False)
    assert stored == expected


def test_a_run_whose_review_raises_stores_the_warning(monkeypatch):
    def _raise(candidates, scope):
        raise RuntimeError("bedrock unavailable")

    monkeypatch.setattr(runner.agent_module, "review_findings_with_llm", _raise)
    stored, expected = _stored_run(monkeypatch, use_llm=True)
    assert stored == expected
