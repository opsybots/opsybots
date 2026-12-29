# SPDX-License-Identifier: Apache-2.0
"""Which resources in the scanned account OpsyBots created, by the names its two templates give."""

import re
from pathlib import Path

import pytest

from opsybots_agents.own_resources import (
    AGENTS_STACK_NAMES,
    ASSETS_BUCKET_TAG,
    DASHBOARD_STACK_NAMES,
    OwnResources,
)

ACCT = "111122223333"
DASH = f"arn:aws:iam::{ACCT}:role/ops-dashboard"
OWN = OwnResources(account_id=ACCT, resource_prefix="acme", dashboard_principal_arn=DASH)
_ASSETS_TAGS = [{"Key": ASSETS_BUCKET_TAG[0], "Value": ASSETS_BUCKET_TAG[1]}]
ROOT = Path(__file__).resolve().parents[3]
TEMPLATES = ROOT / "cloudformation"


def _named_in(template: str) -> set[str]:
    text = (TEMPLATES / template).read_text()
    return set(
        re.findall(r'(?:FunctionName|RoleName): !Sub "\$\{ResourcePrefix\}-([a-z-]+)"', text)
    )


def test_the_names_are_the_ones_the_templates_give():
    assert set(AGENTS_STACK_NAMES) == _named_in("opsybots-onboarding.yaml")
    assert set(DASHBOARD_STACK_NAMES) == _named_in("opsybots-dashboard.yaml")


def test_every_agent_that_asks_is_told_what_the_install_created():
    """Without these two variables nothing is OpsyBots' own, and the customer is told off for our
    resources again. The function's logical id is the agent's id in capitals."""
    asks = {
        p.relative_to(ROOT / "agents").parts[0]
        for p in (ROOT / "agents").glob("*/src/**/*.py")
        if "own_resources" in p.read_text()
    }
    # Every agent but commitment-scanner, which reads account totals and names no resource.
    assert asks == {p.name for p in (ROOT / "agents").iterdir() if (p / "src").is_dir()} - {
        "commitment-scanner"
    }
    text = (TEMPLATES / "opsybots-onboarding.yaml").read_text()
    for agent in sorted(asks):
        name = "".join(w.capitalize() for w in agent.split("-")) + "Function"
        block = re.search(rf"^  {name}:\n(?:(?:    .*)?\n)+", text, re.M)
        assert block, name
        for var in (
            "RESOURCE_PREFIX: !Ref ResourcePrefix",
            "DASHBOARD_PRINCIPAL_ARN: !Ref DashboardPrincipalArn",
        ):
            assert var in block.group(0), f"{name} sets {var}"


def test_the_assets_bucket_tag_is_the_one_the_template_sets():
    text = (TEMPLATES / "opsybots-dashboard.yaml").read_text()
    bucket = text.split("\n  AssetsBucket:\n", 1)[1].split("\n  AssetsBucketPolicy:\n", 1)[0]
    key, value = ASSETS_BUCKET_TAG
    assert f'- Key: "{key}"\n          Value: "{value}"' in bucket


@pytest.mark.parametrize("template", ["opsybots-onboarding.yaml", "opsybots-dashboard.yaml"])
def test_both_templates_descriptions_start_with_the_product_name(template):
    text = (TEMPLATES / template).read_text()
    assert re.search(r"^Description: >-\n  OpsyBots ", text, re.M)


@pytest.mark.parametrize(
    "name", ["acme-cost-watchdog", "acme-first-run-kickoff", "ops-dashboard", "ops-dashboard-web"]
)
def test_a_name_either_stack_gives_is_own(name):
    assert OWN.named(name)


@pytest.mark.parametrize(
    "name",
    ["acme-orders", "acmex-cost-watchdog", "acme-", "ops-dashboard-billing", "ops-dash", "", None],
)
def test_a_name_that_only_shares_the_prefix_is_the_customers(name):
    """An install can use a short prefix such as `hub`, so the prefix alone proves nothing."""
    assert not OWN.named(name)


def test_the_dashboards_names_count_only_in_the_dashboards_account():
    elsewhere = OwnResources("444455556666", "acme", DASH)
    assert elsewhere.named("acme-cost-watchdog")
    assert not elsewhere.named("ops-dashboard-web")


def test_the_agents_roles_count_only_in_the_account_they_scan():
    """CloudTrail also names callers from other accounts, and a role name is anyone's to use."""
    assert OWN.principal(f"arn:aws:iam::{ACCT}:role/acme-iam-auditor")
    assert not OWN.principal("arn:aws:iam::444455556666:role/acme-iam-auditor")
    assert not OWN.stack(
        _stack("OpsyBots agents: x", "arn:aws:iam::444455556666:role/acme-iam-auditor")
    )


def test_with_nothing_set_nothing_is_own():
    for none in (None, ""):
        own = OwnResources(ACCT, none, none)
        assert not own.named("acme-cost-watchdog")
        assert not own.named("-cost-watchdog")
        assert not own.principal(DASH)
        assert not own.findings_bucket("acme-agent-findings")
        assert not own.assets_bucket("s-assetsbucket-a1", lambda: _ASSETS_TAGS)


def test_from_env_reads_what_the_template_sets(monkeypatch):
    monkeypatch.setenv("RESOURCE_PREFIX", "acme")
    monkeypatch.setenv("DASHBOARD_PRINCIPAL_ARN", DASH)
    assert OwnResources.from_env(ACCT) == OWN
    monkeypatch.setenv("RESOURCE_PREFIX", "")
    monkeypatch.delenv("DASHBOARD_PRINCIPAL_ARN")
    assert OwnResources.from_env(ACCT) == OwnResources(ACCT)


def _stack(description, *outputs):
    return {"Description": description, "Outputs": [{"OutputValue": o} for o in outputs]}


def test_a_stack_is_own_when_it_made_one_of_our_roles():
    reader = f"arn:aws:iam::{ACCT}:role/acme-dashboard-reader"
    assert OWN.stack(_stack("OpsyBots dashboard: the web app", "https://x", DASH))
    assert OWN.stack(_stack("OpsyBots agents: scheduled", reader))


def test_a_stack_that_only_mentions_our_role_or_our_name_is_the_customers():
    assert not OWN.stack(_stack("Billing exports", DASH))
    assert not OWN.stack(_stack("OpsyBots agents: a copy", "https://x"))
    assert not OWN.stack({})


def test_the_findings_bucket():
    assert OWN.findings_bucket("acme-agent-findings")
    assert not OWN.findings_bucket("acmex-agent-findings")


def test_the_assets_bucket_needs_both_the_generated_name_and_the_tag():
    def unread():
        raise AssertionError("tags are read only for a name CloudFormation could have given it")

    assert OWN.assets_bucket("my-stack-assetsbucket-a1b2", lambda: _ASSETS_TAGS)
    assert not OWN.assets_bucket("my-stack-assetsbucket-a1b2", lambda: [])
    assert not OWN.assets_bucket("customer-uploads", unread)


@pytest.mark.parametrize(
    "name",
    [
        "/aws/lambda/acme-cost-watchdog",
        "/aws/lambda/acme-first-run-kickoff/stack",
        "/aws/lambda/ops-dashboard-web",
    ],
)
def test_the_log_group_of_an_own_function_is_own(name):
    assert OWN.log_group(name)


@pytest.mark.parametrize(
    "name",
    [
        "/aws/lambda/acme-orders",
        "/aws/lambda/acme-cost-watchdog/other",
        "/custom/acme-cost-watchdog",
        "acme-cost-watchdog",
        "",
    ],
)
def test_any_other_log_group_is_the_customers(name):
    assert not OWN.log_group(name)


def test_the_log_groups_an_earlier_version_left_are_only_the_two_lambda_made():
    """The template points both functions at a group ending in /stack, so nothing writes to these."""
    text = (TEMPLATES / "opsybots-onboarding.yaml").read_text()
    for name in ("empty-findings-bucket", "first-run-kickoff"):
        assert f'LogGroupName: !Sub "/aws/lambda/${{ResourcePrefix}}-{name}/stack"' in text
        assert OWN.unused_log_group(f"/aws/lambda/acme-{name}")
        assert not OWN.unused_log_group(f"/aws/lambda/acme-{name}/stack")
    assert not OWN.unused_log_group("/aws/lambda/acme-cost-watchdog")
    assert not OWN.unused_log_group("/aws/lambda/other-first-run-kickoff")
    assert not OwnResources(ACCT).unused_log_group("/aws/lambda/None-first-run-kickoff")


@pytest.mark.parametrize(
    "arn",
    [
        f"arn:aws:lambda:us-east-1:{ACCT}:function:acme-cost-watchdog",
        f"arn:aws:lambda:us-east-1:{ACCT}:function:ops-dashboard-web:7",
        f"arn:aws:logs:us-east-1:{ACCT}:log-group:/aws/lambda/acme-iam-auditor",
        f"arn:aws:logs:us-east-1:{ACCT}:log-group:/aws/lambda/acme-iam-auditor:*",
        f"arn:aws:iam::{ACCT}:role/acme-dashboard-reader",
        "arn:aws:s3:::acme-agent-findings",
    ],
)
def test_an_arn_that_names_something_either_stack_made_is_own(arn):
    assert OWN.resource(arn)


@pytest.mark.parametrize(
    "arn",
    [
        f"arn:aws:lambda:us-east-1:{ACCT}:function:acme-orders",
        "arn:aws:lambda:us-east-1:444455556666:function:acme-cost-watchdog",
        f"arn:aws:lambda:us-east-1:{ACCT}:layer:acme-cost-watchdog",
        f"arn:aws:logs:us-east-1:{ACCT}:log-group:/app/acme-iam-auditor",
        "arn:aws:iam::444455556666:role/acme-dashboard-reader",
        f"arn:aws:rds:us-east-1:{ACCT}:db:acme-cost-watchdog",
        "arn:aws:s3:::acme-uploads",
        "acme-cost-watchdog",
        "",
    ],
)
def test_any_other_arn_is_the_customers(arn):
    assert not OWN.resource(arn)


def test_an_arn_of_the_assets_bucket_is_own_by_its_tag():
    arn = "arn:aws:s3:::my-stack-assetsbucket-a1b2"
    assert OWN.resource(arn, lambda: _ASSETS_TAGS)
    assert not OWN.resource(arn)


def test_with_nothing_set_no_arn_is_own():
    assert not OwnResources(ACCT).resource(
        f"arn:aws:lambda:us-east-1:{ACCT}:function:acme-cost-watchdog"
    )
