# SPDX-License-Identifier: BUSL-1.1
"""Every function in the agents template logs to a group the stack owns, with retention.

A function whose group the stack does not declare writes to /aws/lambda/<function name>, which Lambda
creates itself on the first invocation with no retention, and which outlives the stack. Cost Watchdog
reports exactly that as a group that never expires."""

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

TEMPLATE = load_cfn((REPO / "cloudformation" / "opsybots-onboarding.yaml").read_text())
RESOURCES = TEMPLATE["Resources"]
FUNCTIONS = {k: v for k, v in RESOURCES.items() if v["Type"] == "AWS::Lambda::Function"}
LOG_GROUPS = {k: v for k, v in RESOURCES.items() if v["Type"] == "AWS::Logs::LogGroup"}

# The two non-agent functions existed, invoked, before their groups did, so Lambda already holds
# /aws/lambda/<function name> on every older stack and a group of that name fails the update.
HELPERS = {
    "EmptyBucketFunction": "EmptyBucketLogGroup",
    "FirstRunKickoffFunction": "FirstRunKickoffLogGroup",
}


def _sub(value) -> str:
    assert isinstance(value, dict) and set(value) == {"Fn::Sub"}, value
    assert isinstance(value["Fn::Sub"], str), value
    return value["Fn::Sub"]


def _group_of(name: str, fn: dict) -> str:
    """The logical id of the group this function writes to, or a failure naming the gap."""
    logging = fn["Properties"].get("LoggingConfig")
    if logging is not None:
        ref = logging.get("LogGroup")
        assert isinstance(ref, dict) and set(ref) == {"Ref"}, f"{name}: LoggingConfig.LogGroup is not a Ref"
        return ref["Ref"]
    default = "/aws/lambda/" + _sub(fn["Properties"]["FunctionName"])
    matches = [k for k, g in LOG_GROUPS.items() if _sub(g["Properties"]["LogGroupName"]) == default]
    assert matches, f"{name}: no group named {default} and no LoggingConfig"
    return matches[0]


@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_every_function_logs_to_a_stack_group_with_retention(name):
    fn = FUNCTIONS[name]
    group_id = _group_of(name, fn)
    group = LOG_GROUPS[group_id]
    assert group["Properties"]["RetentionInDays"] == 30, group_id
    # A conditional function must not outlive its group, nor an unconditional one lose it.
    assert group.get("Condition") == fn.get("Condition"), group_id


@pytest.mark.parametrize("fn_id,group_id", sorted(HELPERS.items()))
def test_the_helper_groups_avoid_the_name_lambda_already_created(fn_id, group_id):
    fn = FUNCTIONS[fn_id]
    assert fn["Properties"]["LoggingConfig"] == {"LogGroup": {"Ref": group_id}}
    name = _sub(LOG_GROUPS[group_id]["Properties"]["LogGroupName"])
    function_name = _sub(fn["Properties"]["FunctionName"])
    assert name != f"/aws/lambda/{function_name}"
    # A function name cannot hold a slash, so Lambda never creates a group with one past the prefix.
    assert "/" in name.removeprefix("/aws/lambda/")
    # The pre-release canary deploys this template and may manage only /aws/lambda/<its prefix>-* log
    # groups; the stack's prefix stands in for that one.
    assert name.startswith("/aws/lambda/${ResourcePrefix}-")


def test_every_group_is_used():
    used = {_group_of(name, fn) for name, fn in FUNCTIONS.items()}
    assert used == set(LOG_GROUPS)
