# SPDX-License-Identifier: Apache-2.0
"""Every function in the agents template logs to a group the stack owns, with retention, and no
function in either template can create a log group.

A function whose group the stack does not declare writes to /aws/lambda/<function name>, which Lambda
creates itself on the first invocation with no retention, and which outlives the stack. Cost Watchdog
reports exactly that as a group that never expires.

A function whose role may create log groups brings its own group back after the stack deletes it:
Lambda delivers logs late, as that role, and creates the group when it is gone. The group then has no
retention and no owner, and the next stack with the same prefix is refused because the name is taken."""

import fnmatch
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

TEMPLATE = load_cfn((REPO / "cloudformation" / "opsybots-onboarding.yaml").read_text())
RESOURCES = TEMPLATE["Resources"]
DASHBOARD = load_cfn((REPO / "cloudformation" / "opsybots-dashboard.yaml").read_text())["Resources"]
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


# ---- no function may bring its group back after the stack deletes it ------------------------------

TEMPLATES = {"onboarding": RESOURCES, "dashboard": DASHBOARD}
EVERY_FUNCTION = [
    (template, name)
    for template, resources in TEMPLATES.items()
    for name, resource in sorted(resources.items())
    if resource["Type"] == "AWS::Lambda::Function"
]


def _list(value) -> list:
    return value if isinstance(value, list) else [value]


def _statements(role: dict):
    """Every statement in the role's inline policies. A conditional one counts in both its branches."""
    pending = [s for p in role["Properties"].get("Policies", []) for s in _list(p["PolicyDocument"]["Statement"])]
    while pending:
        statement = pending.pop(0)
        if "Fn::If" in statement:
            pending += statement["Fn::If"][1:]
        elif statement != {"Ref": "AWS::NoValue"}:
            yield statement


def _allows(statement: dict, action: str) -> bool:
    """Whether an Allow covers the action, on any resource. IAM matches actions without regard to case."""

    def named(patterns) -> bool:
        return any(fnmatch.fnmatchcase(action.lower(), p.lower()) for p in _list(patterns))

    if statement["Effect"] != "Allow":
        return False
    return named(statement["Action"]) if "Action" in statement else not named(statement["NotAction"])


def _ways_to_create_a_group(role: dict) -> list:
    """What in the role could let Lambda create a log group as it. A managed policy counts whatever its
    name: this test cannot read it, and AWS's own basic execution policy is the one that did."""
    return _list(role["Properties"].get("ManagedPolicyArns", [])) + [
        s for s in _statements(role) if _allows(s, "logs:CreateLogGroup")
    ]


def _role_of(resources: dict, name: str) -> dict:
    ref = resources[name]["Properties"]["Role"]["Fn::GetAtt"]
    role_id, attribute = ref.split(".") if isinstance(ref, str) else ref
    assert attribute == "Arn", name
    return resources[role_id]


@pytest.mark.parametrize("template,name", EVERY_FUNCTION)
def test_no_function_can_recreate_its_group_after_the_stack_deletes_it(template, name):
    assert _ways_to_create_a_group(_role_of(TEMPLATES[template], name)) == []


@pytest.mark.parametrize("name", sorted(FUNCTIONS))
def test_every_function_may_write_to_its_own_group_and_no_other(name):
    grants = [
        s for s in _statements(_role_of(RESOURCES, name))
        if _allows(s, "logs:CreateLogStream") or _allows(s, "logs:PutLogEvents")
    ]
    group = _sub(LOG_GROUPS[_group_of(name, FUNCTIONS[name])]["Properties"]["LogGroupName"])
    assert grants == [{
        "Sid": "WriteOwnLogs",
        "Effect": "Allow",
        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
        "Resource": {"Fn::Sub": "arn:aws:logs:${AWS::Region}:${AWS::AccountId}:log-group:" + group + ":*"},
    }]


@pytest.mark.parametrize("template", sorted(TEMPLATES))
def test_no_policy_reaches_a_role_from_outside_it(template):
    """The tests above read what each role carries; a policy declared on its own would escape them."""
    kinds = {r["Type"] for r in TEMPLATES[template].values()}
    assert not kinds & {"AWS::IAM::Policy", "AWS::IAM::RolePolicy", "AWS::IAM::ManagedPolicy"}


def _role(statement=None, **properties) -> dict:
    policies = [{"PolicyName": "p", "PolicyDocument": {"Statement": [statement]}}] if statement else []
    return {"Properties": {"Policies": policies, **properties}}


@pytest.mark.parametrize("role", [
    _role(ManagedPolicyArns=["arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"]),
    _role({"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "*"}),
    _role({"Effect": "Allow", "Action": ["s3:GetObject", "logs:createloggroup"], "Resource": "*"}),
    _role({"Effect": "Allow", "Action": ["logs:Create*"], "Resource": "*"}),
    _role({"Effect": "Allow", "Action": "logs:*", "Resource": "*"}),
    _role({"Effect": "Allow", "Action": "*", "Resource": "*"}),
    _role({"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}),
    _role({"Fn::If": ["C", {"Effect": "Allow", "Action": "logs:*", "Resource": "*"}, {"Ref": "AWS::NoValue"}]}),
])
def test_the_check_sees_each_way_a_role_could_create_a_group(role):
    assert _ways_to_create_a_group(role)


@pytest.mark.parametrize("role", [
    _role(),
    _role({"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:Describe*"], "Resource": "*"}),
    _role({"Effect": "Deny", "Action": "logs:CreateLogGroup", "Resource": "*"}),
    _role({"Effect": "Allow", "NotAction": "logs:*", "Resource": "*"}),
])
def test_the_check_passes_a_role_that_cannot(role):
    assert _ways_to_create_a_group(role) == []
