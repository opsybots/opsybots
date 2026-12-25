# SPDX-License-Identifier: Apache-2.0
"""The one-off template that adopts an existing agents stack as the dashboard's nested AgentsStack."""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
sys.path.insert(0, str(REPO / "tools" / "release"))
from gen_footprint import load_cfn  # noqa: E402
from import_template import import_template  # noqa: E402

SOURCE = (REPO / "cloudformation" / "opsybots-dashboard.yaml").read_text()

JSON_INTRINSICS = {
    "Fn::And", "Fn::Base64", "Fn::Cidr", "Fn::Equals", "Fn::FindInMap", "Fn::GetAtt",
    "Fn::GetAZs", "Fn::If", "Fn::ImportValue", "Fn::Join", "Fn::Not", "Fn::Or", "Fn::Select",
    "Fn::Split", "Fn::Sub",
}  # fmt: skip
# Fn::Contains is a Rules function, valid in a JSON template; the template uses it in its Rules.
JSON_INTRINSICS.add("Fn::Contains")


def _walk(node, fn):
    if isinstance(node, dict):
        for key, value in node.items():
            fn(key, value)
            _walk(value, fn)
    elif isinstance(node, list):
        for item in node:
            _walk(item, fn)


def _normalised(node):
    """Only the Condition key the import renames, so a diff shows every other change, form included.

    CloudFormation compares an import template with the running stack's as written: a node that
    means the same but is written differently (GetAtt as a list rather than "X.Y") is a change to
    it, and the import is refused. So nothing else is normalised here.
    """
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if key == "Fn::Condition":
                out["Condition"] = _normalised(value)
            else:
                out[key] = _normalised(value)
        return out
    if isinstance(node, list):
        return [_normalised(i) for i in node]
    return node


def _differences(a, b, path=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            where = f"{path}.{key}" if path else key
            if key not in a or key not in b:
                out.append(where)
            else:
                out += _differences(a[key], b[key], where)
        return out
    if a != b:
        return [path]
    return []


def test_the_repository_template_loses_only_this_account():
    before = _normalised(load_cfn(SOURCE))
    after = import_template(SOURCE)
    assert sorted(_differences(before, after)) == [
        "Resources.AgentsStack.DeletionPolicy",
        # The alarm email's subscription to this account's findings key alert, and Install's wait on
        # it: both exist only when this account is scanned, so the running stack has neither.
        "Resources.FindingsKeyAlertEmail",
        "Resources.Install.Properties.FindingsKeyAlert",
        "Resources.Install.Properties.ThisAccount",
        "Resources.Prepare.Properties.ThisAccount",
    ]
    assert after["Resources"]["AgentsStack"]["DeletionPolicy"] == "Retain"


def _synthetic(agents=True):
    template = {
        "Conditions": {"ScansThisAccount": {"Fn::Equals": ["a", "b"]}},
        "Resources": {
            "Other": {
                "Type": "AWS::X::Y",
                "Properties": {
                    "Gone": {"Fn::If": ["ScansThisAccount", {"K": "v"}, {"Ref": "AWS::NoValue"}]},
                    "Items": [
                        "keep",
                        {"Fn::If": ["ScansThisAccount", "x", {"Ref": "AWS::NoValue"}]},
                        {"Fn::If": ["Elsewhere", "y", {"Ref": "AWS::NoValue"}]},
                    ],
                    "Stays": {"Fn::If": ["ScansThisAccount", "a", "b"]},
                },
            },
        },
    }
    if agents:
        template["Resources"]["AgentsStack"] = {
            "Type": "AWS::CloudFormation::Stack",
            "Condition": "ScansThisAccount",
            "DeletionPolicy": "RetainExceptOnCreate",
            "Properties": {
                "P": {"Fn::If": ["ScansThisAccount", "in", {"Ref": "AWS::NoValue"}]},
            },
        }
    return template


def _render(template):
    return json.dumps(template)


def test_an_if_in_a_list_is_removed_and_an_unrelated_if_stays():
    out = import_template(_render(_synthetic()))
    props = out["Resources"]["Other"]["Properties"]
    assert "Gone" not in props
    assert props["Items"] == [
        "keep",
        {"Fn::If": ["Elsewhere", "y", {"Ref": "AWS::NoValue"}]},
    ]
    # A false branch that is not NoValue is not an optional property: it stays.
    assert props["Stays"] == {"Fn::If": ["ScansThisAccount", "a", "b"]}
    # Inside AgentsStack the condition is the stack's own business.
    agents = out["Resources"]["AgentsStack"]
    assert agents["Properties"]["P"]["Fn::If"][0] == "ScansThisAccount"
    assert agents["DeletionPolicy"] == "Retain"


def test_what_exists_only_when_scanning_is_dropped_and_nothing_else():
    # An import cannot create a resource, and the running stack (Scan this account no) never had one
    # that exists only under ScansThisAccount, or under a condition that cannot hold without it.
    template = _synthetic()
    template["Conditions"].update({
        "Both": {"Fn::And": [{"Fn::Condition": "ScansThisAccount"}, {"Fn::Equals": ["c", "d"]}]},
        "Deeper": {"Fn::And": [{"Fn::Equals": ["e", "f"]}, {"Fn::Condition": "Both"}]},
        "Either": {"Fn::Or": [{"Fn::Condition": "ScansThisAccount"}, {"Fn::Equals": ["g", "h"]}]},
    })
    for name in ("Scans", "Both", "Deeper", "Either"):
        condition = "ScansThisAccount" if name == "Scans" else name
        template["Resources"][f"Under{name}"] = {"Type": "AWS::X::Y", "Condition": condition}
    template["Resources"]["Other"]["Properties"]["Waits"] = [
        {"Ref": "UnderEither"},
        {"Fn::If": ["Both", {"Ref": "UnderBoth"}, {"Ref": "AWS::NoValue"}]},
    ]
    template["Outputs"] = {
        "Kept": {"Value": "k"},
        "Dropped": {"Condition": "Deeper", "Value": "d"},
    }
    out = import_template(_render(template))
    # An Fn::Or holds without ScansThisAccount, so it may already exist: it stays.
    assert sorted(out["Resources"]) == ["AgentsStack", "Other", "UnderEither"]
    assert out["Resources"]["Other"]["Properties"]["Waits"] == [{"Ref": "UnderEither"}]
    assert list(out["Outputs"]) == ["Kept"]
    assert out["Conditions"] == _normalised(template["Conditions"])


def test_every_intrinsic_key_is_a_json_template_name():
    out = import_template(SOURCE)
    keys = []
    _walk(out, lambda k, v: keys.append(k))
    assert {k for k in keys if k.startswith("Fn::")} <= JSON_INTRINSICS
    assert "Fn::Condition" not in keys
    assert "Condition" in keys


def test_getatt_stays_as_written():
    # The rehearsal's import was refused while GetAtt was rewritten as a list: "you cannot modify
    # or add [Outputs]", then every resource that used one. Kept as the string, it imported.
    imported = import_template(SOURCE)
    kept = load_cfn(SOURCE)
    # Less what the import drops whole, which an import could not create.
    kept["Resources"] = {k: v for k, v in kept["Resources"].items() if k in imported["Resources"]}
    source = []
    _walk(kept, lambda k, v: source.append(v) if k == "Fn::GetAtt" else None)
    out = []
    _walk(imported, lambda k, v: out.append(v) if k == "Fn::GetAtt" else None)
    assert source and all(isinstance(v, str) for v in source)
    assert sorted(out) == sorted(source)
    assert import_template(SOURCE)["Outputs"] == load_cfn(SOURCE)["Outputs"]
    template = _synthetic()
    template["Resources"]["Other"]["Properties"]["G"] = {"Fn::GetAtt": "A.B.C"}
    template["Resources"]["Other"]["Properties"]["L"] = {"Fn::GetAtt": ["A", "B"]}
    props = import_template(_render(template))["Resources"]["Other"]["Properties"]
    assert props["G"] == {"Fn::GetAtt": "A.B.C"}
    assert props["L"] == {"Fn::GetAtt": ["A", "B"]}


def test_a_template_without_an_agents_stack_is_refused():
    with pytest.raises(ValueError, match="AgentsStack"):
        import_template(_render(_synthetic(agents=False)))

