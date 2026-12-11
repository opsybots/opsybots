# SPDX-License-Identifier: BUSL-1.1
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
    source = []
    _walk(load_cfn(SOURCE), lambda k, v: source.append(v) if k == "Fn::GetAtt" else None)
    out = []
    _walk(import_template(SOURCE), lambda k, v: out.append(v) if k == "Fn::GetAtt" else None)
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

