# SPDX-License-Identifier: Apache-2.0
"""Turn the dashboard template into the one-off template that adopts an existing agents stack.

A stack that already runs its own agents stack can take it over as the dashboard's nested
AgentsStack with a CloudFormation resource import, instead of creating a second one. An import may
not change any other resource, output or the description, and it needs DeletionPolicy Retain on the
imported resource. So this tool:

  * drops every `Fn::If` on ScansThisAccount (false branch AWS::NoValue) outside AgentsStack, which
    flipping the condition would otherwise change, and every resource and output other than
    AgentsStack that exists only under it, which an import cannot create. A condition counts as
    ScansThisAccount when it is an `Fn::And` with ScansThisAccount (or another such condition) among
    its operands, since it cannot hold without it (AlertsThisAccount, for one);
  * sets AgentsStack's DeletionPolicy to Retain (the next ordinary update restores the template's);
  * writes JSON template syntax, because the import template is uploaded as JSON.

Everything else is copied exactly as CloudFormation parsed the YAML, `!GetAtt X.Y` included, which
stays the string "X.Y". CloudFormation compares an import template with the running stack's as
written, not by meaning: rewriting GetAtt as the list ["X", "Y"], which means the same, made it
refuse the import, first for the outputs and then for every resource that used or followed one
(found by rehearsing the import against a real stack).

One ordinary update after the import puts the dropped properties back.

Usage: python3 import_template.py <rendered dashboard template> <out.json>
"""

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "manifest"))
from gen_footprint import load_cfn  # noqa: E402

CONDITION = "ScansThisAccount"
STACK = "AgentsStack"
NO_VALUE = {"Ref": "AWS::NoValue"}


def scan_conditions(conditions: dict) -> set[str]:
    """ScansThisAccount and every condition that cannot hold without it: an `Fn::And` with one of
    them among its operands, to any depth."""
    found = {CONDITION}
    grew = True
    while grew:
        grew = False
        for name, expr in conditions.items():
            if name in found or not (isinstance(expr, dict) and "Fn::And" in expr):
                continue
            operands = expr["Fn::And"]
            # `Fn::Condition` as the YAML short form loads, `Condition` as JSON writes it.
            if any(
                isinstance(o, dict) and (o.get("Fn::Condition") or o.get("Condition")) in found
                for o in operands
            ):
                found.add(name)
                grew = True
    return found


def _is_optional_if(node, gated: set[str]) -> bool:
    if not (isinstance(node, dict) and len(node) == 1 and "Fn::If" in node):
        return False
    args = node["Fn::If"]
    return isinstance(args, list) and len(args) == 3 and args[0] in gated and args[2] == NO_VALUE


def _convert(node, gated: set[str]):
    """JSON template syntax, and the optional Ifs on the `gated` conditions removed (none when it is
    empty).

    Only `Fn::Condition`, the YAML short form's key, is renamed; every other node is copied as is.
    """
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if _is_optional_if(value, gated):
                continue
            if key == "Fn::Condition":
                out["Condition"] = _convert(value, gated)
            else:
                out[key] = _convert(value, gated)
        return out
    if isinstance(node, list):
        return [_convert(item, gated) for item in node if not _is_optional_if(item, gated)]
    return node


def import_template(text: str) -> dict:
    template = load_cfn(text)
    resources = template.get("Resources") or {}
    if STACK not in resources:
        raise ValueError(f"the template has no {STACK} resource to import")
    gated = scan_conditions(template.get("Conditions") or {})
    # AgentsStack is converted on its own so the condition's own Ifs inside it are kept.
    agents = _convert(resources[STACK], set())
    agents["DeletionPolicy"] = "Retain"
    out = _convert({k: v for k, v in template.items() if k not in ("Resources", "Outputs")}, gated)
    out["Resources"] = {
        name: agents if name == STACK else _convert(body, gated)
        for name, body in resources.items()
        if name == STACK or body.get("Condition") not in gated
    }
    if "Outputs" in template:
        out["Outputs"] = {
            name: _convert(body, gated)
            for name, body in template["Outputs"].items()
            if body.get("Condition") not in gated
        }
    return out


def main(argv: list[str]) -> int:
    if len(argv) != 3:
        print("usage: import_template.py <rendered dashboard template> <out.json>", file=sys.stderr)
        return 2
    rendered = import_template(Path(argv[1]).read_text())
    body = json.dumps(rendered, indent=1)
    Path(argv[2]).write_text(body)
    print(len(body.encode()))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
