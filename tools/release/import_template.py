# SPDX-License-Identifier: BUSL-1.1
"""Turn the dashboard template into the one-off template that adopts an existing agents stack.

A stack that already runs its own agents stack can take it over as the dashboard's nested
AgentsStack with a CloudFormation resource import, instead of creating a second one. An import may
not change any other resource, output or the description, and it needs DeletionPolicy Retain on the
imported resource. So this tool:

  * drops every `Fn::If` on ScansThisAccount (false branch AWS::NoValue) outside AgentsStack, which
    flipping the condition would otherwise change;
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


def _is_optional_if(node) -> bool:
    if not (isinstance(node, dict) and len(node) == 1 and "Fn::If" in node):
        return False
    args = node["Fn::If"]
    return isinstance(args, list) and len(args) == 3 and args[0] == CONDITION and args[2] == NO_VALUE


def _convert(node, drop_optional=True):
    """JSON template syntax, and (unless told otherwise) the optional Ifs on the condition removed.

    Only `Fn::Condition`, the YAML short form's key, is renamed; every other node is copied as is.
    """
    if isinstance(node, dict):
        out = {}
        for key, value in node.items():
            if drop_optional and _is_optional_if(value):
                continue
            if key == "Fn::Condition":
                out["Condition"] = _convert(value, drop_optional)
            else:
                out[key] = _convert(value, drop_optional)
        return out
    if isinstance(node, list):
        return [
            _convert(item, drop_optional)
            for item in node
            if not (drop_optional and _is_optional_if(item))
        ]
    return node


def import_template(text: str) -> dict:
    template = load_cfn(text)
    resources = template.get("Resources") or {}
    if STACK not in resources:
        raise ValueError(f"the template has no {STACK} resource to import")
    # AgentsStack is converted on its own so the condition's own Ifs inside it are kept.
    agents = _convert(resources[STACK], drop_optional=False)
    agents["DeletionPolicy"] = "Retain"
    out = _convert({k: v for k, v in template.items() if k != "Resources"})
    out["Resources"] = {
        name: agents if name == STACK else _convert(body) for name, body in resources.items()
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
