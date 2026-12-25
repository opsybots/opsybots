# SPDX-License-Identifier: Apache-2.0
"""cfn-lint's pin and settings (customer-edition install package decision 18)."""

import json
import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
HERE = REPO / "tools" / "manifest"
WORKFLOW = REPO / ".github" / "workflows" / "agents-check.yml"


def pin_line(pin: str) -> str:
    """The regex for the compiled file's own line for `pin`: the whole line, so cfn-lint==1.57.1 can
    never be satisfied by cfn-lint==1.57.10 or cfn-lint==1.57.1rc1."""
    return rf"(?m)^{re.escape(pin)}(?: \\)?$"


def test_lint_runs_on_every_template_in_every_home_region():
    cfg = yaml.safe_load((HERE / "cfn-lint.yaml").read_text())
    assert cfg["templates"] == ["cloudformation/*.yaml"]
    assert cfg["regions"] == json.loads((REPO / "agents.manifest.json").read_text())["homeRegions"]


def test_cfn_lint_is_pinned_exactly_with_hashes():
    # The SPDX header is the file's one comment line; the pin is the one thing that is not a comment.
    lines = (HERE / "cfn-lint.requirements.in").read_text().splitlines()
    pins = " ".join(ln for ln in lines if not ln.lstrip().startswith("#")).split()
    assert len(pins) == 1 and re.fullmatch(r"cfn-lint==\d+\.\d+\.\d+", pins[0])
    compiled = (HERE / "cfn-lint.requirements.txt").read_text()
    assert re.search(pin_line(pins[0]), compiled), pins[0]
    for block in re.split(r"\n(?=[a-z0-9])", compiled.split("\n", 2)[-1]):
        if "==" in block:
            assert "--hash=sha256:" in block, block.splitlines()[0]


def test_the_pin_must_match_a_whole_line_of_the_compiled_file():
    compiled = "cfn-lint==1.57.10 \\\n    --hash=sha256:aa\n"
    assert re.search(pin_line("cfn-lint==1.57.1"), compiled) is None
    assert re.search(pin_line("cfn-lint==1.57.1"), "cfn-lint==1.57.1rc1 \\\n") is None
    assert re.search(pin_line("cfn-lint==1.57.1"), "other==1 \\\ncfn-lint==1.57.1 \\\n    --hash=sha256:aa\n")


# The monorepo's own workflows are pruned out of the public export, where this file still ships.
# Skip rather than fail there: the invariant is about THIS repo's CI.
@pytest.mark.skipif(not WORKFLOW.is_file(), reason="this repo's workflows are not present in this checkout (pruned public export)")
def test_ci_installs_it_from_the_hashes_and_runs_it():
    wf = WORKFLOW.read_text()
    assert "--require-hashes -r tools/manifest/cfn-lint.requirements.txt" in wf
    assert "cfn-lint --config-file tools/manifest/cfn-lint.yaml" in wf
