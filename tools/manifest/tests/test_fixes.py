# SPDX-License-Identifier: BUSL-1.1
from __future__ import annotations

import json

import pytest

from fixes import load_fixes

AWS = {
    "id": "cw-ebs-unattached",
    "kind": "aws",
    "steps": ["Open Volumes and filter State = Available.", "Delete the volume."],
    "caveats": "A volume detached during a stop/start cycle looks identical to an abandoned one.",
}


def write(tmp_path, *entries):
    p = tmp_path / "fixes.json"
    p.write_text(json.dumps({"fixes": list(entries)}))
    return p


def test_loads_an_aws_entry(tmp_path):
    (fix,) = load_fixes(write(tmp_path, AWS))
    assert fix.id == "cw-ebs-unattached"
    assert fix.kind == "aws"
    assert fix.steps == (
        "Open Volumes and filter State = Available.",
        "Delete the volume.",
    )
    assert fix.caveats == AWS["caveats"]


def test_loads_an_opsybots_entry(tmp_path):
    bad = {**AWS, "kind": "opsybots"}
    (fix,) = load_fixes(write(tmp_path, bad))
    assert fix.kind == "opsybots"


def test_caveats_is_optional(tmp_path):
    bare = {k: v for k, v in AWS.items() if k != "caveats"}
    (fix,) = load_fixes(write(tmp_path, bare))
    assert fix.caveats is None


def test_rejects_an_unknown_kind(tmp_path):
    bad = {**AWS, "kind": "magic"}
    with pytest.raises(ValueError, match="unknown kind"):
        load_fixes(write(tmp_path, bad))


def test_rejects_the_removed_informational_kind(tmp_path):
    # `informational` existed only to satisfy a coverage gate that required every finding type
    # to carry an entry. That gate is gone, and a finding with nothing to fix now simply has no
    # entry at all, so `informational` is just another unknown kind.
    bad = {**AWS, "kind": "informational"}
    with pytest.raises(ValueError, match="unknown kind"):
        load_fixes(write(tmp_path, bad))


def test_rejects_a_missing_steps_list(tmp_path):
    bad = {k: v for k, v in AWS.items() if k != "steps"}
    with pytest.raises(ValueError, match="steps"):
        load_fixes(write(tmp_path, bad))


def test_rejects_an_empty_steps_list(tmp_path):
    bad = {**AWS, "steps": []}
    with pytest.raises(ValueError, match="steps"):
        load_fixes(write(tmp_path, bad))


def test_rejects_more_than_eight_steps(tmp_path):
    bad = {**AWS, "steps": [f"step {i}" for i in range(9)]}
    with pytest.raises(ValueError, match="at most 8 steps"):
        load_fixes(write(tmp_path, bad))


def test_rejects_an_em_dash_in_a_step(tmp_path):
    bad = {**AWS, "steps": ["Open the console — then look."]}
    with pytest.raises(ValueError, match="em dash"):
        load_fixes(write(tmp_path, bad))


def test_rejects_an_em_dash_in_caveats(tmp_path):
    bad = {**AWS, "caveats": "Check CloudTrail — it will tell you."}
    with pytest.raises(ValueError, match="em dash"):
        load_fixes(write(tmp_path, bad))


def test_rejects_an_empty_caveats_string(tmp_path):
    bad = {**AWS, "caveats": "   "}
    with pytest.raises(ValueError, match="caveats"):
        load_fixes(write(tmp_path, bad))


def test_rejects_duplicate_ids(tmp_path):
    with pytest.raises(ValueError, match="duplicate fix ids"):
        load_fixes(write(tmp_path, AWS, AWS))


def test_rejects_a_missing_fixes_list(tmp_path):
    p = tmp_path / "fixes.json"
    p.write_text(json.dumps({"nope": []}))
    with pytest.raises(ValueError, match="'fixes' list"):
        load_fixes(p)


def test_rejects_a_non_dict_entry(tmp_path):
    # A bare string (or any non-dict) in the "fixes" list must raise ValueError, the same clean
    # failure every other malformed entry gets. Before the isinstance guard, raw.get("id") raised
    # AttributeError instead, which escapes check_agents.py Check 2d's
    # `except (ValueError, OSError)` and crashes `make check-agents` with a traceback rather than
    # the "fixes.json is invalid" message the check is designed to produce.
    p = tmp_path / "fixes.json"
    p.write_text(json.dumps({"fixes": ["not-a-dict"]}))
    with pytest.raises(ValueError, match="must be an object"):
        load_fixes(p)
