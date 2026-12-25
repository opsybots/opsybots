# SPDX-License-Identifier: Apache-2.0
from __future__ import annotations

import json

import pytest

from practices import Practice, load_practices, load_uncatalogued


def write(tmp_path, obj):
    p = tmp_path / "practices.json"
    p.write_text(json.dumps(obj))
    return p


ONE = {
    "practices": [
        {
            "id": "cloudtrail-all-regions",
            "label": "CloudTrail is recording in every region",
            "why": "Without it there is no record of who changed what.",
            "pillar": "security",
            "checks": [{"agent": "security-scanner", "check": "cloudtrail_posture"}],
            "references": [{"framework": "cis-aws-3.0", "id": "3.1"}],
        }
    ]
}


def test_loads_a_practice(tmp_path):
    (p,) = load_practices(write(tmp_path, ONE))
    assert p.id == "cloudtrail-all-regions"
    assert p.checks[0].agent == "security-scanner"
    assert p.references[0].framework == "cis-aws-3.0"


def test_references_may_be_absent(tmp_path):
    doc = json.loads(json.dumps(ONE))
    del doc["practices"][0]["references"]
    (p,) = load_practices(write(tmp_path, doc))
    assert p.references == ()


def test_rejects_a_practice_with_no_checks(tmp_path):
    """A practice with no backing check can never be anything but not_checked, which is a
    catalog bug rendered as a product state."""
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["checks"] = []
    with pytest.raises(ValueError, match="at least one check"):
        load_practices(write(tmp_path, doc))


def test_rejects_duplicate_practice_ids(tmp_path):
    doc = {"practices": [ONE["practices"][0], ONE["practices"][0]]}
    with pytest.raises(ValueError, match="duplicate"):
        load_practices(write(tmp_path, doc))


def test_rejects_an_em_dash_in_customer_copy(tmp_path):
    """label and why are customer-facing. lib/brief-contract.ts repairs em dashes out of model
    prose; hand-written copy should not reintroduce them."""
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["why"] = "No record of changes — none at all."
    with pytest.raises(ValueError, match="em dash"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_missing_required_field(tmp_path):
    doc = json.loads(json.dumps(ONE))
    del doc["practices"][0]["why"]
    with pytest.raises(ValueError, match="why"):
        load_practices(write(tmp_path, doc))


def test_uncatalogued_parses_entries_and_reasons(tmp_path):
    p = tmp_path / "uncatalogued.txt"
    p.write_text(
        "# comment line\n"
        "\n"
        "cost-watchdog:ds_inventory  inventory only, no best practice to state\n"
        "iam-auditor:groups_inventory  inventory only\n"
    )
    entries = load_uncatalogued(p)
    assert entries["cost-watchdog:ds_inventory"] == "inventory only, no best practice to state"
    assert len(entries) == 2


def test_uncatalogued_requires_a_reason(tmp_path):
    p = tmp_path / "uncatalogued.txt"
    p.write_text("cost-watchdog:ds_inventory\n")
    with pytest.raises(ValueError, match="reason"):
        load_uncatalogued(p)


def test_uncatalogued_one_space_then_a_reason_with_a_double_space(tmp_path):
    """A contributor who types one space, in a reason whose prose happens to contain a double
    space later (two spaces after a full stop), must not get a garbage key. Splitting on the
    first whitespace RUN, not on a literal two-space separator, is what makes this the correct
    key instead of a silently-corrupted one."""
    p = tmp_path / "uncatalogued.txt"
    p.write_text("cost-watchdog:ds_inventory inventory only.  Extra detail here.\n")
    entries = load_uncatalogued(p)
    assert entries == {"cost-watchdog:ds_inventory": "inventory only.  Extra detail here."}


def test_uncatalogued_rejects_a_key_with_internal_whitespace(tmp_path):
    p = tmp_path / "uncatalogued.txt"
    p.write_text("cost-watchdog: ds_inventory  inventory only\n")
    with pytest.raises(ValueError, match="expected"):
        load_uncatalogued(p)


def test_uncatalogued_tab_separator_works(tmp_path):
    p = tmp_path / "uncatalogued.txt"
    p.write_text("cost-watchdog:ds_inventory\tinventory only\n")
    entries = load_uncatalogued(p)
    assert entries == {"cost-watchdog:ds_inventory": "inventory only"}


def test_rejects_a_non_string_why(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["why"] = 123
    with pytest.raises(ValueError, match="why"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_check_entry_that_is_not_a_dict(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["checks"] = ["security-scanner:cloudtrail_posture"]
    with pytest.raises(ValueError, match="malformed check entry"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_check_entry_missing_agent(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["checks"] = [{"check": "cloudtrail_posture"}]
    with pytest.raises(ValueError, match="malformed check entry"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_check_entry_missing_check(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["checks"] = [{"agent": "security-scanner"}]
    with pytest.raises(ValueError, match="malformed check entry"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_reference_missing_framework(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["references"] = [{"id": "3.1"}]
    with pytest.raises(ValueError, match="malformed reference"):
        load_practices(write(tmp_path, doc))


def test_rejects_a_reference_missing_id(tmp_path):
    doc = json.loads(json.dumps(ONE))
    doc["practices"][0]["references"] = [{"framework": "cis-aws-3.0"}]
    with pytest.raises(ValueError, match="malformed reference"):
        load_practices(write(tmp_path, doc))


def test_the_real_catalog_loads():
    """The committed files must always parse, whatever else is being changed."""
    load_practices()
    load_uncatalogued()
