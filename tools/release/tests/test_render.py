# SPDX-License-Identifier: Apache-2.0
import json
from pathlib import Path

import pytest

import render as render_mod
from render import RenderError, mapping_regions, placeholder_arn, render

REPO = Path(__file__).resolve().parents[3]

REGIONS = ["us-east-1", "eu-west-1"]
VERSIONS = {r: f"arn:aws:signer:{r}:111122223333:/signing-profiles/opsybots_release_1/AbCd{i}" for i, r in enumerate(REGIONS)}


def template(regions):
    entries = "".join(f"    {r}:\n      ProfileVersionArn: {placeholder_arn(r)}\n" for r in regions)
    return (
        "AWSTemplateFormatVersion: '2010-09-09'\n"
        "Mappings:\n"
        "  RegionToGeo:\n    us-east-1:\n      Geo: us\n"
        f"  RegionToSigningProfile:\n{entries}"
        "Resources:\n  X:\n    Type: AWS::SNS::Topic\n"
    )


def test_a_correct_render_names_every_pinned_version_and_nothing_else_changes():
    out = render("t.yaml", template(REGIONS), True, REGIONS, VERSIONS)
    assert mapping_regions(out) == VERSIONS
    assert "000000000000" not in out
    assert out.replace(VERSIONS["us-east-1"], placeholder_arn("us-east-1")).replace(
        VERSIONS["eu-west-1"], placeholder_arn("eu-west-1")
    ) == template(REGIONS)


def test_a_missing_region_is_refused():
    with pytest.raises(RenderError, match=r"missing \['eu-west-1'\]"):
        render("t.yaml", template(["us-east-1"]), True, REGIONS, VERSIONS)


def test_an_extra_region_is_refused():
    with pytest.raises(RenderError, match=r"extra \['ap-northeast-1'\]"):
        render("t.yaml", template(REGIONS + ["ap-northeast-1"]), True, REGIONS, VERSIONS)


def test_an_unlisted_template_with_the_mapping_is_refused():
    with pytest.raises(RenderError, match="not in agents.manifest.json signedTemplates"):
        render("t.yaml", template(REGIONS), False, REGIONS, VERSIONS)


def test_a_listed_template_without_the_mapping_is_refused():
    with pytest.raises(RenderError, match="has no RegionToSigningProfile"):
        render("t.yaml", "Resources: {}\n", True, REGIONS, VERSIONS)


def test_a_surviving_placeholder_is_refused():
    text = "Resources:\n  X:\n    Properties:\n      Arn: arn:aws:iam::000000000000:role/x\n"
    with pytest.raises(RenderError, match="still contains 000000000000"):
        render("t.yaml", text, False, REGIONS, VERSIONS)


def test_an_entry_that_is_not_the_placeholder_is_refused():
    text = template(REGIONS).replace(placeholder_arn("eu-west-1"), VERSIONS["eu-west-1"])
    with pytest.raises(RenderError, match="not the placeholder"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_an_unlisted_template_without_the_mapping_passes_through_unchanged():
    text = "Resources:\n  X:\n    Type: AWS::SNS::Topic\n"
    assert render("t.yaml", text, False, REGIONS, VERSIONS) == text


HAND_WRITTEN = "arn:aws:signer:us-east-1:111122223333:/signing-profiles/hand_written/Hand1"


def test_a_duplicated_region_key_with_a_hand_written_first_entry_is_refused():
    text = template(REGIONS).replace(
        "  RegionToSigningProfile:\n",
        f"  RegionToSigningProfile:\n    us-east-1:\n      ProfileVersionArn: {HAND_WRITTEN}\n",
        1,
    )
    with pytest.raises(RenderError, match="does not name exactly the pinned versions"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


@pytest.mark.parametrize("region", ["eu-west-1", "ap-northeast-1"])
def test_an_extra_flow_style_entry_after_the_readable_ones_is_refused(region):
    flow = f"    {region}: {{ProfileVersionArn: arn:aws:signer:{region}:111122223333:/signing-profiles/flow/Flow1}}\n"
    text = template(REGIONS).replace("Resources:\n", flow + "Resources:\n", 1)
    with pytest.raises(RenderError, match="does not name exactly the pinned versions"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_a_second_signing_profile_mapping_later_in_the_file_is_refused():
    text = template(REGIONS) + f"  RegionToSigningProfile:\n    us-east-1:\n      ProfileVersionArn: {HAND_WRITTEN}\n"
    with pytest.raises(RenderError, match="appears more than once"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_a_mapping_that_follows_the_signing_mapping_is_left_unchanged():
    other = (
        "  OtherMap:\n    us-east-1:\n"
        "      ProfileVersionArn: arn:aws:kms:us-east-1:111122223333:key/Other1\n"
    )
    text = template(REGIONS).replace("Resources:\n", other + "Resources:\n", 1)
    out = render("t.yaml", text, True, REGIONS, VERSIONS)
    assert mapping_regions(out) == VERSIONS
    assert out == text.replace(placeholder_arn("us-east-1"), VERSIONS["us-east-1"]).replace(
        placeholder_arn("eu-west-1"), VERSIONS["eu-west-1"]
    )


def test_a_home_region_without_a_pinned_version_is_refused():
    with pytest.raises(RenderError, match="no pinned release profile version"):
        render("t.yaml", template(REGIONS), True, REGIONS, {"us-east-1": VERSIONS["us-east-1"]})


def test_a_pinned_value_that_is_another_regions_signer_arn_is_refused():
    versions = {"us-east-1": VERSIONS["eu-west-1"], "eu-west-1": VERSIONS["eu-west-1"]}
    with pytest.raises(RenderError, match="not a Signer ARN in us-east-1"):
        render("t.yaml", template(REGIONS), True, REGIONS, versions)


def test_an_empty_pinned_value_is_refused():
    versions = {"us-east-1": "", "eu-west-1": VERSIONS["eu-west-1"]}
    with pytest.raises(RenderError, match="not a Signer ARN in us-east-1"):
        render("t.yaml", template(REGIONS), True, REGIONS, versions)


ROGUE = "arn:aws:signer:us-east-1:111122223333:/signing-profiles/rogue/X"


def test_a_following_mapping_holding_a_placeholder_is_refused():
    other = f"  Other:\n    us-east-1:\n      ProfileVersionArn: {placeholder_arn('us-east-1')}\n"
    text = template(REGIONS).replace("Resources:\n", other + "Resources:\n", 1)
    with pytest.raises(RenderError, match="still contains 000000000000"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_a_duplicate_entry_after_a_comment_line_is_refused():
    text = template(REGIONS).replace(
        "Resources:\n",
        f"  # note\n    us-east-1:\n      ProfileVersionArn: {ROGUE}\nResources:\n",
        1,
    )
    with pytest.raises(RenderError, match="not a pinned release profile version"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_a_quoted_profile_version_key_is_refused():
    rogue = "arn:aws:signer:ap-northeast-1:111122223333:/signing-profiles/rogue/X"
    text = template(REGIONS).replace(
        "Resources:\n", f'    ap-northeast-1:\n      "ProfileVersionArn": {rogue}\nResources:\n', 1
    )
    with pytest.raises(RenderError, match="not a pinned release profile version"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_a_second_header_with_a_trailing_comment_is_refused():
    text = template(REGIONS) + f"  RegionToSigningProfile:   # x\n    us-east-1:\n      ProfileVersionArn: {ROGUE}\n"
    with pytest.raises(RenderError, match="appears more than once"):
        render("t.yaml", text, True, REGIONS, VERSIONS)


def test_an_unlisted_template_naming_a_signer_arn_is_refused():
    text = f"Resources:\n  X:\n    Properties:\n      Arn: {ROGUE}\n"
    with pytest.raises(RenderError, match="not a pinned release profile version"):
        render("t.yaml", text, False, REGIONS, VERSIONS)


def test_check_15g_and_render_write_the_same_placeholder(monkeypatch):
    """tools/manifest/check_agents.py (which ships public) and render.py each spell the placeholder out:
    a template check-agents passes is one the release's render reads as the placeholder."""
    monkeypatch.syspath_prepend(str(REPO / "tools" / "manifest"))
    import check_agents

    homes = json.loads((REPO / "agents.manifest.json").read_text())["homeRegions"]
    for region in homes:
        assert check_agents._signing_placeholder_arn(region) == render_mod.placeholder_arn(region)
    assert check_agents.PLACEHOLDER_ACCOUNT == render_mod.PLACEHOLDER_ACCOUNT == "000000000000"
    assert render_mod.placeholder_arn("us-east-1") == "arn:aws:signer:us-east-1:000000000000:/signing-profiles/placeholder/placeholder"
