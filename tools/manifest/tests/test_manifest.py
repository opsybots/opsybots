# SPDX-License-Identifier: Apache-2.0
import json
import pytest
from manifest import load_manifest, agent_ids, id_to_package, Manifest


def _write(tmp_path, data):
    p = tmp_path / "agents.manifest.json"
    p.write_text(json.dumps(data))
    return p


def _good():
    return {
        "artifactVersion": "v0.8.0",
        "homeRegions": ["us-east-1", "us-west-2"],
        "agents": [
            {"id": "cost-watchdog", "package": "cost_watchdog", "label": "Cost Watchdog",
             "pillar": "cost", "cfnParam": "DeployCostWatchdog", "usesBedrock": True, "onboardable": True},
            {"id": "drift-watcher", "package": "drift_watcher", "label": "Drift Watcher",
             "pillar": "operations", "cfnParam": "DeployDriftWatcher", "usesBedrock": False, "onboardable": True},
        ],
    }


def test_loads_real_repo_manifest():
    m = load_manifest()  # the committed agents.manifest.json
    # Version-agnostic: pinning a specific version here breaks on every release bump.
    assert m.artifact_version.startswith("v")
    assert "cost-watchdog" in agent_ids(m)
    assert id_to_package(m)["drift-watcher"] == "drift_watcher"


def test_load_parses_fields(tmp_path):
    m = load_manifest(_write(tmp_path, _good()))
    assert isinstance(m, Manifest)
    assert agent_ids(m) == ["cost-watchdog", "drift-watcher"]
    assert m.home_regions == ("us-east-1", "us-west-2")
    assert m.agents[1].uses_bedrock is False
    assert m.agents[0].cfn_param == "DeployCostWatchdog"


def test_missing_field_rejected(tmp_path):
    data = _good()
    del data["agents"][0]["pillar"]
    with pytest.raises(ValueError, match="pillar"):
        load_manifest(_write(tmp_path, data))


def test_duplicate_id_rejected(tmp_path):
    data = _good()
    data["agents"][1]["id"] = "cost-watchdog"
    with pytest.raises(ValueError, match="duplicate"):
        load_manifest(_write(tmp_path, data))


def test_missing_home_regions_rejected(tmp_path):
    data = _good()
    del data["homeRegions"]
    with pytest.raises(ValueError, match="homeRegions"):
        load_manifest(_write(tmp_path, data))


# --- scanModes (#310, disarmed by #359) -------------------------------------------------------
# The parsing stays generic, but NO agent declares scanModes any more. security-scanner was the
# only one that ever did, and its tier split was removed because the dashboard's read path
# collapses an agent to its newest run per region regardless of what that run covered, so the
# narrow daily pass masked the broad weekly one. The shape tests below still guard the parser;
# the first test guards the far more important property, that the field stays unused.


def test_no_agent_declares_scan_modes():
    # Against the REAL manifest, not a fixture. Declaring modes here is what re-enables the
    # dashboard's tiered branch, and the read path that made that a defect is unchanged: see
    # tools/dashboard/lib/agent-scan-modes.test.ts before adding one.
    real = load_manifest()
    assert {a.id for a in real.agents if a.scan_modes} == set()


def test_scan_modes_round_trips_in_declared_order(tmp_path):
    data = _good()
    data["agents"][0]["scanModes"] = ["tier1", "full"]
    m = load_manifest(_write(tmp_path, data))
    # Order is meaningful: the dashboard renders the tiers in it, cheapest first.
    assert m.agents[0].scan_modes == ("tier1", "full")


def test_a_single_scan_mode_is_rejected(tmp_path):
    # A one-entry list yields a "split" of one row and a Run Now offering no choice, which is
    # strictly worse than omitting the field. Fail closed rather than render that.
    data = _good()
    data["agents"][0]["scanModes"] = ["full"]
    with pytest.raises(ValueError, match="omit scanModes"):
        load_manifest(_write(tmp_path, data))


def test_duplicate_scan_modes_are_rejected(tmp_path):
    data = _good()
    data["agents"][0]["scanModes"] = ["tier1", "tier1"]
    with pytest.raises(ValueError, match="duplicates"):
        load_manifest(_write(tmp_path, data))


def test_non_string_scan_modes_are_rejected(tmp_path):
    data = _good()
    data["agents"][0]["scanModes"] = ["tier1", 2]
    with pytest.raises(ValueError, match="non-empty strings"):
        load_manifest(_write(tmp_path, data))


def test_an_empty_scan_mode_string_is_rejected(tmp_path):
    # "" would reach the invoke payload as mode="", select an empty scan plan, and write a
    # successful zero-finding run indistinguishable from a clean account.
    data = _good()
    data["agents"][0]["scanModes"] = ["tier1", ""]
    with pytest.raises(ValueError, match="non-empty strings"):
        load_manifest(_write(tmp_path, data))


def test_signed_templates_default_to_empty_and_round_trip(tmp_path):
    assert load_manifest(_write(tmp_path, _good())).signed_templates == ()
    data = _good()
    data["signedTemplates"] = ["cloudformation/opsybots-onboarding.yaml"]
    assert load_manifest(_write(tmp_path, data)).signed_templates == ("cloudformation/opsybots-onboarding.yaml",)


@pytest.mark.parametrize(
    "bad",
    [
        ["opsybots-onboarding.yaml"],
        ["cloudformation/x.json"],
        ["cloudformation/x.yaml", "cloudformation/x.yaml"],
        "cloudformation/x.yaml",
        # Iterating a dict gives its keys, each a good path: only the list check refuses it.
        {"cloudformation/x.yaml": True},
        ["cloudformation/../x.yaml"],
        ["cloudformation/sub/x.yaml"],
        ["cloudformation/.yaml"],
        ["cloudformation/.x.yaml"],
    ],
    ids=["no-directory", "not-yaml", "twice", "a-string", "a-dict", "dot-dot", "a-subdirectory", "no-name", "a-dotfile"],
)
def test_signed_templates_must_be_unique_template_paths(tmp_path, bad):
    data = _good()
    data["signedTemplates"] = bad
    with pytest.raises(ValueError, match="signedTemplates"):
        load_manifest(_write(tmp_path, data))
