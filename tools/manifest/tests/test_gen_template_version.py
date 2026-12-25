# SPDX-License-Identifier: Apache-2.0
"""gen_template_version.py: the dashboard template's per-release lines (customer-edition install
package spec 4.4)."""

import json
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(REPO / "tools" / "manifest"))
from gen_template_version import deployment_id, render_template_version  # noqa: E402

TEMPLATE = """Mappings:
  Release:
    Opsybots:
      Version: v0.37.0
Resources:
  Prepare:
    Properties:
      Version: !FindInMap [Release, Opsybots, Version]
  ApiDeploymentV0x37x0:
    Type: AWS::ApiGateway::Deployment
  ApiDeploymentV0x37x0Closed:
    Type: AWS::ApiGateway::Deployment
  ApiStage:
    Properties:
      DeploymentId: !If [DisableEndpoint, !Ref ApiDeploymentV0x37x0Closed, !Ref ApiDeploymentV0x37x0]
"""


def test_the_deployment_id_carries_the_version():
    assert deployment_id("v0.37.0") == "ApiDeploymentV0x37x0"
    assert deployment_id("v10.2.30") == "ApiDeploymentV10x2x30"
    with pytest.raises(ValueError):
        deployment_id("v0.38.0-main.abc1234")


def test_a_release_rewrites_exactly_the_four_lines():
    out = render_template_version(TEMPLATE, "v1.10.3")
    assert out == TEMPLATE.replace("v0.37.0", "v1.10.3").replace("V0x37x0", "V1x10x3")
    assert "      Version: !FindInMap [Release, Opsybots, Version]" in out


def test_rendering_the_current_version_changes_nothing():
    assert render_template_version(TEMPLATE, "v0.37.0") == TEMPLATE


@pytest.mark.parametrize("broken", [
    TEMPLATE.replace("      Version: v0.37.0\n", ""),
    TEMPLATE.replace("  ApiDeploymentV0x37x0Closed:\n", "  SomethingElse:\n"),
    TEMPLATE.replace("!Ref ApiDeploymentV0x37x0]", "!Ref Other]"),
    TEMPLATE + "  ApiDeploymentV0x36x0:\n    Type: AWS::ApiGateway::Deployment\n",
    # A fifth reference to a deployment id, which the four-line rewrite would leave at the old version.
    TEMPLATE + "  Other:\n    Type: AWS::Foo::Bar\n    DependsOn: ApiDeploymentV0x37x0\n",
])
def test_a_template_without_exactly_those_lines_is_refused(broken):
    with pytest.raises(ValueError):
        render_template_version(broken, "v0.38.0")


@pytest.mark.parametrize("broken, said", [
    # Both ids carry the Closed suffix, or neither does, with every count otherwise right.
    (TEMPLATE.replace("  ApiDeploymentV0x37x0:\n", "  ApiDeploymentV0x36x0Closed:\n"), "Closed suffix and one without"),
    (TEMPLATE.replace("  ApiDeploymentV0x37x0Closed:\n", "  ApiDeploymentV0x36x0:\n"), "Closed suffix and one without"),
    # A line that must be unique, twice.
    (TEMPLATE.replace("      Version: v0.37.0\n", "      Version: v0.37.0\n      Version: v0.37.0\n"),
     "Version line, found 2"),
    (TEMPLATE + TEMPLATE.splitlines(keepends=True)[-1], "DeploymentId line, found 2"),
    # The reference outside the four lines names itself in the message.
    (TEMPLATE + "  Other:\n    Type: AWS::Foo::Bar\n    DependsOn: ApiDeploymentV0x37x0\n",
     "found 5: another line names a deployment id"),
])
def test_each_refusal_says_what_it_found(broken, said):
    with pytest.raises(ValueError, match=said):
        render_template_version(broken, "v0.38.0")


def test_the_real_template_is_current():
    version = json.loads((REPO / "agents.manifest.json").read_text())["artifactVersion"]
    text = (REPO / "cloudformation" / "opsybots-dashboard.yaml").read_text()
    assert render_template_version(text, version) == text


def test_main_skips_a_tree_without_the_template(tmp_path, monkeypatch, capsys):
    import gen_template_version

    absent = tmp_path / "cloudformation" / "opsybots-dashboard.yaml"
    monkeypatch.setattr(gen_template_version, "TEMPLATE", absent)
    # The manifest is not read either: a missing one would raise if main() got that far.
    monkeypatch.setattr(gen_template_version, "MANIFEST", tmp_path / "agents.manifest.json")
    assert gen_template_version.main() == 0
    assert list(tmp_path.iterdir()) == []
    assert capsys.readouterr().out == ""


def test_main_writes_the_template_at_the_manifest_version(tmp_path, monkeypatch, capsys):
    import gen_template_version

    template = tmp_path / "cloudformation" / "opsybots-dashboard.yaml"
    template.parent.mkdir()
    template.write_text(TEMPLATE)
    manifest = tmp_path / "agents.manifest.json"
    manifest.write_text(json.dumps({"artifactVersion": "v0.38.0"}))
    monkeypatch.setattr(gen_template_version, "REPO", tmp_path)
    monkeypatch.setattr(gen_template_version, "TEMPLATE", template)
    monkeypatch.setattr(gen_template_version, "MANIFEST", manifest)
    assert gen_template_version.main() == 0
    assert template.read_text() == render_template_version(TEMPLATE, "v0.38.0")
    assert "v0.38.0" in capsys.readouterr().out
    # A second run finds nothing to change and says nothing.
    assert gen_template_version.main() == 0
    assert capsys.readouterr().out == ""
