# SPDX-License-Identifier: BUSL-1.1
import json
import subprocess
import sys
from pathlib import Path

from env_contract import (
    ENV_ABSENT_OK,
    missing_in_deployment,
    reads_by_agent,
    reads_in_source,
)
from manifest import load_manifest

REPO = Path(__file__).resolve().parents[3]
SCRIPT = REPO / "tools" / "manifest" / "env_contract.py"


def test_literal_reads_in_all_three_forms():
    src = (
        "import os\n"
        'a = os.environ["FINDINGS_BUCKET"]\n'
        'b = os.environ.get("ENVIRONMENT", "prod")\n'
        'c = os.getenv("ORG_CONTEXT")\n'
    )
    assert reads_in_source(src) == {"FINDINGS_BUCKET", "ENVIRONMENT", "ORG_CONTEXT"}


def test_a_default_in_code_is_still_a_read():
    # The v0.34.0 defect: regions_from_env(default=...) hid that REGIONS was never set.
    src = "r = regions_from_env(default='us-east-1')\n"
    assert reads_in_source(src) == {"REGIONS"}


def test_run_multiregion_reads_regions_unless_account_global():
    per_region = "def h(e, c):\n    return run_multiregion(handler, e, c)\n"
    account_global = (
        "def h(e, c):\n    return run_multiregion(handler, e, c, account_global=True)\n"
    )
    assert reads_in_source(per_region) == {"REGIONS"}
    assert reads_in_source(account_global) == set()


def test_a_helper_reached_through_a_module_attribute_counts():
    src = "from opsybots_agents import config\np = config.org_context()\n"
    assert reads_in_source(src) == {"ORG_CONTEXT"}


def test_names_in_comments_and_strings_are_not_reads():
    src = "# os.environ['REGIONS']\nx = \"os.getenv('REGIONS')\"\n"
    assert reads_in_source(src) == set()


def test_non_literal_keys_are_ignored():
    src = "import os\nname = 'X'\nv = os.environ.get(name)\n"
    assert reads_in_source(src) == set()


def test_reads_by_agent_walks_src_and_skips_unparseable_modules(tmp_path):
    pkg = tmp_path / "agents" / "demo" / "src" / "demo"
    pkg.mkdir(parents=True)
    (pkg / "handler.py").write_text('import os\nos.environ["FINDINGS_BUCKET"]\n')
    (pkg / "broken.py").write_text("def (:\n")
    assert reads_by_agent(tmp_path, ["demo", "absent"]) == {
        "demo": {"FINDINGS_BUCKET"},
        "absent": set(),
    }


def test_missing_in_deployment_ignores_exempt_variables_and_undeployed_agents():
    reads = {"a": {"REGIONS", "SCAN_ROLE_ARN"}, "b": {"REGIONS"}}
    deployed = {"a": {"FINDINGS_BUCKET": "x"}}  # b is not deployed on this stack
    assert missing_in_deployment(reads, deployed) == [
        "a: the deployed function has no REGIONS, which its code reads"
    ]


def test_missing_in_deployment_checks_the_artifact_version():
    reads = {"a": set()}
    deployed = {"a": {"ARTIFACT_VERSION": "v0.35.0"}}
    assert missing_in_deployment(
        reads, deployed, artifact_version="v0.35.0-main.abc1234"
    ) == [
        "a: the deployed function reports ARTIFACT_VERSION=v0.35.0, expected v0.35.0-main.abc1234"
    ]


def test_every_exemption_has_a_reason():
    assert all(reason.strip() for reason in ENV_ABSENT_OK.values())


def test_every_exemption_is_still_read_by_the_real_fleet():
    # An entry nothing reads is a rename that dodged review or dead weight. Stage 4 deletes agent
    # Slack; this test is what reminds that change to delete the SLACK_SECRET_ARN entry too.
    ids = [a.id for a in load_manifest(REPO / "agents.manifest.json").agents]
    read = set().union(*reads_by_agent(REPO, ids).values())
    assert set(ENV_ABSENT_OK) <= read, set(ENV_ABSENT_OK) - read


def test_cli_verify_names_the_gap_and_exits_1(tmp_path):
    deployed = tmp_path / "deployed.json"
    deployed.write_text(json.dumps({"iam-auditor": {"FINDINGS_BUCKET": "b"}}))
    proc = subprocess.run(
        [sys.executable, str(SCRIPT), "verify", str(deployed)],
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 1
    assert "iam-auditor: the deployed function has no REGIONS" in proc.stderr


def test_cli_usage_error_exits_2():
    proc = subprocess.run([sys.executable, str(SCRIPT)], capture_output=True, text=True)
    assert proc.returncode == 2
