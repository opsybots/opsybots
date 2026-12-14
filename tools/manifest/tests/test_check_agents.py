# SPDX-License-Identifier: BUSL-1.1
import ast
import json
import re
import shutil
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path

import pytest

import check_agents
from check_agents import (
    _FINDING_ID_SAFE_TOKENS,
    _FINDING_ID_TEMPLATES,
    _cfn_function_env_names,
    _finding_id_sites,
    _finding_id_template,
    _iam_actions,
    _strip_hcl_comments,
    Probe,
    _http_head_probe,
    _probe_error,
    plan_call_count,
    plan_check_names,
    plan_literal_name_count,
    run_checks,
)

REAL_REPO = Path(__file__).resolve().parents[3]

# Shared by every test that copytree's the real repo into a tmp_path to mutate a single file.
# .terraform holds per-stack provider binaries (~650MB-780MB EACH, ~10.8GB across the fifteen
# stacks in this repo) that these tests never look at; omitting it turns a ~10.9GB copy into
# ~150MB. Previously duplicated as an inline literal at three call sites, which is how it went
# unnoticed that none of them excluded it.
_COPYTREE_IGNORE = shutil.ignore_patterns(
    ".git", ".terraform", "node_modules", ".next", ".venv", "__pycache__", "out", ".mypy_cache"
)


def _make_repo(
    tmp_path: Path, manifest: dict, with_practices: bool = False, with_fixes: bool = False
) -> Path:
    """Build a minimal fake repo tree that passes all offline checks, then let callers break it.

    `with_practices` is opt-in and defaults to False: most tests in this file predate the
    practice catalog (Task 9) and rely on `tools/dashboard/lib/practices.generated.ts` being
    absent, which is exactly the skip branch Check 2c takes. Pass `with_practices=True` to also
    get a real `tools/manifest/practices.json` and a correctly-rendered
    `practices.generated.ts` (via the actual `render_practices`/`load_practices`), for tests that
    exercise Check 2c itself. It also adds a synthetic `security-scanner` agent with a real
    `_build_plan` naming `cloudtrail_posture`, so the one practice this mode installs (below)
    resolves to an actual scan plan and Check 19 has nothing to say about it - see
    test_clean_tree_with_practices_passes, which pins this file's "passes all offline checks"
    claim above rather than leaving it to be true by accident.

    `with_fixes` mirrors `with_practices` exactly, for Check 2d: opt-in, defaults to False so the
    dozens of tests that predate the remediation catalog keep taking Check 2d's skip branch (no
    `tools/dashboard/lib/fixes.generated.ts`), and when True writes a real
    `tools/manifest/fixes.json` and a correctly-rendered `fixes.generated.ts` (via the actual
    `render_fixes`/`load_fixes`). Unlike practices.json, fixes.json has no unconditional default
    written below: nothing but Check 2d reads it today, and Check 2d itself only runs when
    fixes.generated.ts is present.
    """
    root = tmp_path / "repo"
    if with_practices:
        # Appended rather than mutating the caller's dict, and added here (before any per-agent
        # scaffolding below) rather than only in the `if with_practices:` block further down, so
        # security-scanner gets the SAME terraform/CFN/Dockerfile/MAX_DELTA/etc. treatment every
        # other manifest agent gets - anything less and Check 3/3b/6/8b would flag it as broken
        # rather than merely uncatalogued.
        manifest = {
            **manifest,
            "agents": [
                *manifest["agents"],
                {
                    "id": "security-scanner",
                    "package": "security_scanner",
                    "label": "Security Scanner",
                    "pillar": "security",
                    "cfnParam": "DeploySecurityScanner",
                    "usesBedrock": True,
                    "onboardable": True,
                },
            ],
        }
    (root / "tools" / "manifest").mkdir(parents=True)
    (root / "tools" / "dashboard" / "lib").mkdir(parents=True)
    (root / "cloudformation").mkdir(parents=True)
    (root / "agents.manifest.json").write_text(json.dumps(manifest))
    # per-agent dirs + terraform + a CFN block for each agent
    cfn_params, cfn_conds, cfn_res = [], [], []
    max_delta_entries = []
    for a in manifest["agents"]:
        (root / "agents" / a["id"]).mkdir(parents=True)
        (root / "agents" / a["id"] / "pyproject.toml").write_text("[project]\n")
        (root / "agents" / a["id"] / "requirements.lock.txt").write_text(
            "boto3==1.43.64 \\\n    --hash=sha256:aaaa\n"
        )
        (root / "agents" / a["id"] / "Dockerfile").write_text(
            "FROM public.ecr.aws/lambda/python:3.12\n"
            f"COPY agents/{a['id']}/requirements.lock.txt /tmp/requirements.lock.txt\n"
            "COPY tools/build-artifacts/prune_unused.py /tmp/prune_unused.py\n"
            "RUN pip install --no-cache-dir --require-hashes --target ${LAMBDA_TASK_ROOT} "
            "-r /tmp/requirements.lock.txt "
            "&& python /tmp/prune_unused.py ${LAMBDA_TASK_ROOT}\n"
        )
        if a["usesBedrock"]:
            pkg_src = root / "agents" / a["id"] / "src" / a["package"]
            pkg_src.mkdir(parents=True)
            # No local apply_review here: check 8a requires the shared one instead.
            (pkg_src / "agent.py").write_text("# no local apply_review\n")
            (pkg_src / "runner.py").write_text(
                "from opsybots_agents import output_contract\n"
                f'AGENT_ID = "{a["id"]}"\n'
                "def run(candidates, review):\n"
                "    llm_status = \"disabled\"\n"
                "    llm_status = \"reviewed\"\n"
                "    llm_status = \"fallback\"\n"
                "    return output_contract.apply_review(AGENT_ID, candidates, review)\n"
            )
            max_delta_entries.append(f'    "{a["id"]}": 2,  # test fixture default\n')
        (root / "terraform" / a["id"]).mkdir(parents=True)
        (root / "terraform" / a["id"] / "main.tf").write_text(
            'AWS_RETRY_MODE = "standard"\n'
            'AWS_MAX_ATTEMPTS = "5"\n'
            + ('MODEL_TIER = var.model_tier\n' if a["usesBedrock"] else "") +
            'resource "aws_lambda_function_event_invoke_config" "x" {\n'
            "  maximum_retry_attempts = 0\n"
            "}\n"
            'actions = ["s3:ListBucket"]\n'
        )
        base = a["cfnParam"].removeprefix("Deploy")
        default = "yes" if a["onboardable"] else "no"
        cfn_params.append(f'  {a["cfnParam"]}:\n    Type: String\n    Default: "{default}"')
        cfn_conds.append(f'  Create{base}: !Equals [!Ref {a["cfnParam"]}, "yes"]')
        cfn_res.append(
            f'  {base}Function:\n    Type: AWS::Lambda::Function\n    Condition: Create{base}\n'
            f'    Properties:\n      Environment:\n        Variables:\n'
            f'          AWS_RETRY_MODE: standard\n          AWS_MAX_ATTEMPTS: "5"\n'
            + ('          MODEL_TIER: balanced\n' if a["usesBedrock"] else "") +
            f'  {base}InvokeConfig:\n    Type: AWS::Lambda::EventInvokeConfig\n'
            f'    Condition: Create{base}\n    Properties:\n      MaximumRetryAttempts: 0\n'
            f'  {base}Role:\n    Type: AWS::IAM::Role\n    Properties:\n'
            f'      {check_agents.CFN_BOUNDARY_IF}\n'
            f'      Policies: [{{PolicyDocument: {{Statement: [{{Action: "s3:ListBucket"}}]}}}}]'
        )
    # The two roles that invoke agents. Check 3b requires an explicit ARN per manifest agent
    # in each, rather than the `${ResourcePrefix}-*` wildcard that reached the bucket-emptying
    # function (#397).
    def _invoke_role(name, policy_name, sid_line, account):
        arns = "\n".join(
            '                  - !Sub "arn:aws:lambda:*:' + account + ':function:'
            + "${ResourcePrefix}-" + a["id"] + '"'
            for a in manifest["agents"]
        )
        return (
            f"  {name}:\n    Type: AWS::IAM::Role\n    Properties:\n"
            f"      {check_agents.CFN_BOUNDARY_IF}\n"
            f"      Policies:\n        - PolicyName: {policy_name}\n"
            "          PolicyDocument:\n            Statement:\n"
            f"{sid_line}"
            '                Action: "lambda:InvokeFunction"\n'
            "                Resource:\n" + arns
        )

    cfn_res.append(_invoke_role("ManagerRole", "manager", "              - Sid: InvokeAgents\n", "*"))
    cfn_res.append(
        _invoke_role(
            "FirstRunKickoffRole", "invoke-agents", "              - Effect: Allow\n", "${AWS::AccountId}"
        )
    )
    cfn = (
        "Parameters:\n" + "\n".join(cfn_params)
        + f'\n  ArtifactVersion:\n    Type: String\n    Default: {manifest["artifactVersion"]}\n'
        + "Conditions:\n" + "\n".join(cfn_conds)
        + "\nResources:\n" + "\n".join(cfn_res) + "\n"
    )
    (root / "cloudformation" / "opsybots-onboarding.yaml").write_text(cfn)
    # shared output_contract.py with a MAX_DELTA entry for every uses_bedrock agent (check 8b)
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents").mkdir(parents=True)
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "output_contract.py").write_text(
        "MAX_DELTA: dict[str, int] = {\n" + "".join(max_delta_entries) + "}\n"
    )
    # committed generated file == render(manifest)
    import sys
    sys.path.insert(0, str(REAL_REPO / "tools" / "manifest"))
    from gen_dashboard import render
    from gen_footprint import render as render_footprint
    from manifest import load_manifest
    (root / "tools" / "dashboard" / "lib" / "agents.generated.ts").write_text(
        render(load_manifest(root / "agents.manifest.json"))
    )
    # committed footprint file == render_footprint(cfn text, manifest), same currency contract
    # as agents.generated.ts above (Check 2b beside Check 2).
    (root / "tools" / "dashboard" / "lib" / "footprint").mkdir(parents=True)
    (root / "tools" / "dashboard" / "lib" / "footprint" / "template.generated.ts").write_text(
        render_footprint(cfn, load_manifest(root / "agents.manifest.json"))
    )
    # tools/manifest/practices.json and uncatalogued.txt are Check 19's inputs. Unlike
    # practices.generated.ts (a dashboard codegen artifact Check 2c skips when absent), these are
    # source files under tools/manifest, which ships public unconditionally, so a real checkout
    # always has them - Check 19 has no skip branch for a missing one. An empty catalog is a
    # valid catalog: with_practices=False, none of the fixture agents built above declare a
    # _build_plan, so Check 19 has nothing to reconcile against it. with_practices=True overwrites
    # this default below, once security-scanner's runner has a real plan to match it against.
    (root / "tools" / "manifest" / "practices.json").write_text(json.dumps({"practices": []}))
    (root / "tools" / "manifest" / "uncatalogued.txt").write_text("")
    if with_practices:
        # Give security-scanner (added to the manifest above) a real _build_plan naming
        # cloudtrail_posture, matching the one practice written below. Without this, Check 19
        # always reported exactly "practice 'cloudtrail-all-regions' names agent
        # 'security-scanner', which has no readable scan plan" for this fixture, making this
        # function's own docstring claim - "a minimal fake repo tree that passes all offline
        # checks" - false for the with_practices path.
        ss_runner = root / "agents" / "security-scanner" / "src" / "security_scanner" / "runner.py"
        ss_runner.write_text(
            ss_runner.read_text()
            + '\ndef _build_plan(region):\n'
            + '    return [PlannedScan("cloudtrail_posture", "detection", lambda: None)]\n'
        )
        # committed practices file == render_practices(load_practices(practices.json)), same
        # currency contract as agents.generated.ts / footprint above (Check 2c beside 2 and 2b).
        from gen_practices import render_practices
        from practices import load_practices
        practices_json = root / "tools" / "manifest" / "practices.json"
        practices_json.write_text(json.dumps({
            "practices": [
                {
                    "id": "cloudtrail-all-regions",
                    "label": "CloudTrail is recording in every region",
                    "why": "Without it there is no record of what changed.",
                    "pillar": "security",
                    "checks": [{"agent": "security-scanner", "check": "cloudtrail_posture"}],
                }
            ]
        }))
        (root / "tools" / "dashboard" / "lib" / "practices.generated.ts").write_text(
            render_practices(load_practices(practices_json))
        )
    if with_fixes:
        # committed fixes file == render_fixes(load_fixes(fixes.json)), same currency contract
        # as agents.generated.ts / footprint / practices above (Check 2d beside 2, 2b and 2c).
        from gen_fixes import render_fixes
        from fixes import load_fixes
        fixes_json = root / "tools" / "manifest" / "fixes.json"
        fixes_json.write_text(json.dumps({
            "fixes": [
                {
                    "id": "example-fix",
                    "kind": "aws",
                    "steps": ["Do the thing that fixes it - this is a test fixture entry."],
                }
            ]
        }))
        (root / "tools" / "dashboard" / "lib" / "fixes.generated.ts").write_text(
            render_fixes(load_fixes(fixes_json))
        )
    (root / "tools" / "dashboard" / "lib" / "pillars.ts").write_text(
        'export const PILLARS = [\n'
        '  { id: "security", label: "Security" },\n'
        '  { id: "cost", label: "Cost" },\n'
        '  { id: "availability", label: "Availability" },\n'
        '  { id: "operations", label: "Operations" },\n'
        '  { id: "performance", label: "Performance" },\n'
        '  { id: "sustainability", label: "Sustainability" },\n'
        '];\n'
    )
    # .github/workflows/agents-deploy.yml with an in-sync choice list (ids + "all")
    (root / ".github" / "workflows").mkdir(parents=True)
    opt_lines = "\n".join(f"          - {a['id']}" for a in manifest["agents"])
    (root / ".github" / "workflows" / "agents-deploy.yml").write_text(
        "on:\n"
        "  workflow_dispatch:\n"
        "    inputs:\n"
        "      agent:\n"
        "        type: choice\n"
        "        options:\n"
        f"{opt_lines}\n"
        "          - all\n"
    )
    (root / "uv.lock").write_text(
        'version = 1\nrequires-python = ">=3.12"\n\n'
        '[[package]]\nname = "boto3"\nversion = "1.43.64"\n'
        'source = { registry = "https://pypi.org/simple" }\n'
    )
    (root / "tools" / "build-artifacts").mkdir(parents=True)
    (root / "tools" / "build-artifacts" / "build_artifacts.py").write_text(
        'REQUIREMENTS = "requirements.lock.txt"\n'
        'cmd = ["uv", "pip", "install", "--require-hashes", "-r", REQUIREMENTS]\n'
        "from prune_unused import prune\n"
        "prune(stage)\n"
    )
    _git_init(root)
    return root


def _git_init(root: Path) -> None:
    """Make the synthetic tree a real git repo, and stage everything in it.

    Check 11 enumerates candidates with `git ls-files`, because tracked is exactly what a
    committed change ships (the export stages via `git ls-files --cached --others
    --exclude-standard`, #304). Without this the fixture is not a repo, the command fails, and
    the check correctly reports that it could not read its input, which would then fire on every
    unrelated test in this file.
    """
    subprocess.run(["git", "init", "-q"], cwd=root, check=True)
    subprocess.run(["git", "add", "-A"], cwd=root, check=True)


def _good_manifest():
    return {
        "artifactVersion": "v0.8.0",
        "homeRegions": ["us-east-1"],
        "agents": [
            {"id": "cost-watchdog", "package": "cost_watchdog", "label": "Cost Watchdog",
             "pillar": "cost", "cfnParam": "DeployCostWatchdog", "usesBedrock": True, "onboardable": True},
        ],
    }


def test_clean_tree_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    assert run_checks(root, online=False) == []


def test_clean_tree_with_practices_passes(tmp_path):
    """_make_repo's docstring claims with_practices=True still 'passes all offline checks' -
    verify that invariant directly instead of leaving it true only by accident (Finding 2)."""
    root = _make_repo(tmp_path, _good_manifest(), with_practices=True)
    assert run_checks(root, online=False) == []


def test_stale_codegen_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "tools" / "dashboard" / "lib" / "agents.generated.ts").write_text("// stale\n")
    errs = run_checks(root, online=False)
    assert any("sync-agents" in e for e in errs)


def test_stale_footprint_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "tools" / "dashboard" / "lib" / "footprint" / "template.generated.ts").write_text(
        "// stale\n"
    )
    errs = run_checks(root, online=False)
    assert any("footprint" in e and "sync-agents" in e for e in errs)


def test_missing_footprint_file_is_skipped(tmp_path):
    # Same skip rule as Check 2 (Check 1b too): a checkout without the dashboard tree - a partial
    # checkout, or a tree the dashboard is not in - must not fail on a file it never had.
    root = _make_repo(tmp_path, _good_manifest())
    shutil.rmtree(root / "tools" / "dashboard" / "lib" / "footprint")
    errs = run_checks(root, online=False)
    assert not any("footprint" in e for e in errs)


def test_stale_practices_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest(), with_practices=True)
    (root / "tools" / "dashboard" / "lib" / "practices.generated.ts").write_text("// stale\n")
    errs = run_checks(root, online=False)
    assert any("practices.generated.ts" in e and "sync-agents" in e for e in errs)


def test_missing_practices_file_is_skipped(tmp_path):
    # Same skip rule as Check 2 / Check 2b: a checkout without the generated file - a partial
    # checkout without tools/dashboard, or one that may simply predate the first
    # `make sync-agents` run for this generator - must not fail on a file it never had.
    #
    # Asserts the full list is empty rather than `not any("practices" in e for e in errs)`
    # (Finding 2): the substring check used to pass only because Check 19's "no readable scan
    # plan" message happens to say "practice" (singular), never "practices" - a coincidental
    # near-miss, not a check of what this test is meant to verify.
    root = _make_repo(tmp_path, _good_manifest(), with_practices=True)
    (root / "tools" / "dashboard" / "lib" / "practices.generated.ts").unlink()
    errs = run_checks(root, online=False)
    assert errs == [], errs


def test_invalid_practices_json_fails(tmp_path):
    # A malformed practices.json must surface as its own error rather than crashing run_checks.
    root = _make_repo(tmp_path, _good_manifest(), with_practices=True)
    (root / "tools" / "manifest" / "practices.json").write_text(
        json.dumps({"practices": [{"id": "x"}]})  # missing label/why/pillar/checks
    )
    errs = run_checks(root, online=False)
    assert any("practices.json is invalid" in e for e in errs)
    # And exactly once. Checks 1b, 2c and 19 all want the catalog, so they share ONE load; three
    # independent `load_practices` calls would report the same root cause three times over.
    assert len([e for e in errs if "practices.json" in e]) == 1, errs


def test_stale_fixes_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    (root / "tools" / "dashboard" / "lib" / "fixes.generated.ts").write_text("// stale\n")
    errs = run_checks(root, online=False)
    assert any("fixes.generated.ts" in e and "sync-agents" in e for e in errs)


def test_missing_fixes_file_is_skipped(tmp_path):
    # Same skip rule as Checks 2, 2b and 2c: a checkout without the generated file - a partial
    # checkout without tools/dashboard, or one that may simply predate the first
    # `make sync-agents` run for this generator - must not fail on a file it never had.
    #
    # Uses with_fixes=True and then unlinks only the generated file, so this exercises the
    # generated-file-absent branch specifically (fixes.json present and valid, the partial-checkout
    # shape), not the catalog-absent case that a differently-built fixture would collapse into.
    # Asserts the full list is empty rather than a substring check (mirrors
    # test_missing_practices_file_is_skipped / Finding 2): a substring check can pass by
    # coincidence against an unrelated error message and stop verifying anything.
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    (root / "tools" / "dashboard" / "lib" / "fixes.generated.ts").unlink()
    errs = run_checks(root, online=False)
    assert errs == [], errs


def test_invalid_fixes_catalog_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    (root / "tools" / "manifest" / "fixes.json").write_text('{"fixes": [{"id": "x"}]}')
    errs = run_checks(root, online=False)
    assert any("fixes.json is invalid" in e for e in errs)


def test_missing_fixes_catalog_fails(tmp_path):
    # Distinct from test_missing_fixes_file_is_skipped above: there, the GENERATED file is absent
    # and Check 2d takes its skip branch entirely. Here the generated file is present (so Check 2d
    # runs) but the catalog it reads from, tools/manifest/fixes.json, is gone, which is the
    # "missing" branch of Check 2d's own problem = "missing" if isinstance(e, FileNotFoundError)
    # else "invalid" distinction. test_invalid_fixes_catalog_fails covers the "invalid" branch;
    # nothing exercised this one before.
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    (root / "tools" / "manifest" / "fixes.json").unlink()
    errs = run_checks(root, online=False)
    assert any("fixes.json is missing" in e for e in errs)


def test_non_dict_fix_entry_fails_cleanly_rather_than_crashing(tmp_path):
    # Before fixes.py validated that each entry is a dict, a bare string here raised
    # AttributeError from raw.get("id"), which escapes Check 2d's `except (ValueError, OSError)`
    # and crashes make check-agents with a traceback instead of this clean message.
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    (root / "tools" / "manifest" / "fixes.json").write_text('{"fixes": ["not-a-dict"]}')
    errs = run_checks(root, online=False)
    assert any("fixes.json is invalid" in e for e in errs)


def test_clean_tree_with_fixes_passes(tmp_path):
    # Mirrors test_clean_tree_with_practices_passes: pins the claim that with_fixes=True still
    # passes every offline check, rather than leaving it true by accident.
    root = _make_repo(tmp_path, _good_manifest(), with_fixes=True)
    assert run_checks(root, online=False) == []


def test_missing_terraform_dir_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    shutil.rmtree(root / "terraform" / "cost-watchdog")
    errs = run_checks(root, online=False)
    assert any("terraform" in e and "cost-watchdog" in e for e in errs)


def test_missing_cfn_param_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("DeployCostWatchdog", "DeployTypoWatchdog"))
    errs = run_checks(root, online=False)
    assert any("DeployCostWatchdog" in e for e in errs)


def test_unpublished_agent_defaulting_yes_fails(tmp_path):
    m = _good_manifest()
    m["agents"][0]["onboardable"] = False  # unpublished
    root = _make_repo(tmp_path, m)
    # _make_repo wrote Default "no" for onboardable=false; flip it to "yes" to violate the rule
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace('DeployCostWatchdog:\n    Type: String\n    Default: "no"',
                                           'DeployCostWatchdog:\n    Type: String\n    Default: "yes"'))
    errs = run_checks(root, online=False)
    assert any('Default: "no"' in e or "default" in e.lower() for e in errs)


# ---- Check 3b: the invoke grants are an explicit per-agent list (#397) -------------------

def test_manager_role_missing_agent_invoke_grant_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    text = cfn.read_text()
    # Drop cost-watchdog from ManagerRole's list only, leaving the kickoff role intact.
    manager, kickoff = text.split("  FirstRunKickoffRole:", 1)
    manager = manager.replace(
        '                  - !Sub "arn:aws:lambda:*:*:function:${ResourcePrefix}-cost-watchdog"\n', ""
    )
    cfn.write_text(manager + "  FirstRunKickoffRole:" + kickoff)
    errs = run_checks(root, online=False)
    assert any("cost-watchdog" in e and "ManagerRole" in e for e in errs)


def test_kickoff_role_missing_agent_invoke_grant_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    text = cfn.read_text()
    manager, kickoff = text.split("  FirstRunKickoffRole:", 1)
    kickoff = kickoff.replace(
        '                  - !Sub "arn:aws:lambda:*:${AWS::AccountId}:function:${ResourcePrefix}-cost-watchdog"\n',
        "",
    )
    cfn.write_text(manager + "  FirstRunKickoffRole:" + kickoff)
    errs = run_checks(root, online=False)
    assert any("cost-watchdog" in e and "FirstRunKickoffRole" in e for e in errs)


def test_wildcard_invoke_grant_fails(tmp_path):
    """The #397 regression: `${ResourcePrefix}-*` also matches the bucket-emptying function."""
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(
        cfn.read_text().replace("function:${ResourcePrefix}-cost-watchdog", "function:${ResourcePrefix}-*")
    )
    errs = run_checks(root, online=False)
    assert any("*" in e and "ManagerRole" in e for e in errs)
    assert any("*" in e and "FirstRunKickoffRole" in e for e in errs)


def test_non_agent_invoke_grant_fails(tmp_path):
    """An entry that is not a manifest agent is an error even when every agent is present."""
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(
        cfn.read_text().replace(
            '                  - !Sub "arn:aws:lambda:*:*:function:${ResourcePrefix}-cost-watchdog"\n',
            '                  - !Sub "arn:aws:lambda:*:*:function:${ResourcePrefix}-cost-watchdog"\n'
            '                  - !Sub "arn:aws:lambda:*:*:function:${ResourcePrefix}-empty-findings-bucket"\n',
        )
    )
    errs = run_checks(root, online=False)
    assert any("empty-findings-bucket" in e and "ManagerRole" in e for e in errs)


def test_wildcard_in_any_cloudformation_template_fails(tmp_path):
    """Roles are found by SHAPE, not by path, so templates this checkout may not have are covered.

    The pruned operator-side templates carry the same role, so a path-keyed list could not check
    them from a public checkout without naming them (which the export leak-scan rejects).
    """
    root = _make_repo(tmp_path, _good_manifest())
    (root / "cloudformation" / "extra").mkdir()
    (root / "cloudformation" / "extra" / "roles.yaml").write_text(
        "Resources:\n"
        "  SomeOtherManagerRole:\n"
        "    Type: AWS::IAM::Role\n"
        "    Properties:\n"
        "      Policies:\n"
        "        - PolicyDocument:\n"
        "            Statement:\n"
        '              - Action: "lambda:InvokeFunction"\n'
        '                Resource: "arn:aws:lambda:*:*:function:someprefix-*"\n'
    )
    errs = run_checks(root, online=False)
    assert any("SomeOtherManagerRole" in e and "someprefix-*" in e for e in errs)


def test_lambda_permission_is_not_treated_as_an_invoke_grant(tmp_path):
    """AWS::Lambda::Permission carries the same action but grants it to a service principal.

    It holds no resource list, so counting it as a grant would report all nine agents missing on
    every schedule permission in the template.
    """
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn_text = (
        cfn.read_text()
        + "  CostWatchdogPermission:\n"
        "    Type: AWS::Lambda::Permission\n"
        "    Properties:\n"
        '      Action: "lambda:InvokeFunction"\n'
        "      Principal: events.amazonaws.com\n"
    )
    cfn.write_text(cfn_text)
    # Keep the footprint file in sync with the template edit above (what `make sync-agents`
    # would do), so this test still isolates Check 3b's behavior rather than tripping Check 2b.
    sys.path.insert(0, str(REAL_REPO / "tools" / "manifest"))
    from gen_footprint import render as render_footprint
    from manifest import load_manifest
    (root / "tools" / "dashboard" / "lib" / "footprint" / "template.generated.ts").write_text(
        render_footprint(cfn_text, load_manifest(root / "agents.manifest.json"))
    )
    assert run_checks(root, online=False) == []


def test_version_mismatch_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("Default: v0.8.0", "Default: v0.7.0"))
    errs = run_checks(root, online=False)
    assert any("version" in e.lower() for e in errs)


def test_orphan_agent_dir_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "ghost").mkdir()
    (root / "agents" / "ghost" / "pyproject.toml").write_text("[project]\n")
    errs = run_checks(root, online=False)
    assert any("ghost" in e for e in errs)


def test_online_missing_artifact_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    # stub HEAD: pretend the zip is NOT published (404)
    errs = run_checks(root, online=True, head_status=lambda url: Probe(status=404))
    assert any("published" in e.lower() or ".zip" in e for e in errs)


def test_online_present_artifact_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=lambda url: Probe(status=200))
    assert errs == []


# --- Check 5 and the difference between "not published" and "no answer" (#507) ---------------
#
# The old helper collapsed every transport failure to the int 0 and the caller rendered it as
# "artifact not published (HTTP 0)". That is a claim about S3 the check had no evidence for, and
# it fired across a whole release whose artifacts were fine. The failure direction is the
# dangerous one: it runs when someone is deciding whether an IMMUTABLE publish worked.


def _unreachable(reason: str = "URLError: [SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed"):
    return lambda url: Probe(status=None, error=reason)


def test_an_unreachable_probe_never_claims_the_artifact_is_unpublished(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=_unreachable())
    assert errs, "a gate that verified nothing must not read green"
    assert not any("not published" in e for e in errs)
    assert not any("HTTP 0" in e for e in errs)


def test_an_unreachable_probe_says_it_verified_nothing_and_names_the_cause(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=_unreachable())
    assert any("VERIFIED NOTHING" in e for e in errs)
    assert any("CERTIFICATE_VERIFY_FAILED" in e for e in errs)
    assert any("could not reach" in e for e in errs)


def test_a_broken_trust_store_gets_the_workaround_hint(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=_unreachable())
    assert any("SSL_CERT_FILE" in e for e in errs)


def test_an_ordinary_network_failure_gets_no_certificate_hint(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=_unreachable("URLError: [Errno 8] nodename nor servname provided"))
    assert any("VERIFIED NOTHING" in e for e in errs)
    assert not any("SSL_CERT_FILE" in e for e in errs)


def test_a_real_403_is_still_reported_as_a_verdict_about_the_artifact(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=lambda url: Probe(status=403))
    assert any("not published (HTTP 403)" in e for e in errs)
    assert not any("VERIFIED NOTHING" in e for e in errs)


def test_probe_error_unwraps_urllibs_reason_rather_than_its_own_repr():
    import ssl

    inner = ssl.SSLCertVerificationError("certificate verify failed: unable to get local issuer")
    assert "certificate verify failed" in _probe_error(urllib.error.URLError(inner))
    # A bare exception with no reason still yields something nameable, never an empty string.
    assert _probe_error(TimeoutError()) == "TimeoutError"


def test_the_real_probe_reports_an_http_error_as_a_status_not_an_outage(monkeypatch):
    def raise_http(*_a, **_k):
        raise urllib.error.HTTPError("u", 404, "Not Found", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", raise_http)
    assert _http_head_probe("https://example.invalid/x") == Probe(status=404, error=None)


def test_the_real_probe_reports_a_transport_failure_as_no_status(monkeypatch):
    def raise_url(*_a, **_k):
        raise urllib.error.URLError("boom")

    monkeypatch.setattr(urllib.request, "urlopen", raise_url)
    probe = _http_head_probe("https://example.invalid/x")
    assert probe.status is None
    assert probe.error and "boom" in probe.error


def test_invalid_pillar_fails(tmp_path):
    m = _good_manifest()
    m["agents"][0]["pillar"] = "bogus-pillar"
    root = _make_repo(tmp_path, m)
    errs = run_checks(root, online=False)
    assert any("pillar" in e and "bogus-pillar" in e for e in errs)


def test_a_practice_naming_an_unknown_pillar_fails(tmp_path):
    """Check 1b covers the catalog as well as the manifest: a practice on a pillar the dashboard
    does not render would be authored, generated and then displayed nowhere."""
    root = _make_repo(tmp_path, _good_manifest(), with_practices=True)
    practices_json = root / "tools" / "manifest" / "practices.json"
    practices_json.write_text(practices_json.read_text().replace('"security"', '"bogus-pillar"'))
    errs = run_checks(root, online=False)
    assert any(
        "practice cloudtrail-all-regions" in e and "bogus-pillar" in e for e in errs
    ), errs


def test_unparseable_pillars_ts_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    # pillars.ts present but with no parseable `id: "..."` entries -> must fail loud, not silently pass
    (root / "tools" / "dashboard" / "lib" / "pillars.ts").write_text("export const PILLARS = [];\n")
    errs = run_checks(root, online=False)
    assert any("pillar regex may be stale" in e for e in errs)


def test_missing_agent_dir_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    # manifest entry stays, but the agent dir's pyproject.toml is gone -> the "missing dir" direction fires
    (root / "agents" / "cost-watchdog" / "pyproject.toml").unlink()
    errs = run_checks(root, online=False)
    assert any("cost-watchdog" in e and "director" in e.lower() for e in errs)


def test_mutated_cfn_function_name_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("CostWatchdogFunction:", "TypoFunction:"))
    errs = run_checks(root, online=False)
    assert any("CostWatchdogFunction" in e for e in errs)


def test_function_without_condition_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    # drop the Condition line from the Function resource -> it would deploy unconditionally
    cfn.write_text(cfn.read_text().replace("\n    Condition: CreateCostWatchdog", ""))
    errs = run_checks(root, online=False)
    assert any("CostWatchdogFunction" in e and "unconditionally" in e for e in errs)


def test_deploy_choice_list_in_sync_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errors = run_checks(root)
    assert not any("choice list" in e for e in errors), errors


def test_deploy_choice_list_missing_agent_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    wf = root / ".github" / "workflows" / "agents-deploy.yml"
    dropped = _good_manifest()["agents"][0]["id"]
    kept = [ln for ln in wf.read_text().splitlines() if ln.strip() != f"- {dropped}"]
    wf.write_text("\n".join(kept) + "\n")
    errors = run_checks(root)
    assert any("choice list is out of sync" in e and dropped in e for e in errors), errors


def test_deploy_choice_list_extra_agent_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    wf = root / ".github" / "workflows" / "agents-deploy.yml"
    wf.write_text(wf.read_text().replace("          - all\n", "          - ghost\n          - all\n"))
    errors = run_checks(root)
    assert any("choice list is out of sync" in e and "ghost" in e for e in errors), errors


def test_missing_terraform_retry_env_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    tf = root / "terraform" / "cost-watchdog" / "main.tf"
    tf.write_text(tf.read_text().replace('AWS_RETRY_MODE = "standard"', ""))
    errors = run_checks(root)
    assert any("AWS_RETRY_MODE" in e and "cost-watchdog" in e for e in errors), errors


def test_missing_terraform_invoke_config_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    tf = root / "terraform" / "cost-watchdog" / "main.tf"
    tf.write_text(tf.read_text().replace("maximum_retry_attempts = 0", ""))
    errors = run_checks(root)
    assert any("maximum_retry_attempts" in e for e in errors), errors


def test_missing_terraform_listbucket_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    tf = root / "terraform" / "cost-watchdog" / "main.tf"
    tf.write_text(tf.read_text().replace('actions = ["s3:ListBucket"]', ""))
    errors = run_checks(root)
    assert any("s3:ListBucket" in e for e in errors), errors


def test_missing_cfn_invoke_config_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("CostWatchdogInvokeConfig", "SomethingElse"))
    errors = run_checks(root)
    assert any("InvokeConfig" in e for e in errors), errors


def test_missing_cfn_retry_env_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("AWS_RETRY_MODE: standard", "", 1))
    errors = run_checks(root)
    assert any("AWS_RETRY_MODE" in e for e in errors), errors


def test_agent_constructing_resource_directly_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    src = root / "agents" / "cost-watchdog" / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "scanners.py").write_text("resource=Resource(type=t, ids=x, region=r)\n")
    errors = run_checks(root)
    assert any("Resource.capped" in e for e in errors), errors


def test_agent_slicing_resource_ids_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    src = root / "agents" / "cost-watchdog" / "src"
    src.mkdir(parents=True, exist_ok=True)
    (src / "scanners.py").write_text("resource_ids=ids[:200],\n")
    errors = run_checks(root)
    assert any("caps resource_ids" in e for e in errors), errors


def test_terraform_setting_present_only_in_a_comment_fails(tmp_path):
    # performance-scanner passed the original check while granting no s3:ListBucket, because its
    # policy carried a COMMENT explaining why the grant was omitted and the check grepped raw
    # text. Found live when v0.15.0 shipped and left that agent run_status=partial.
    root = _make_repo(tmp_path, _good_manifest())
    tf = root / "terraform" / "cost-watchdog" / "main.tf"
    tf.write_text(
        tf.read_text().replace(
            'actions = ["s3:ListBucket"]',
            '# No bucket-level s3:ListBucket needed here, the loader fails open',
        )
    )
    errors = run_checks(root)
    assert any("s3:ListBucket" in e for e in errors), errors


def test_agent_defines_own_apply_review_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    agent_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "agent.py"
    agent_py.write_text(
        agent_py.read_text()
        + "\n\ndef apply_review(candidates, review):\n    return candidates\n"
    )
    errors = run_checks(root)
    assert any("check 8a" in e and "cost-watchdog" in e for e in errors), errors


def test_max_delta_missing_entry_fails(tmp_path):
    # This form (delete the real entry, leave its comment) is the exact shape that defeated a
    # prior grep-based check in this repo (see the comment-only test above): a text match on
    # the agent id would still find it in the leftover comment.
    root = _make_repo(tmp_path, _good_manifest())
    contract_py = (
        root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "output_contract.py"
    )
    contract_py.write_text(
        'MAX_DELTA: dict[str, int] = {\n    # "cost-watchdog": 2,  # entry removed, comment kept\n}\n'
    )
    errors = run_checks(root)
    assert any("check 8b" in e and "cost-watchdog" in e for e in errors), errors


def test_apply_review_called_with_wrong_agent_id_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        "from opsybots_agents import output_contract\n"
        'AGENT_ID = "cost-watchdog"\n'
        "def run(candidates, review):\n"
        '    return output_contract.apply_review("iam-auditor", candidates, review)\n'
    )
    errors = run_checks(root)
    assert any("check 8c" in e and "cost-watchdog" in e for e in errors), errors


def test_apply_review_called_with_own_agent_id_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    errors = run_checks(root)
    assert not any(e.startswith("check 8") for e in errors), errors


def test_agent_module_scope_lambda_apply_review_fails(tmp_path):
    # The compound bypass: a lambda assignment is invisible to a FunctionDef-only check.
    root = _make_repo(tmp_path, _good_manifest())
    agent_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "agent.py"
    agent_py.write_text(
        agent_py.read_text()
        + "\napply_review = lambda agent_id, candidates, review: candidates\n"
    )
    errors = run_checks(root)
    assert any("check 8a" in e and "cost-watchdog" in e for e in errors), errors


def test_agent_reexports_apply_review_via_import_fails(tmp_path):
    # Re-exporting the shared function through agent.py is exactly the indirection this guard
    # exists to prevent, even though it never redefines the function's body.
    root = _make_repo(tmp_path, _good_manifest())
    agent_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "agent.py"
    agent_py.write_text(
        agent_py.read_text() + "\nfrom opsybots_agents.output_contract import apply_review\n"
    )
    errors = run_checks(root)
    assert any("check 8a" in e and "cost-watchdog" in e for e in errors), errors


def test_agent_class_method_named_apply_review_passes(tmp_path):
    # A method named apply_review inside a class is not reachable as agent_module.apply_review,
    # so it is not a bypass and must not be flagged.
    root = _make_repo(tmp_path, _good_manifest())
    agent_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "agent.py"
    agent_py.write_text(
        agent_py.read_text()
        + "\n\nclass Reviewer:\n"
        + "    def apply_review(self, agent_id, candidates, review):\n"
        + "        return candidates\n"
    )
    errors = run_checks(root)
    assert not any(e.startswith("check 8a") for e in errors), errors


def test_runner_calls_apply_review_via_agent_module_fails(tmp_path):
    # The other half of the compound bypass: the call target's trailing attribute is spelled
    # right, but it never resolves to opsybots_agents.output_contract.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        "from . import agent as agent_module\n"
        'AGENT_ID = "cost-watchdog"\n'
        "def run(candidates, review):\n"
        "    return agent_module.apply_review(AGENT_ID, candidates, review)\n"
    )
    errors = run_checks(root)
    assert any("check 8c" in e and "cost-watchdog" in e for e in errors), errors


def test_runner_output_contract_apply_review_shape_passes(tmp_path):
    # The real shape every runner uses today must keep passing.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        "from opsybots_agents import output_contract\n"
        'AGENT_ID = "cost-watchdog"\n'
        "def run(candidates, review):\n"
        "    return output_contract.apply_review(AGENT_ID, candidates, review)\n"
    )
    errors = run_checks(root)
    assert not any(e.startswith("check 8c") for e in errors), errors


# --- Check 9: paginated operations must be called through a paginator ------------------------
#
# Eight agents were reading page one of 25 AWS list/describe calls and silently discarding the
# rest. The bug is invisible below the page size, so only a structural guard keeps it out.


def _write_agent_module(root: Path, name: str, body: str) -> None:
    pkg = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / name).write_text(body)


def test_unpaginated_call_to_a_paginated_operation_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    s3 = session.client("s3")\n'
        "    return s3.list_buckets()\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_buckets" in e for e in errors), errors


def test_call_through_get_paginator_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    s3 = session.client("s3")\n'
        '    return [b for page in s3.get_paginator("list_buckets").paginate()'
        ' for b in page["Buckets"]]\n',
    )
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_operation_name_inside_a_string_literal_passes(tmp_path):
    # The case a regex sweep got wrong twice: an evidence_query string that QUOTES an API call
    # is not a call. An ast walk sees Call nodes, so the string is structurally invisible and no
    # allowlist is needed.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    ec2 = session.client("ec2")\n'
        '    images = [i for p in ec2.get_paginator("describe_images").paginate(Owners=["self"])'
        ' for i in p["Images"]]\n'
        "    return Finding(\n"
        "        evidence_query=\"ec2.describe_images(Owners=['self'])\",\n"
        "        count=len(images),\n"
        "    )\n",
    )
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_call_to_an_unpaginated_operation_passes(tmp_path):
    # botocore has no paginator for GetBucketAcl, so the single-shot call is correct and must
    # not be flagged. This is what keeps the check from becoming noise on every boto3 call.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    s3 = session.client("s3")\n'
        '    return s3.get_bucket_acl(Bucket="b")\n',
    )
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_client_built_in_runner_and_used_in_another_file_fails(tmp_path):
    # The variable-to-service map has to be AGENT-WIDE. Every agent builds its clients in
    # runner.py and passes them into scanner functions as bare parameters, so a per-file map
    # would see an unannotated `eks` parameter and miss essentially every real call site.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(runner_py.read_text() + 'eks = session.client("eks")\n')
    _write_agent_module(
        root,
        "scanners.py",
        "def scan_eks(eks):\n    return eks.list_clusters()\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_clusters" in e for e in errors), errors


def test_injectable_default_client_binding_is_mapped(tmp_path):
    # iam-auditor's scanners take `iam=None` and fall back to `iam = iam or boto3.client("iam")`,
    # so the binding is one arm of a BoolOp rather than a plain assignment.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "import boto3\n"
        "def scan(iam=None):\n"
        '    iam = iam or boto3.client("iam")\n'
        "    return iam.list_users()\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_users" in e for e in errors), errors


def test_account_id_idiom_does_not_bind_a_client(tmp_path):
    # `account_id = args.account_id or session.client("sts").get_caller_identity()["Account"]`
    # appears in every runner. The client call is buried under a Subscript there, so account_id
    # must NOT be mapped to sts; mapping it would make every later account_id.<method>() call a
    # candidate.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def run(session, args):\n"
        '    account_id = args.account_id or session.client("sts").get_caller_identity()'
        '["Account"]\n'
        "    return account_id\n",
    )
    assert not any("check 9" in e for e in run_checks(root)), run_checks(root)


def test_missing_botocore_fails_loud_instead_of_skipping(tmp_path, monkeypatch):
    # The single most important property of this check. botocore is the data source for "which
    # operations paginate"; if it cannot be imported the check knows nothing, and a guard that
    # quietly passes when its data source is missing is worse than no guard (#249 shipped one
    # verified no-op guard already). CI must install botocore, and must go red if it stops.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    s3 = session.client("s3")\n'
        "    return s3.list_buckets()\n",
    )
    for name in [m for m in list(sys.modules) if m == "botocore" or m.startswith("botocore.")]:
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "botocore", None)
    errors = run_checks(root)
    assert any("check 9" in e and "botocore" in e for e in errors), errors


def test_unrecognized_service_name_is_reported_not_skipped(tmp_path):
    # Same failure mode as the missing import, one service at a time: if botocore cannot resolve
    # the service, every call on that client is unchecked, and the check has to say so.
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "scanners.py",
        "def scan(session):\n"
        '    thing = session.client("not-an-aws-service")\n'
        "    return thing.list_things()\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "not-an-aws-service" in e for e in errors), errors


# --- Check 9: client bindings flow into the parameter names they arrive under -----------------
#
# The map is keyed by VARIABLE NAME, so before this a scanner that renamed the client on the way
# in was invisible to the check. Three real unpaginated sites survived the 2026-08-04 sweep
# exactly that way: `gd.list_detectors`, `aa.list_analyzers`, `rds_client
# .describe_reserved_db_instances`, all handed clients the runner calls `guardduty`,
# `accessanalyzer` and `rds`. Renaming those parameters would fix the symptom for one day; the
# next scanner author picks a different name, so the flow has to be part of the check.


def test_client_renamed_by_the_scanners_parameter_is_still_caught(tmp_path):
    # The exact shape of the three survivors: runner builds `guardduty`, the scanner takes `gd`.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        runner_py.read_text()
        + "from . import scanners\n"
        + "def build_plan(session, region):\n"
        + '    guardduty = session.client("guardduty")\n'
        + "    return [lambda: scanners.scan_guardduty_enabled(region, guardduty)]\n"
    )
    _write_agent_module(
        root,
        "scanners.py",
        "def scan_guardduty_enabled(region, gd):\n"
        '    return gd.list_detectors().get("DetectorIds", [])\n',
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_detectors" in e for e in errors), errors


def test_renamed_client_passed_on_again_is_caught_transitively(tmp_path):
    # security-scanner's real shape: scan_coverage_gap(region, tagging, accessanalyzer) hands its
    # own parameter to _has_active_analyzer(...). The binding has to survive a second hop, so the
    # propagation runs to a fixpoint rather than one pass.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        runner_py.read_text()
        + "from . import scanners\n"
        + "def build_plan(session):\n"
        + '    accessanalyzer = session.client("accessanalyzer")\n'
        + "    return [lambda: scanners.scan_coverage_gap(accessanalyzer)]\n"
    )
    _write_agent_module(
        root,
        "scanners.py",
        "def scan_coverage_gap(aa):\n"
        "    return _has_active_analyzer(analyzer_client=aa)\n"
        "def _has_active_analyzer(analyzer_client):\n"
        '    return analyzer_client.list_analyzers().get("analyzers", [])\n',
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_analyzers" in e for e in errors), errors


def test_renamed_client_called_through_a_paginator_passes(tmp_path):
    # The converted form of the same shape must stay silent, or the propagation would just be a
    # new source of noise on correct code.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        runner_py.read_text()
        + "from . import scanners\n"
        + "def build_plan(session, region):\n"
        + '    guardduty = session.client("guardduty")\n'
        + "    return [lambda: scanners.scan_guardduty_enabled(region, guardduty)]\n"
    )
    _write_agent_module(
        root,
        "scanners.py",
        "def scan_guardduty_enabled(region, gd):\n"
        "    return [\n"
        "        d\n"
        '        for page in gd.get_paginator("list_detectors").paginate()\n'
        '        for d in page.get("DetectorIds", [])\n'
        "    ]\n",
    )
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_loop_variable_reusing_a_client_name_is_not_flagged(tmp_path):
    # commitment-scanner's live collision: runner.py binds `sp = session.client("savingsplans")`
    # while expiry.py reuses `sp` as the loop variable over savings-plan DICTS, so `sp.get(...)`
    # is tested against savingsplans operations on every iteration. Propagating client bindings
    # through call arguments must not turn a same-named local into a false positive. The dict is
    # also handed to a finding builder as evidence, which is how the binding would spread.
    #
    # WHAT THIS PINS, verified by mutation rather than assumed, because #298 reported it as a
    # vacuous pin and the honest scope is worth recording rather than re-deriving:
    #   - It DOES kill a check that flags _TOKEN_PAGINATED_WITHOUT_PAGINATOR operations without
    #     requiring a loop: the describe call below is a proper page loop, so dropping the
    #     `not in_loop` condition fails this test. That power is new. It exists because
    #     savingsplans finally has an operation in the rule set at all (#299); when #298 was
    #     filed botocore listed zero paginated operations for it, so every call here matched
    #     nothing and the whole fixture was inert.
    #   - It does NOT kill a check with propagation disabled, and no assert-not-flagged test
    #     can: a mutant that flags LESS keeps every such assertion green. It also does not kill
    #     a maximally aggressive propagation, because `get` is no service's operation name.
    #     The companion test below covers both, which is why it exists.
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        runner_py.read_text()
        + "from . import scanners\n"
        + "def build_plan(session):\n"
        + '    sp = session.client("savingsplans")\n'
        + "    return [lambda: scanners.scan_savings_plans_expiry(sp)]\n"
    )
    _write_agent_module(
        root,
        "scanners.py",
        # The describe call is a proper page loop, so the only thing left for Check 9 to
        # object to is the shadowed loop variable. Before #299 this call was invisible and
        # a single-shot form here would have gone unnoticed.
        "def scan_savings_plans_expiry(sp_client):\n"
        "    plans, token = [], None\n"
        "    while True:\n"
        '        resp = sp_client.describe_savings_plans(states=["active"], nextToken=token)\n'
        '        plans.extend(resp.get("savingsPlans") or [])\n'
        '        token = resp.get("nextToken")\n'
        "        if not token:\n"
        "            break\n"
        "    out = []\n"
        "    for sp in plans:\n"
        '        out.append(candidate(plan_id=sp.get("savingsPlanId"), evidence_raw=sp))\n'
        "    return out\n"
        "def candidate(plan_id, evidence_raw):\n"
        '    return {"id": plan_id, "raw": evidence_raw}\n',
    )
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_a_renamed_client_shadowed_by_a_local_is_still_flagged(tmp_path):
    """Pins the fail-closed direction of the over-approximation, through propagation.

    The parameter is RENAMED (`ec2` at the call site arrives as `compute`), so reaching the
    call at all requires _propagate_client_params: without it the name is unbound and nothing
    is checked. That is what makes this test die when propagation is disabled, which the
    loop-variable test above cannot do, since an assert-not-flagged test can never catch a
    mutant that flags less.

    It is then shadowed by a loop variable, and the call is STILL required to be flagged.
    Faced with a name it cannot resolve, the check flags: a false positive is a one-line
    rename, a false negative is a scan that silently reads one page. Someone "fixing" the
    false positive above by teaching the check that a `for` target rebinds the name would
    trade this direction for a fail-open one, and `for ec2 in clients:
    ec2.describe_instances()` is a real shape that would then go unchecked.
    """
    root = _make_repo(tmp_path, _good_manifest())
    runner_py = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner_py.write_text(
        runner_py.read_text()
        + "from . import scanners\n"
        + "def build_plan(session):\n"
        + '    ec2 = session.client("ec2")\n'
        + "    return [lambda: scanners.scan_things(ec2)]\n"
    )
    _write_agent_module(
        root,
        "scanners.py",
        "def scan_things(compute):\n"
        "    out = []\n"
        "    for compute in out:\n"
        "        compute.describe_instances()\n"
        "    return out\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "describe_instances" in e for e in errors), errors


# --- Check 9: the one explicit manual-pagination exemption, and its four hostile neighbours ----
#
# The exemption is an explicit (module path, function name) pair, NOT an inferred "this looks like
# a hand-rolled loop". An earlier draft inferred it from the enclosing function mentioning the
# operation's continuation token, and the four shapes below walked straight through it. Each is
# now asserted to be FLAGGED so the loophole cannot reopen.

_EXEMPT_REL = "agents/threat-scanner/src/threat_scanner/scanners/_aggregations.py"


def _write_exempt_tree(root: Path, body: str) -> None:
    """Write the real exempted path into the fixture repo.

    No pyproject.toml, so Check 3's disk-vs-manifest comparison stays quiet while Check 9, which
    globs every agents/*/src tree regardless of the manifest, still walks it.
    """
    path = root / _EXEMPT_REL
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text('import boto3\ninspector = boto3.client("inspector2")\n\n' + body)


def _flagged(errors: list[str], method: str) -> bool:
    """True when Check 9 reported the real violation for `method`.

    Matches the violation sentence rather than the bare method name on purpose: the
    stale-exemption error names the method too, and the hostile shapes below trip both, so a
    substring match on the name alone would still pass if the violation itself went missing.
    """
    return any(f"calls inspector.{method}(...) directly" in e for e in errors)


_MANUAL_LOOP = (
    "AGG_PAGE_CAP = 50\n"
    "\n"
    "def fetch_aggregation(inspector, agg_type):\n"
    "    rows = []\n"
    "    token = None\n"
    "    for _ in range(AGG_PAGE_CAP):\n"
    '        kwargs = {"aggregationType": agg_type}\n'
    "        if token:\n"
    '            kwargs["nextToken"] = token\n'
    "        resp = inspector.list_finding_aggregations(**kwargs)\n"
    '        rows.extend(resp.get("responses", []))\n'
    '        token = resp.get("nextToken")\n'
    "        if not token:\n"
    "            break\n"
    "    return rows\n"
)


def test_named_manual_paginator_is_exempt(tmp_path):
    # threat-scanner's fetch_aggregation drives nextToken itself inside a loop bounded by
    # AGG_PAGE_CAP, which a plain paginator would remove. The design lists it as one of the three
    # flagged sites that are NOT defects and says it must not be "fixed".
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(root, _MANUAL_LOOP)
    errors = run_checks(root)
    assert not any("check 9" in e for e in errors), errors


def test_exemption_is_function_scoped_not_file_scoped(tmp_path):
    # A bare call in a DIFFERENT function of the exempted file is still caught. Exempting the
    # whole module would hand that file a permanent pass.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        _MANUAL_LOOP + "\n\ndef fetch_coverage(inspector):\n    return inspector.list_coverage()\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_coverage" in e for e in errors), errors


def test_hostile_reads_token_from_response_without_looping_is_flagged(tmp_path):
    # Sited at the REAL exempted (path, function, operation), so the only thing standing between
    # this and a silent pass is the loop precondition. This is the single most common way the bug
    # ships: fetch page one, read the continuation token, forget the loop.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        "def fetch_aggregation(inspector, agg_type):\n"
        "    resp = inspector.list_finding_aggregations()\n"
        '    token = resp.get("nextToken")\n'
        '    return resp.get("responses", []), token\n',
    )
    assert _flagged(run_checks(root), "list_finding_aggregations"), run_checks(root)


def test_hostile_unused_token_literal_beside_a_bare_call_is_flagged(tmp_path):
    # A dict literal that merely names the token, never sent anywhere. Real exempted site.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        "def fetch_aggregation(inspector, agg_type):\n"
        '    params = {"nextToken": None}\n'
        "    return inspector.list_finding_aggregations()\n",
    )
    assert _flagged(run_checks(root), "list_finding_aggregations"), run_checks(root)


def test_hostile_token_kwarg_passed_once_without_a_loop_is_flagged(tmp_path):
    # Supplying the token as a kwarg proves nothing on its own: one call is one page. Real
    # exempted site, so again only the loop precondition catches it.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        "def fetch_aggregation(inspector, agg_type, token=None):\n"
        "    return inspector.list_finding_aggregations(nextToken=token)\n",
    )
    assert _flagged(run_checks(root), "list_finding_aggregations"), run_checks(root)


def test_exempt_call_in_a_loop_header_is_flagged(tmp_path):
    # A loop whose ITERABLE is the call runs the call once, so it is not a hand-rolled page loop.
    # Only the loop body counts.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        "def fetch_aggregation(inspector, agg_type):\n"
        '    for row in inspector.list_finding_aggregations().get("responses", []):\n'
        "        print(row)\n",
    )
    assert _flagged(run_checks(root), "list_finding_aggregations"), run_checks(root)


def test_hostile_second_operation_inside_the_exempt_function_is_flagged(tmp_path):
    # A correct hand loop for one operation must not cover a bare call to a DIFFERENT paginated
    # operation in the same function. inspector2.list_coverage paginates on the same nextToken,
    # so under the old heuristic adding it inside fetch_aggregation would have been unguarded from
    # day one, in the very function the exemption exists to protect. The exemption is keyed by
    # operation as well as function, so only list_finding_aggregations is excused here.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        _MANUAL_LOOP.replace(
            "    return rows\n",
            '    rows.extend(inspector.list_coverage().get("coveredResources", []))\n'
            "    return rows\n",
        ),
    )
    errors = run_checks(root)
    assert any("check 9" in e and "list_coverage" in e for e in errors), errors
    assert not any("list_finding_aggregations" in e for e in errors), errors


def test_exemption_that_suppresses_nothing_is_reported_stale(tmp_path):
    # If fetch_aggregation is later converted to a real paginator, the entry becomes a
    # pre-approved hole for the next bare call in that function. The check makes you delete it.
    root = _make_repo(tmp_path, _good_manifest())
    _write_exempt_tree(
        root,
        "def fetch_aggregation(inspector, agg_type):\n"
        "    return [\n"
        "        r\n"
        '        for page in inspector.get_paginator("list_finding_aggregations").paginate()\n'
        '        for r in page.get("responses", [])\n'
        "    ]\n",
    )
    errors = run_checks(root)
    assert any("check 9" in e and "no longer suppresses anything" in e for e in errors), errors


# --- Check 10: the dependency set is declared in ONE place (#254) -----------------------------
#
# Before this check, the same dependency set was declared three times with nothing comparing
# them, and the container-image build and the customer zip built thirteen minutes apart already
# differed in boto3, botocore and packaging. Each case below is a distinct SHAPE of that drift, not a
# per-agent sweep: a case per agent would test the loop, not the guard.


def test_check10_flags_a_version_disagreement(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "cost-watchdog" / "requirements.lock.txt").write_text(
        "boto3==1.43.63 \\\n    --hash=sha256:aaaa\n"
    )
    errors = run_checks(root)
    assert any("cost-watchdog" in e and "boto3" in e and "1.43.63" in e for e in errors), errors


def test_check10_flags_a_pin_absent_from_the_lock(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "cost-watchdog" / "requirements.lock.txt").write_text(
        "ghostlib==9.9.9 \\\n    --hash=sha256:aaaa\n"
    )
    assert any("ghostlib" in e and "uv.lock" in e for e in run_checks(root))


def test_check10_flags_a_missing_requirements_file(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "cost-watchdog" / "requirements.lock.txt").unlink()
    assert any("cost-watchdog" in e and "requirements.lock.txt" in e for e in run_checks(root))


def test_check10_flags_an_unhashed_pin(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "cost-watchdog" / "requirements.lock.txt").write_text("boto3==1.43.64\n")
    assert any("cost-watchdog" in e and "hash" in e.lower() for e in run_checks(root))


def test_check10_flags_a_hardcoded_pin_in_a_dockerfile(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text() + 'RUN pip install "boto3>=1.36.0"\n')
    assert any("cost-watchdog" in e and "Dockerfile" in e for e in run_checks(root))


def test_check10_flags_an_appended_pip_install_by_name(tmp_path):
    # (a): the lock-based RUN is left untouched, but a SECOND RUN pip-installs an unpinned,
    # unquoted package. The old regex only matched a quoted "pkg<>=" pin, so this was invisible.
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text()
        + "RUN pip install --no-cache-dir --target ${LAMBDA_TASK_ROOT} requests\n"
    )
    errors = run_checks(root)
    assert any("cost-watchdog" in e and "requests" in e for e in errors), errors


def test_check10_flags_a_pip3_install_by_name(tmp_path):
    # A one-character rename past the old literal-"pip"-token match: `pip3 install` is the exact
    # interpreter-suffixed form the earlier hardening missed. Must be caught the same as `pip`.
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text()
        + "RUN pip3 install --no-cache-dir --target ${LAMBDA_TASK_ROOT} requests\n"
    )
    errors = run_checks(root)
    assert any("cost-watchdog" in e and "requests" in e for e in errors), errors


def test_check10_flags_an_unquoted_unversioned_replacement_install(tmp_path):
    # (b): the lock-based RUN is REPLACED by an unquoted, unversioned install naming the exact
    # four hardcoded packages, while the COPY line (and so the `referenced == {a.id}` check)
    # stays untouched. The old check only compared the referenced-file string, so this passed.
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    original = (
        "RUN pip install --no-cache-dir --require-hashes --target ${LAMBDA_TASK_ROOT} "
        "-r /tmp/requirements.lock.txt "
        "&& python /tmp/prune_unused.py ${LAMBDA_TASK_ROOT}\n"
    )
    # Keeps the prune chain, so this stays a Check 10 test rather than also tripping Check 18.
    replacement = (
        "RUN pip install --no-cache-dir --target ${LAMBDA_TASK_ROOT} "
        "boto3 pydantic python-ulid strands-agents "
        "&& python /tmp/prune_unused.py ${LAMBDA_TASK_ROOT}\n"
    )
    text = dockerfile.read_text()
    assert original in text  # sanity: matches the fixture's template
    text = text.replace(original, replacement)
    assert "COPY agents/cost-watchdog/requirements.lock.txt" in text  # COPY survives
    dockerfile.write_text(text)
    errors = run_checks(root)
    assert any(
        "cost-watchdog" in e and "boto3" in e and "pydantic" in e for e in errors
    ), errors


def test_check10_flags_a_pip_install_missing_require_hashes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(dockerfile.read_text().replace(" --require-hashes", ""))
    errors = run_checks(root)
    assert any(
        "cost-watchdog" in e and "--require-hashes" in e for e in errors
    ), errors


def test_check10_flags_a_dockerfile_with_no_pip_install(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        "FROM public.ecr.aws/lambda/python:3.12\n"
        "COPY agents/cost-watchdog/requirements.lock.txt /tmp/requirements.lock.txt\n"
    )
    errors = run_checks(root)
    assert any(
        "cost-watchdog" in e and "no pip install" in e for e in errors
    ), errors


def test_check10_comment_only_pip_install_mention_is_not_flagged(tmp_path):
    # A comment that merely mentions `pip install boto3` must not be mistaken for a real
    # invocation - the same failure mode Checks 6 and 7 were already fooled by once. The real
    # RUN pip install (lock-based, hashed, -r) is untouched, so the tree stays fully clean.
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text() + "# historical note: this used to pip install boto3\n"
    )
    assert run_checks(root) == []


def test_check10_flags_a_dockerfile_reading_another_agents_requirements(tmp_path):
    """The copy-paste failure: the image builds with the wrong dependency set and runs fine."""
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text().replace(
            "agents/cost-watchdog/requirements.lock.txt",
            "agents/drift-watcher/requirements.lock.txt",
        )
    )
    assert any("cost-watchdog" in e and "drift-watcher" in e for e in run_checks(root))


def test_check10_flags_a_reintroduced_dependency_list_in_the_builder(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "tools" / "build-artifacts" / "build_artifacts.py").write_text(
        'BASE_DEPS = ["boto3>=1.36.0"]\nREQUIREMENTS = "requirements.lock.txt"\n'
        'cmd = ["--require-hashes", "-r", REQUIREMENTS]\n'
    )
    assert any("BASE_DEPS" in e for e in run_checks(root))


def test_check10_is_not_satisfied_by_a_comment(tmp_path):
    """Check 6 was fooled by a comment naming a setting; this must not repeat."""
    root = _make_repo(tmp_path, _good_manifest())
    dockerfile = root / "agents" / "cost-watchdog" / "Dockerfile"
    dockerfile.write_text(
        dockerfile.read_text() + '# historical note: this used to pip install "boto3>=1.36.0"\n'
    )
    assert not any("cost-watchdog" in e and "Dockerfile" in e for e in run_checks(root))


def test_check10_passes_on_the_real_repo():
    assert [e for e in run_checks(REAL_REPO) if "check 10" in e] == []


def test_check11_flags_a_real_looking_account_id(tmp_path):
    """The defect this exists for: an account id in a tree that ships public.

    The id is synthetic on purpose. Writing the actual leaked one here would reintroduce the very
    defect this check exists to catch, in the file that catches it, and this tree ships public.
    """
    root = _make_repo(tmp_path, _good_manifest())
    target = root / "agents" / "cost-watchdog" / "tests"
    target.mkdir(parents=True, exist_ok=True)
    (target / "test_thing.py").write_text('ACCOUNT = "999888777666"\n')
    _git_init(root)
    errs = run_checks(root)
    assert any("check 11" in e and "999888777666" in e and "test_thing.py" in e for e in errs), errs


def test_check11_flags_an_id_no_denylist_could_know(tmp_path):
    """Fails CLOSED on an unknown account. The export leak-scan enumerates known ids and would
    pass this silently, which is the whole reason this check is not redundant with it."""
    root = _make_repo(tmp_path, _good_manifest())
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "x.py").write_text(
        'ACCOUNT = "987654321098"\n'
    )
    _git_init(root)
    assert any("987654321098" in e for e in run_checks(root))


def test_check11_allows_the_placeholder_convention(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "x.py").write_text(
        'A = "123456789012"\nB = "111122223333"\nC = "000000000000"\n'
    )
    _git_init(root)
    assert [e for e in run_checks(root) if "check 11" in e] == []


def test_check11_ignores_a_thirteen_digit_number(tmp_path):
    """An account id is exactly 12 digits; a longer run is a timestamp or a size, not a redaction."""
    root = _make_repo(tmp_path, _good_manifest())
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "x.py").write_text(
        'BIG = "1234567890123"\nALSO = 9876543210987\n'
    )
    _git_init(root)
    assert [e for e in run_checks(root) if "check 11" in e] == []


def test_check11_ignores_untracked_files(tmp_path):
    """agents/<id>/out/*.json is gitignored local scan output and DOES hold real account ids.
    Tracked is what ships, so an untracked file must not fail the build.

    The id here is a synthetic one that IS flaggable, and the second half of this test proves
    that by staging the same file and watching the check fire. Using an allowlisted placeholder
    would make the first assertion pass for the wrong reason. Using a REAL account id would put
    one back into this tree, which ships public, which is the very defect this check exists for.
    """
    flaggable = "999888777666"
    root = _make_repo(tmp_path, _good_manifest())
    out = root / "agents" / "cost-watchdog" / "out"
    out.mkdir(parents=True, exist_ok=True)
    (out / "run.json").write_text('{"account_id": "%s"}\n' % flaggable)
    # deliberately NOT staged: this file is untracked, like the real out/ directory
    assert [e for e in run_checks(root) if "check 11" in e] == []

    # Same bytes, now tracked: the check must fire, which is what makes the assertion above mean
    # "because it is untracked" rather than "because nothing here was ever flaggable".
    _git_init(root)
    assert any(flaggable in e for e in run_checks(root))


def test_check11_skips_the_generated_lock_files(tmp_path):
    """requirements.lock.txt is full of sha256 hashes whose hex contains long digit runs; scanning
    them would swamp this check in false positives."""
    root = _make_repo(tmp_path, _good_manifest())
    (root / "agents" / "cost-watchdog" / "requirements.lock.txt").write_text(
        "boto3==1.43.64 \\\n    --hash=sha256:aa999888777666bb\n"
    )
    _git_init(root)
    assert [e for e in run_checks(root) if "check 11" in e] == []


def test_check11_fails_loudly_when_it_cannot_read_its_input(tmp_path):
    """A guard that cannot reach its data must go red, not quiet. This repo has already shipped a
    check that passed without its data source once."""
    root = _make_repo(tmp_path, _good_manifest())
    shutil.rmtree(root / ".git")
    assert any("check 11" in e and "git ls-files" in e for e in run_checks(root))


def test_check11_passes_on_the_real_repo():
    assert [e for e in run_checks(REAL_REPO) if "check 11" in e] == []


# --- Check 12: a lens that caps how much it reads must declare the cap (#297) -------------------
#
# threat-scanner's vulnerabilities lens once read 500 of 148,813 findings and said nothing, so its
# 92%-critical output was an artifact of the cap rather than the account. #290 fixed that agent.
# This stops the NEXT one, by refusing a cap-shaped constant that is not registered with how it
# tells the customer it bound.


def test_an_undeclared_cap_is_flagged(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "scanners.py", "_FINDING_CAP = 250\n")

    errors = run_checks(root)

    assert any("check 12" in e and "_FINDING_CAP" in e for e in errors), errors


def test_a_cap_named_LIMIT_is_flagged_too(tmp_path):
    """The check is name-based, so both spellings a reader would recognise have to count."""
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "scanners.py", "PAGE_LIMIT = 10\n")

    errors = run_checks(root)

    assert any("check 12" in e and "PAGE_LIMIT" in e for e in errors), errors


def test_a_max_constant_is_not_treated_as_a_read_cap(tmp_path):
    """MAX_ spells a retry or delta bound far more often than a read cap (DEFAULT_MAX_DELTA,
    AWS_MAX_ATTEMPTS). A check that cried wolf on those would get switched off."""
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "scanners.py", "MAX_ATTEMPTS = 5\nDEFAULT_MAX_DELTA = 2\n")

    errors = run_checks(root)

    assert not any("check 12" in e for e in errors), errors


def test_a_lowercase_local_is_not_a_cap(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "scanners.py", "cap = 10\ndef f():\n    page_cap = 3\n    return page_cap\n")

    errors = run_checks(root)

    assert not any("check 12" in e for e in errors), errors


def test_a_word_merely_containing_cap_is_not_a_cap(tmp_path):
    """CAPACITY and CAPTURE would make this fire on ordinary constants, so the name rule is
    segment-based rather than substring-based."""
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "scanners.py", "CAPACITY_UNITS = 5\nCAPTURE_WINDOW = 60\n")

    errors = run_checks(root)

    assert not any("check 12" in e for e in errors), errors


def test_the_real_tree_has_no_undeclared_caps():
    """Runs against the actual repo, not a fixture. Every cap the fleet ships today is
    threat-scanner's, and every one of them declares itself."""
    errors = run_checks(REAL_REPO)

    assert not any("check 12" in e for e in errors), errors


# --- Check 13: a declared scan mode must be reachable in both tracks and known to the runner (#310)
#
# security-scanner is ONE Lambda behind TWO EventBridge schedules that differ only by the `mode`
# in their invoke input, so the mode is spread across four places nothing joins: the manifest, the
# container deploy's Terraform rules, every customer's CFN rules, and the runner's tier registry. The last is
# the nastiest: an unknown mode selects an EMPTY scan plan, so the run succeeds, writes zero
# findings, and is indistinguishable from a clean account.


def _tiered_manifest():
    m = _good_manifest()
    m["agents"][0]["scanModes"] = ["tier1", "full"]
    return m


def _grant_mode_in_terraform(root: Path, mode: str, *, as_comment: bool = False) -> None:
    tf = root / "terraform" / "cost-watchdog" / "main.tf"
    line = f'input = jsonencode({{ mode = "{mode}" }})'
    tf.write_text(tf.read_text() + (f"# {line}\n" if as_comment else f"{line}\n"))


def _grant_mode_in_cfn(root: Path, mode: str) -> None:
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text() + f'  Sched{mode}:\n    Input: \'{{"mode":"{mode}"}}\'\n')


def _grant_mode_in_runner(root: Path, mode: str) -> None:
    runner = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "runner.py"
    runner.write_text(runner.read_text() + f'_TIERS = ("{mode}",)\n')


def _check13(root: Path) -> list[str]:
    return [e for e in run_checks(root) if "check 13" in e]


def test_check13_flags_a_declared_mode_no_track_implements(tmp_path):
    root = _make_repo(tmp_path, _tiered_manifest())

    errors = _check13(root)

    # One per unjoined place, per mode: the point is naming WHICH track is missing it.
    assert any("terraform" in e and "'tier1'" in e for e in errors), errors
    assert any("cloudformation" in e and "'tier1'" in e for e in errors), errors
    assert any("runner.py" in e and "'tier1'" in e for e in errors), errors


def test_check13_is_satisfied_per_track_independently(tmp_path):
    """Each half must be checked on its own, or one track's schedule covers for the other's
    absence, which is exactly the two-track drift this file exists to catch."""
    root = _make_repo(tmp_path, _tiered_manifest())
    for mode in ("tier1", "full"):
        _grant_mode_in_terraform(root, mode)

    errors = _check13(root)

    assert not any("terraform" in e for e in errors), errors
    assert any("cloudformation" in e for e in errors), errors
    assert any("runner.py" in e for e in errors), errors


def test_check13_passes_once_every_track_invokes_every_mode(tmp_path):
    root = _make_repo(tmp_path, _tiered_manifest())
    for mode in ("tier1", "full"):
        _grant_mode_in_terraform(root, mode)
        _grant_mode_in_cfn(root, mode)
        _grant_mode_in_runner(root, mode)

    assert _check13(root) == []


def test_check13_flags_only_the_mode_that_is_missing(tmp_path):
    """A partially-wired agent is the realistic failure: someone adds a tier and wires one of it."""
    root = _make_repo(tmp_path, _tiered_manifest())
    for mode in ("tier1", "full"):
        _grant_mode_in_cfn(root, mode)
        _grant_mode_in_runner(root, mode)
    _grant_mode_in_terraform(root, "tier1")

    errors = _check13(root)

    assert [e for e in errors if "'full'" in e], errors
    assert not [e for e in errors if "'tier1'" in e], errors


def test_check13_is_not_satisfied_by_a_comment(tmp_path):
    """Check 6 was fooled by a comment naming a setting, and PR #233 shipped a real gap because
    of it. A commented-out schedule invokes nothing."""
    root = _make_repo(tmp_path, _tiered_manifest())
    for mode in ("tier1", "full"):
        _grant_mode_in_cfn(root, mode)
        _grant_mode_in_runner(root, mode)
        _grant_mode_in_terraform(root, mode, as_comment=True)

    assert [e for e in _check13(root) if "terraform" in e], _check13(root)


def test_check13_is_silent_for_single_tier_agents(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())

    assert _check13(root) == []


def test_check13_passes_on_the_real_repo():
    assert _check13(REAL_REPO) == []


# ---- Check 15g: agents.manifest.json homeRegions is the launch-region authority -------------
#
# The fixture repo deliberately carries none of these four artefacts, so every assertion SKIPS
# there and test_clean_tree_passes stays green. Each test below adds exactly the one artefact it
# is about, which is also what documents which artefact each error belongs to.


def _with_launch_rule(root: Path, regions: list[str]) -> None:
    """Give the fixture template a SupportedLaunchRegion rule and a matching RegionToGeo block."""
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    geo = {"us-east-1": "us", "us-west-2": "us", "eu-west-1": "eu", "eu-central-1": "eu"}
    cfn.write_text(
        cfn.read_text()
        + "Rules:\n  SupportedLaunchRegion:\n    Assertions:\n"
        "      - Assert:\n          Fn::Contains:\n"
        f"            - [{', '.join(regions)}]\n"
        "            - !Ref AWS::Region\n"
        "Mappings:\n  RegionToGeo:\n"
        + "".join(f"    {r}:\n      Geo: {geo[r]}\n" for r in regions)
    )


def test_cfn_launch_list_disagreeing_with_home_regions_fails(tmp_path):
    m = _good_manifest()
    root = _make_repo(tmp_path, m)
    _with_launch_rule(root, ["us-east-1", "us-west-2"])  # template offers one the manifest does not
    errs = run_checks(root, online=False)
    assert any("SupportedLaunchRegion" in e and "homeRegions" in e for e in errs)


def test_cfn_region_to_geo_missing_a_home_region_fails(tmp_path):
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    # Launch list agrees; the geo mapping does not. !FindInMap would fail at deploy.
    _with_launch_rule(root, ["us-east-1", "eu-west-1"])
    cfn = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn.write_text(cfn.read_text().replace("    eu-west-1:\n      Geo: eu\n", ""))
    errs = run_checks(root, online=False)
    assert any("RegionToGeo has no entry for home region eu-west-1" in e for e in errs)


def test_artifact_bucket_missing_for_a_home_region_fails(tmp_path):
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    (root / "terraform" / "artifacts").mkdir(parents=True)
    (root / "terraform" / "artifacts" / "main.tf").write_text(
        'resource "aws_s3_bucket" "use1" {\n  bucket = "${var.artifacts_prefix}-us-east-1"\n}\n'
    )
    errs = run_checks(root, online=False)
    assert any("declares no bucket for home region eu-west-1" in e for e in errs)


def test_a_commented_out_bucket_does_not_satisfy_the_check(tmp_path):
    # Comments are stripped first, as everywhere else in this file: a commented-out resource has
    # created no bucket, and publish would still fail closed on it.
    m = _good_manifest()
    root = _make_repo(tmp_path, m)
    (root / "terraform" / "artifacts").mkdir(parents=True)
    (root / "terraform" / "artifacts" / "main.tf").write_text(
        '# bucket = "${var.artifacts_prefix}-us-east-1"\n'
    )
    errs = run_checks(root, online=False)
    assert any("declares no bucket for home region us-east-1" in e for e in errs)


def test_stale_generated_home_regions_fails(tmp_path):
    m = _good_manifest()
    root = _make_repo(tmp_path, m)
    gen = root / "tools" / "dashboard" / "lib" / "agents.generated.ts"
    gen.write_text(
        gen.read_text().replace('  "us-east-1",\n', '  "us-east-1",\n  "eu-west-1",\n')
    )
    errs = run_checks(root, online=False)
    assert any("home regions" in e and "run make sync-agents" in e for e in errs)


def test_launch_url_declaring_a_home_region_literal_fails(tmp_path):
    # The regression this guards: someone reintroduces the hardcoded array the codegen replaced.
    # Every manifest assertion keeps passing while the UI offers a region with no bucket.
    root = _make_repo(tmp_path, _good_manifest())
    onboarding = root / "tools" / "dashboard" / "lib" / "onboarding"
    onboarding.mkdir(parents=True)
    (onboarding / "launch-url.ts").write_text(
        'export const SUPPORTED_HOME_REGIONS = ["us-east-1", "ca-central-1"] as const;\n'
    )
    errs = run_checks(root, online=False)
    assert any("declares SUPPORTED_HOME_REGIONS as a literal" in e for e in errs)


def test_launch_url_referencing_neither_shape_fails_rather_than_skipping(tmp_path):
    # Absent is fine; present-but-unreadable must fail, or a rename silently disables the guard.
    root = _make_repo(tmp_path, _good_manifest())
    onboarding = root / "tools" / "dashboard" / "lib" / "onboarding"
    onboarding.mkdir(parents=True)
    (onboarding / "launch-url.ts").write_text("export const NOTHING_RELEVANT = 1;\n")
    errs = run_checks(root, online=False)
    assert any("neither declares SUPPORTED_HOME_REGIONS" in e for e in errs)


def test_a_home_region_with_no_geography_fails_at_the_manifest(tmp_path):
    # ca-central-1's only geo profile routes to the United States. It was previously caught only
    # at the CFN launch list; now the authority itself refuses it.
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "ca-central-1"]
    root = _make_repo(tmp_path, m)
    # This assertion compares against the real resolver, so the fixture needs one. ca-central-1
    # is absent from it for exactly the reason under test.
    (root / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "inference.py").write_text(
        'REGION_TO_GEO: dict[str, str] = {"us-east-1": "us", "eu-west-1": "eu"}\n'
    )
    errs = run_checks(root, online=False)
    assert any("ca-central-1" in e and "REGION_TO_GEO does not map" in e for e in errs)


def _with_drift_case(root: Path, body: str) -> None:
    """Append an agents-deploy.yml tfvars `case` carrying a drift-watcher branch."""
    wf = root / ".github" / "workflows" / "agents-deploy.yml"
    wf.write_text(
        wf.read_text()
        + "      - name: Write tfvars\n"
        "        run: |\n"
        "          case \"${{ matrix.agent }}\" in\n"
        "            security-scanner)\n"
        "              echo \"scanned_regions      = [\\\"us-east-1\\\"]\"\n"
        "              ;;\n"
        f"{body}"
        "          esac\n"
    )


def test_hardcoded_drift_watcher_regions_fail(tmp_path):
    # A literal list here is a sixth place the artifact regions have to be kept in step,
    # which is exactly how the region expansion drifted (agents-publish.yml's ARTIFACT_REGIONS).
    root = _make_repo(tmp_path, _good_manifest())
    _with_drift_case(
        root,
        "            drift-watcher)\n"
        "              echo \"scanned_regions      = [\\\"us-east-1\\\",\\\"us-west-2\\\"]\"\n"
        "              ;;\n",
    )
    errs = run_checks(root, online=False)
    assert any("drift-watcher" in e and "manifest" in e for e in errs)


def test_manifest_derived_drift_watcher_regions_pass(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _with_drift_case(
        root,
        "            drift-watcher)\n"
        "              R=$(python3 tools/manifest/manifest.py regions | tr ' ' '\\n')\n"
        "              echo \"scanned_regions      = [$R]\"\n"
        "              ;;\n",
    )
    errs = run_checks(root, online=False)
    assert not any("drift-watcher" in e and "manifest" in e for e in errs)


class TestGoldenCoverageReport:
    """How much of the fleet the golden set actually grades, reported on every PR (#455).

    "47/47 in band" reads as fleet calibration. It is a pass rate over 47 cases covering under a
    third of the finding types the nine agents can emit, and the shape of that gap is not even:
    the agent whose severities come mostly from AWS, bounded by a ceiling, is the best covered,
    while the three where the grade is entirely ours are the worst.

    This lives in `check-agents` rather than in the golden run because it is a STATIC property of
    the source. Computing it needs no Bedrock, so it can be reported on every PR instead of only
    when someone opts into a paid run, which is the only way a coverage number stays honest.

    Reported, not enforced. A floor would fail the gate today at 19%, and a ratchet needs a
    stored baseline that becomes its own maintenance problem. The number being visible is what
    stops the claim drifting.
    """

    def test_it_reports_every_agent_that_ships_a_golden_fixture(self):
        from check_agents import golden_coverage

        rows = golden_coverage(REAL_REPO)

        assert {r.agent_id for r in rows} == {
            p.parent.parent.name for p in REAL_REPO.glob("agents/*/tests/golden.json")
        }

    def test_an_agent_emits_more_finding_types_than_it_has_cases(self):
        """Sanity: if these matched, either the parse is broken or coverage is complete."""
        from check_agents import golden_coverage

        rows = {r.agent_id: r for r in golden_coverage(REAL_REPO)}

        assert rows["security-scanner"].types > rows["security-scanner"].cases

    def test_coverage_is_a_fraction_of_the_types_the_agent_can_emit(self):
        from check_agents import golden_coverage

        for r in golden_coverage(REAL_REPO):
            assert 0 < r.cases <= r.types, r
            assert r.coverage == round(100 * r.cases / r.types)

    def test_the_report_renders_a_line_per_agent_and_a_fleet_total(self):
        from check_agents import golden_coverage, render_golden_coverage

        rows = golden_coverage(REAL_REPO)
        text = render_golden_coverage(rows)

        for r in rows:
            assert r.agent_id in text
        assert "fleet" in text.lower()

    def test_a_stable_id_family_counts_as_a_finding_type(self):
        """threat-scanner generates three families through `stable_id()`: threat-control,
        threat-gd and threat-vuln-<kind>. Counting only literal ids left all three out of the
        denominator and reported 100% coverage, which is precisely the overclaim this table
        exists to prevent, on the one agent that already looks best. #455 flagged this agent's
        share of the denominator as approximate; approximate is fine, absent is not.
        """
        from check_agents import golden_coverage

        ts = {r.agent_id: r for r in golden_coverage(REAL_REPO)}["threat-scanner"]

        assert ts.types > ts.cases
        assert ts.coverage < 100


class TestCheck16PhiGradedFindingsRecordTheirSignal:
    """A finding graded on a PHI or compliance signal must record that signal (#449).

    No run stores a draft severity and findings are immutable, so `evidence.raw` is the only
    record of why a finding got its grade. Where the deciding input is missing the stored finding
    is permanently unanalysable, and a corpus sweep comparing consecutive runs will call the
    change "identical input" precisely when the unrecorded value is what moved.

    The full audit of all 102 computed-severity call sites found the class nearly closed already:
    dollar-graded findings record the graded figure as their impact, rubric-graded ones grade on a
    count that `resource.ids` and `total_count` preserve, iam-auditor already stores `_severity`
    per group member, and threat-scanner's roll-ups were fixed by #390/#448. Every surviving
    instance was a PHI bump on a data-exposure finding, which is what this check pins.
    """

    def test_the_real_repo_passes(self):
        assert [e for e in run_checks(REAL_REPO) if "check 16" in e] == []

    def test_a_phi_graded_finding_with_no_recorded_signal_is_caught(self, tmp_path):
        repo = _make_repo(tmp_path, _good_manifest())
        agent = repo / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "scanners.py").write_text(
            "def scan(region, ec2):\n"
            "    public = ec2.list()\n"
            "    on_phi = any(looks_phi_adjacent(s) for s in public)\n"
            "    sev = bump_for_phi('high') if on_phi else 'high'\n"
            "    return [_candidate(\n"
            "        finding_id='cw-public',\n"
            "        severity_str=sev,\n"
            "        evidence_raw=[{'Id': s['Id']} for s in public],\n"
            "    )]\n"
        )

        errors = [e for e in run_checks(repo) if "check 16" in e]

        assert len(errors) == 1, errors
        assert "cw-public" in errors[0]

    def test_recording_the_verdict_satisfies_it(self, tmp_path):
        repo = _make_repo(tmp_path, _good_manifest())
        agent = repo / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "scanners.py").write_text(
            "def scan(region, ec2):\n"
            "    public = ec2.list()\n"
            "    phi_by_id = {s['Id']: looks_phi_adjacent(s) for s in public}\n"
            "    on_phi = any(phi_by_id.values())\n"
            "    sev = bump_for_phi('high') if on_phi else 'high'\n"
            "    return [_candidate(\n"
            "        finding_id='cw-public',\n"
            "        severity_str=sev,\n"
            "        evidence_raw=[\n"
            "            {'Id': s['Id'], 'phi_adjacent': phi_by_id[s['Id']]} for s in public\n"
            "        ],\n"
            "    )]\n"
        )

        assert [e for e in run_checks(repo) if "check 16" in e] == []

    def test_a_finding_that_does_not_grade_on_phi_is_not_asked_for_the_key(self, tmp_path):
        """The check must not turn into "every finding needs a phi key"."""
        repo = _make_repo(tmp_path, _good_manifest())
        agent = repo / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
        agent.mkdir(parents=True, exist_ok=True)
        (agent / "scanners.py").write_text(
            "def scan(region, ec2):\n"
            "    rows = ec2.list()\n"
            "    sev = 'high' if len(rows) > 3 else 'low'\n"
            "    return [_candidate(\n"
            "        finding_id='cw-plain',\n"
            "        severity_str=sev,\n"
            "        evidence_raw=rows,\n"
            "    )]\n"
        )

        assert [e for e in run_checks(repo) if "check 16" in e] == []



# --- Check 17: event-derived handler inputs must be validated (#464) -------------------------
#
# Inspector flagged EIGHT of the nine handlers carrying this identical line, and skipped
# drift-watcher whose deployed artifact was byte-identical to HEAD. The detector is therefore
# not a reliable inventory of the pattern, which is exactly why the guard is structural.


def _write_handler(root: Path, body: str) -> None:
    pkg = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / "lambda_handler.py").write_text(body)


def test_handler_reading_event_region_without_validation_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_handler(
        root,
        'def handler(event, context):\n'
        '    region = event.get("region") or os.environ.get("DEFAULT_REGION") or "us-east-1"\n'
        '    log.info("start region=%s", region)\n',
    )
    errors = run_checks(root)
    assert any("clean_region" in e for e in errors), errors


def test_handler_reading_event_environment_without_validation_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_handler(
        root,
        'def handler(event, context):\n'
        '    environment = event.get("environment") or os.environ.get("ENVIRONMENT") or "prod"\n'
        '    log.info("start env=%s", environment)\n',
    )
    errors = run_checks(root)
    assert any("clean_environment" in e for e in errors), errors


def test_handler_using_the_shared_validators_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_handler(
        root,
        'from opsybots_agents.event_input import clean_environment, clean_region\n'
        'def handler(event, context):\n'
        '    region = clean_region(event.get("region") or "us-east-1")\n'
        '    environment = clean_environment(event.get("environment") or "prod")\n',
    )
    assert [e for e in run_checks(root) if "check 17" in e] == []


def test_validator_named_only_in_a_comment_does_not_satisfy_check_17(tmp_path):
    # The same trap Check 7 and the terraform checks already guard: a comment naming the
    # required call must not be able to satisfy a raw-text grep.
    root = _make_repo(tmp_path, _good_manifest())
    _write_handler(
        root,
        'def handler(event, context):\n'
        '    # region is validated by clean_region elsewhere, honest\n'
        '    region = event.get("region") or "us-east-1"\n',
    )
    errors = run_checks(root)
    assert any("clean_region" in e for e in errors), errors


def test_the_real_fleet_satisfies_check_17():
    assert [e for e in run_checks(REAL_REPO) if "check 17" in e] == []


# --- Check 18: both deploy tracks must prune never-imported dependencies (#463) ---------------
#
# The #254 failure mode, one more time: the container image and the customer zip resolve from
# lock but are BUILT by different code, so a prune added to one and not the other silently ships
# `mcp` to customers while the image looks clean.


def _with_zip_builder(root: Path, body: str) -> None:
    ba = root / "tools" / "build-artifacts"
    ba.mkdir(parents=True, exist_ok=True)
    (ba / "build_artifacts.py").write_text(body)


def test_dockerfile_not_pruning_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _with_zip_builder(root, "from prune_unused import prune\nprune(stage)\n")
    df = root / "agents" / "cost-watchdog" / "Dockerfile"
    df.write_text(df.read_text().replace("prune_unused.py", "something-else.py"))
    errors = run_checks(root)
    assert any("check 18" in e and "cost-watchdog" in e for e in errors), errors


def test_zip_builder_not_pruning_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _with_zip_builder(root, "def build_one(agent, pkg):\n    pass\n")
    errors = run_checks(root)
    assert any("check 18" in e and "build_artifacts" in e for e in errors), errors


def test_both_tracks_pruning_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _with_zip_builder(root, "from prune_unused import prune\nprune(stage)\n")
    assert [e for e in run_checks(root) if "check 18" in e] == []


def test_the_real_fleet_prunes_on_both_tracks():
    assert [e for e in run_checks(REAL_REPO) if "check 18" in e] == []


def test_pip_install_parse_stops_at_a_shell_operator():
    # `&& python prune_unused.py ...` chained onto the install is a SEPARATE command. Without
    # this, its argv reads as bare package names and Check 10 reports a hardcoded dependency
    # list that does not exist.
    from check_agents import _named_packages, _pip_install_commands

    cmds = _pip_install_commands(
        "RUN pip install --no-cache-dir --require-hashes --target ${LAMBDA_TASK_ROOT} \\\n"
        "      -r /tmp/requirements.lock.txt \\\n"
        " && python /tmp/prune_unused.py ${LAMBDA_TASK_ROOT}\n"
    )
    assert cmds == [
        [
            "--no-cache-dir",
            "--require-hashes",
            "--target",
            "${LAMBDA_TASK_ROOT}",
            "-r",
            "/tmp/requirements.lock.txt",
        ]
    ]
    assert _named_packages(cmds[0]) == []


def test_pip_install_parse_still_catches_a_package_named_after_an_operator_chain():
    # Truncating at the operator must not become a way to smuggle a named install past Check 10.
    from check_agents import _named_packages, _pip_install_commands

    cmds = _pip_install_commands("RUN true && pip install requests\n")
    assert _named_packages(cmds[0]) == ["requests"]


def test_pip_install_parse_finds_every_install_chained_on_one_line():
    # Truncating at the operator must not let a SECOND install hide behind the first. The
    # original parser stopped after one match per line, so this case needed the scan to resume.
    from check_agents import _named_packages, _pip_install_commands

    cmds = _pip_install_commands(
        "RUN pip install --require-hashes -r /tmp/requirements.lock.txt && pip install requests\n"
    )
    assert len(cmds) == 2
    assert _named_packages(cmds[0]) == []
    assert _named_packages(cmds[1]) == ["requests"]


# --- Check 3e: no data-plane action on Resource:"*" (#475, #476) -----------------------------


def test_wildcard_data_plane_denies_what_actually_exposes_data():
    """The denied list holds CONCRETE actions and the granted token is the glob matched against
    it. Prefix-matching the granted token instead is the obvious implementation and it is wrong
    in both directions, so both directions are asserted here."""
    from check_agents import _wildcard_data_plane_reason as reason

    # Denied: these reach data, directly or by expansion.
    for granted in (
        "lambda:GetFunction",
        "lambda:GetFunction*",
        "lambda:GetFunctionConfiguration",
        "lambda:Get*",
        "s3:GetObject",
        "s3:Get*",
        "s3:ListBucket",
        "s3:List*",
        "secretsmanager:Get*",
        "ssm:GetParameter",
        "dynamodb:Scan",
        "logs:FilterLogEvents",
        "kms:Decrypt",
    ):
        assert reason(granted), f"{granted} should be denied on Resource:*"

    # Allowed: metadata, and in live use in the onboarding template. `s3:GetBucket*` cannot
    # expand to GetObject and `lambda:GetFunctionEventInvokeConfig` returns no environment
    # variables; flagging either would fail the real template for no reason.
    for granted in (
        "s3:GetBucket*",
        "s3:GetEncryptionConfiguration",
        "s3:ListAllMyBuckets",
        "lambda:GetFunctionEventInvokeConfig",
        "lambda:GetPolicy",
        "lambda:List*",
        "ec2:Describe*",
        "kms:DescribeKey",
        "cloudtrail:DescribeTrails",
    ):
        assert reason(granted) is None, f"{granted} should be allowed on Resource:*"


def test_the_real_template_grants_no_data_plane_action_on_a_wildcard():
    """The regression guard for #475 and #476 themselves."""
    errors = run_checks(REAL_REPO)
    offenders = [e for e in errors if 'on Resource:"*"' in e]
    assert offenders == [], offenders


def test_a_reintroduced_wildcard_grant_fails_the_real_template(tmp_path):
    """A gate that cannot fail is not a gate. Reintroduce the exact grant #475 removed and
    assert the check catches it."""
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, symlinks=True, ignore=_COPYTREE_IGNORE)
    tpl = root / "cloudformation" / "opsybots-onboarding.yaml"
    text = tpl.read_text()
    assert '                  - "lambda:List*"\n' in text
    tpl.write_text(text.replace(
        '                  - "lambda:List*"\n',
        '                  - "lambda:GetFunction*"\n                  - "lambda:List*"\n',
        1,
    ))
    errors = run_checks(root)
    assert any("lambda:GetFunction*" in e and 'Resource:"*"' in e for e in errors), errors


def test_a_comment_naming_a_denied_action_is_not_read_as_a_grant():
    """The template documents why an action is ABSENT by naming it in a comment (that is how the
    #475 and #476 removals are recorded). A comment must not fail the build."""
    from check_agents import run_checks as rc

    text = (REAL_REPO / "cloudformation" / "opsybots-onboarding.yaml").read_text()
    assert "# NOT lambda:GetFunction* (#475)" in text, "the explanatory comment is gone"
    assert not [e for e in rc(REAL_REPO) if 'on Resource:"*"' in e]


# --- Check 3g: a rubric may not exceed the contract's cap (#489) ------------------------------


def test_the_contract_and_this_check_agree_on_max_severity():
    """_AGENT_MAX_SEVERITY is a copy of MAX_SEVERITY in the shared contract, duplicated because
    this script runs with no agent venv on PATH. A copy that drifts silently would let Check 3g
    pass an agent the contract actually caps, which is the exact failure the check exists to
    catch, so the two are pinned to each other here."""
    from check_agents import _AGENT_MAX_SEVERITY

    src = (REAL_REPO / "shared" / "opsybots_agents" / "src" / "opsybots_agents" / "output_contract.py").read_text()
    block = re.search(r"^MAX_SEVERITY: dict\[str, Severity\] = \{(.*?)\n\}", src, re.M | re.S)
    assert block, "MAX_SEVERITY not found in output_contract.py"
    contract = dict(re.findall(r'"([a-z-]+)":\s*"([a-z]+)"', block.group(1)))
    assert contract == _AGENT_MAX_SEVERITY, (
        f"MAX_SEVERITY drifted: contract={contract} check={_AGENT_MAX_SEVERITY}"
    )


def test_the_real_fleet_declares_no_band_above_its_cap():
    errors = run_checks(REAL_REPO)
    assert [e for e in errors if "MAX_SEVERITY" in e] == []


def test_a_rubric_band_above_the_cap_fails(tmp_path):
    """A gate that cannot fail is not a gate. Re-introduce the #489 contradiction verbatim."""
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, symlinks=True, ignore=_COPYTREE_IGNORE)
    agent = root / "agents" / "commitment-scanner" / "src" / "commitment_scanner" / "agent.py"
    text = agent.read_text()
    assert "   - high: more than $100/mo" in text
    agent.write_text(text.replace(
        "   - high: more than $100/mo",
        "   - critical: more than $500/mo of savings.\n   - high: $100 to $500/mo",
        1,
    ))
    errors = run_checks(root)
    assert any("commitment-scanner" in e and "critical" in e and "MAX_SEVERITY" in e for e in errors), errors


# --- Check 19: referential integrity between practices.json and the runners' real plans -------


def test_plan_check_names_reads_positional_planned_scans():
    src = '''
def _build_plan(region):
    return [
        PlannedScan("cloudtrail_posture", "detection", lambda: scan_a(region)),
        PlannedScan(
            "guardduty_enabled",
            "detection",
            lambda: scan_b(region),
        ),
    ]
'''
    assert plan_check_names(ast.parse(src)) == {"cloudtrail_posture", "guardduty_enabled"}


def test_plan_check_names_reads_the_keyword_form():
    src = 'x = [PlannedScan(name="a", domain=None, fn=f)]'
    assert plan_check_names(ast.parse(src)) == {"a"}


def test_plan_check_names_ignores_a_non_literal_name():
    """A computed name cannot be catalogued, so it must not be silently collected either."""
    src = 'x = [PlannedScan(prefix + "_a", None, f)]'
    assert plan_check_names(ast.parse(src)) == set()


def test_plan_call_count_counts_every_planned_scan_call_literal_or_not():
    """Compared against plan_literal_name_count(...) in Check 19: a mismatch means at least one
    PlannedScan call used a computed name (Finding 3)."""
    src = '''
def _build_plan(region):
    return [
        PlannedScan("a", None, f),
        PlannedScan(prefix + "_b", None, f),
    ]
'''
    tree = ast.parse(src)
    assert plan_call_count(tree) == 2
    assert plan_check_names(tree) == {"a"}


def test_plan_literal_name_count_counts_calls_not_distinct_names():
    """Two calls may share one literal name (a per-region branch, say). Counting DISTINCT names
    would report that plan as having a computed name it does not have."""
    src = '''
def _build_plan(region):
    plan = [PlannedScan("s3_posture", None, f)]
    if region == "us-east-1":
        plan.append(PlannedScan("s3_posture", None, f))
    return plan
'''
    tree = ast.parse(src)
    assert plan_call_count(tree) == 2
    assert plan_check_names(tree) == {"s3_posture"}
    assert plan_literal_name_count(tree) == 2


def test_every_agent_plan_is_either_catalogued_or_written_off():
    """Direction 2. This is the check that keeps the catalog honest as scanners are added."""
    assert [e for e in run_checks(REAL_REPO) if "not in practices.json" in e] == []


# ---- Failure coverage for every arm of Check 19 ------------------------------------------------
#
# "A gate that cannot fail is not a gate" (see test_a_rubric_band_above_the_cap_fails above).
# Direction 2 previously had only the green-path assertion above, which just says the gate is
# CURRENTLY quiet - deleting Check 19's direction-2 block entirely left both `make check-agents`
# and this whole suite green. Every arm below is exercised synthetically via _make_repo, which is
# far cheaper than copytree-ing the real repo and does not depend on the real catalog's contents.

# _good_manifest()'s one agent, matching the id/package _make_repo derives its runner.py path
# from. Every test below that needs a real _build_plan appends one to this file.
_RUNNER_PATH = ("agents", "cost-watchdog", "src", "cost_watchdog", "runner.py")


def _append_build_plan(root: Path, body: str) -> None:
    """Append a `def _build_plan(...):` (or other PlannedScan-bearing code) to cost-watchdog's
    runner.py. Appending, rather than replacing the file, keeps every other check (8a/8b/8c, 7, 9,
    ...) satisfied by the boilerplate _make_repo already wrote there; only Check 19 cares about
    what is added.
    """
    path = root.joinpath(*_RUNNER_PATH)
    path.write_text(path.read_text() + "\n" + body)


def _write_practices(root: Path, checks: list[tuple[str, str]]) -> None:
    """A minimal, schema-valid practices.json with one practice per (agent, check) pair."""
    (root / "tools" / "manifest" / "practices.json").write_text(json.dumps({
        "practices": [
            {
                "id": f"practice-{i}",
                "label": f"Practice {i}",
                "why": "w",
                "pillar": "security",
                "checks": [{"agent": agent, "check": check}],
            }
            for i, (agent, check) in enumerate(checks)
        ]
    }))


def _write_uncatalogued(root: Path, entries: dict[str, str]) -> None:
    (root / "tools" / "manifest" / "uncatalogued.txt").write_text(
        "".join(f"{key} {reason}\n" for key, reason in entries.items())
    )


def test_missing_practices_json_fails(tmp_path):
    """Read failure: practices.json itself is gone. tools/manifest ships public unconditionally,
    so unlike the dashboard's generated files, Check 19 has no skip branch for this."""
    root = _make_repo(tmp_path, _good_manifest())
    (root / "tools" / "manifest" / "practices.json").unlink()
    errs = run_checks(root, online=False)
    assert any("practices.json" in e and "could not be read" in e for e in errs), errs


def test_malformed_uncatalogued_txt_fails(tmp_path):
    """Read failure: uncatalogued.txt has a key with no reason (load_uncatalogued's own rule)."""
    root = _make_repo(tmp_path, _good_manifest())
    (root / "tools" / "manifest" / "uncatalogued.txt").write_text("cost-watchdog:some_check\n")
    errs = run_checks(root, online=False)
    assert any("uncatalogued.txt" in e and "could not be read" in e for e in errs), errs


def test_build_plan_with_only_computed_names_fails(tmp_path):
    """Zero literal names extracted: every PlannedScan call in the plan is computed."""
    root = _make_repo(tmp_path, _good_manifest())
    _append_build_plan(root, 'def _build_plan(region):\n    return [PlannedScan(prefix + "_x", None, f)]\n')
    errs = run_checks(root, online=False)
    assert any("cost-watchdog" in e and "literal name" in e for e in errs), errs


def test_a_computed_name_beside_literal_siblings_is_caught(tmp_path):
    """Finding 3, made permanent: a brand-new check with a computed name used to vanish with NO
    error at all as long as it sat beside even one literal sibling. plan_call_count closes that."""
    root = _make_repo(tmp_path, _good_manifest())
    _append_build_plan(
        root,
        "def _build_plan(region):\n"
        "    return [\n"
        '        PlannedScan("cw_literal", None, f),\n'
        '        PlannedScan(f"brand_new_{region}", None, f),\n'
        "    ]\n",
    )
    _write_practices(root, [("cost-watchdog", "cw_literal")])
    errs = run_checks(root, online=False)
    assert any(
        "cost-watchdog" in e and "2 PlannedScan calls" in e and "1 have a literal name" in e
        for e in errs
    ), errs


def test_a_practice_naming_an_agent_with_no_readable_plan_fails(tmp_path):
    """Direction 1a: the catalog names an agent that is not even in the manifest, so it can never
    have a readable plan to check against."""
    root = _make_repo(tmp_path, _good_manifest())
    _write_practices(root, [("no-such-agent", "some_check")])
    errs = run_checks(root, online=False)
    assert any("no-such-agent" in e and "no readable scan plan" in e for e in errs), errs


def test_a_catalog_entry_naming_an_unknown_check_fails(tmp_path):
    """Direction 1: the catalog names a real, readable agent, but a check that agent's plan does
    not have. Exercised against the real repo's security-scanner rather than synthetically,
    since that is what pins the error message to an agent Check 19 actually has a plan for."""
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, symlinks=True, ignore=_COPYTREE_IGNORE)
    bad = root / "tools" / "manifest" / "practices.json"
    doc = json.loads(bad.read_text())
    doc["practices"].append(
        {
            "id": "invented",
            "label": "A practice for a check that does not exist",
            "why": "w",
            "pillar": "security",
            "checks": [{"agent": "security-scanner", "check": "no_such_check"}],
        }
    )
    bad.write_text(json.dumps(doc))
    errors = run_checks(root)
    assert any("no_such_check" in e for e in errors)


def test_an_uncatalogued_plan_check_fails(tmp_path):
    """Direction 2, exercised directly: a brand-new scanner check that nobody wrote a practice
    for, and nobody wrote off in uncatalogued.txt, must not silently vanish. This is the arm
    Finding 1 calls out as most important: deleting it left both `make check-agents` and this
    whole suite green, because the only prior test of direction 2 only asserted the real repo is
    CURRENTLY clean, never that the arm can fail."""
    root = _make_repo(tmp_path, _good_manifest())
    _append_build_plan(root, 'def _build_plan(region):\n    return [PlannedScan("brand_new_check", None, f)]\n')
    errs = run_checks(root, online=False)
    assert any(
        "cost-watchdog:brand_new_check" in e and "not in practices.json" in e for e in errs
    ), errs


def test_uncatalogued_entry_also_catalogued_fails(tmp_path):
    """Staleness: an uncatalogued.txt entry that practices.json now also catalogues."""
    root = _make_repo(tmp_path, _good_manifest())
    _append_build_plan(root, 'def _build_plan(region):\n    return [PlannedScan("dup_check", None, f)]\n')
    _write_practices(root, [("cost-watchdog", "dup_check")])
    _write_uncatalogued(root, {"cost-watchdog:dup_check": "reason"})
    errs = run_checks(root, online=False)
    assert any(
        "uncatalogued.txt lists 'cost-watchdog:dup_check'" in e and "also catalogues" in e
        for e in errs
    ), errs


def test_uncatalogued_entry_suppressing_nothing_fails(tmp_path):
    """Staleness: an uncatalogued.txt entry naming a check the plan no longer has."""
    root = _make_repo(tmp_path, _good_manifest())
    _append_build_plan(root, 'def _build_plan(region):\n    return [PlannedScan("real_check", None, f)]\n')
    _write_uncatalogued(root, {
        "cost-watchdog:real_check": "reason",
        "cost-watchdog:stale_check": "a check that no longer exists",
    })
    errs = run_checks(root, online=False)
    assert any(
        "uncatalogued.txt entry 'cost-watchdog:stale_check' suppresses nothing" in e for e in errs
    ), errs


def test_uncatalogued_entry_naming_agent_with_no_plan_fails(tmp_path):
    """Staleness: an uncatalogued.txt entry naming an agent that is not even in the manifest."""
    root = _make_repo(tmp_path, _good_manifest())
    _write_uncatalogued(root, {"no-such-agent:some_check": "reason"})
    errs = run_checks(root, online=False)
    assert any(
        "uncatalogued.txt entry 'no-such-agent:some_check' names an agent with no scan plan" in e
        for e in errs
    ), errs


# --- Check 20: a finding_id must not carry a customer resource identifier (#497) ---------------
#
# The dashboard, the support-request flow (#495) and the published Privacy Policy all treat a
# finding_id as a pointer to a CHECK. That was false for three of the nine agents, and it survived
# spec review, plan review and eleven per-task reviews because nothing asserted it.


def _sites(src: str):
    tree = ast.parse(src)
    return [(ln, _finding_id_template(v)) for ln, v in _finding_id_sites(tree)]


def test_a_static_finding_id_is_not_a_construction_site():
    assert _sites('Finding(finding_id="cw-ebs-unattached")') == []


def test_a_region_only_interpolation_needs_no_classification():
    (_, parsed), = _sites('Finding(finding_id=f"cw-ebs-unattached-{region}")')
    template, exprs = parsed
    assert template == "cw-ebs-unattached-{region}"
    assert set(exprs) <= _FINDING_ID_SAFE_TOKENS


def test_the_template_keeps_the_expression_so_a_human_can_classify_it():
    (_, parsed), = _sites('Finding(finding_id=f"sun-eks-version-eol-{name}-{region}")')
    assert parsed[0] == "sun-eks-version-eol-{name}-{region}"


def test_a_trailing_method_call_on_an_fstring_is_unwrapped():
    # sunset's engine.py builds one id as f"...".replace(" ", "_"); without unwrapping, the whole
    # shape is invisible to the check.
    (_, parsed), = _sites(
        'Finding(finding_id=f"sun-rds-engine-eol-{engine}-{version}-{region}".replace(" ", "_"))'
    )
    assert parsed[0] == "sun-rds-engine-eol-{engine}-{version}-{region}"


def test_a_helper_forwarding_its_own_parameter_is_not_a_construction_site():
    # Every agent's _candidate(...) does exactly this. Treating it as a site would report eight
    # false positives and teach the reader to ignore the check.
    src = "def _candidate(*, finding_id: str):\n    return Finding(finding_id=finding_id)\n"
    assert _sites(src) == []


def test_a_local_variable_IS_a_construction_site_so_hoisting_does_not_bypass_the_check():
    src = 'def scan():\n    fid = f"x-{cluster_name}"\n    return Finding(finding_id=fid)\n'
    sites = _sites(src)
    assert len(sites) == 1
    assert sites[0][1] is None, "a bare Name is unreadable, which is what makes it an error"


def test_every_identifier_entry_records_whether_redaction_can_reach_it():
    # The class exists to stay visible, not to be a shrug. An entry that does not say what reaches
    # the id is an entry nobody can act on later.
    for template, (verdict, owner, reason) in _FINDING_ID_TEMPLATES.items():
        assert verdict in {"vocabulary", "identifier"}, template
        assert (REAL_REPO / "agents" / owner / "src").is_dir(), f"{template}: unknown owner {owner}"
        assert reason.strip(), template
        if verdict == "identifier":
            assert "resource_ids" in reason or "hashed" in reason, (
                f"{template}: an identifier entry must say whether the dashboard redactor reaches "
                "it, since that is the difference between a residual and a live exposure"
            )


def test_the_real_agents_tree_passes_check_20():
    errs = [e for e in run_checks(REAL_REPO, online=False) if e.startswith("check 20")]
    assert errs == []


def test_an_unclassified_shape_fails_against_the_real_tree(tmp_path):
    # End to end rather than through the helpers: proves the check is actually WIRED, which a
    # helper-only test cannot show.
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, ignore=_COPYTREE_IGNORE, symlinks=True)
    target = root / "agents/sunset-scanner/src/sunset_scanner/scanners/runtime.py"
    target.write_text(
        target.read_text().replace(
            'finding_id=f"sun-lambda-runtime-{rt}-{region}"',
            'finding_id=f"sun-lambda-runtime-{fn_name}-{region}"',
        )
    )
    errs = [e for e in run_checks(root, online=False) if e.startswith("check 20")]
    assert any("unclassified finding_id shape" in e for e in errs), errs
    # And the reverse direction: the entry it no longer matches is reported as stale.
    assert any("does not build any more" in e for e in errs), errs
def test_unreachable_probes_are_grouped_by_cause_not_one_line_each(tmp_path):
    # 54 near-identical lines is how a reader learns to skim a release gate.
    root = _make_repo(tmp_path, _good_manifest())
    errs = run_checks(root, online=True, head_status=_unreachable())
    assert sum(1 for e in errs if "could not reach" in e) == 1
    assert any("e.g. https://" in e for e in errs)


def test_a_mixed_outcome_keeps_both_causes_visible(tmp_path):
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]  # two probes, so two causes are possible
    root = _make_repo(tmp_path, m)

    def by_region(url):
        reason = "URLError: [SSL: CERTIFICATE_VERIFY_FAILED] cert" if "us-east-1" in url else "TimeoutError"
        return Probe(status=None, error=reason)

    errs = run_checks(root, online=True, head_status=by_region)
    reach = [e for e in errs if "could not reach" in e]
    assert len(reach) == 2, reach
    # Only the cert half gets the hint; a timeout is not a trust-store problem.
    assert sum(1 for e in errs if "SSL_CERT_FILE" in e) == 1


def test_a_non_200_and_an_unreachable_probe_are_reported_as_different_things(tmp_path):
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)

    def mixed(url):
        return Probe(status=403) if "us-east-1" in url else Probe(status=None, error="TimeoutError")

    errs = run_checks(root, online=True, head_status=mixed)
    assert any("not published (HTTP 403)" in e for e in errs)
    assert any("VERIFIED NOTHING" in e for e in errs)
    # The unreachable half must never be counted as evidence about the artifacts.
    assert not any("not published (HTTP None)" in e or "HTTP 0" in e for e in errs)


# Check 22: action-for-action IAM parity between terraform/ and the CloudFormation template.


def test_iam_actions_reads_terraform_action_strings():
    tf = """
    actions = [
      "ecr:Describe*",
      "ecr:GetRegistryScanningConfiguration",
    ]
    """
    assert _iam_actions(tf) == {
        "ecr:Describe*",
        "ecr:GetRegistryScanningConfiguration",
    }


def test_iam_actions_reads_cloudformation_action_strings():
    cfn = """
                Action:
                  - "ecr:Describe*"
                  - "ecr:GetRegistryScanningConfiguration"
    """
    assert _iam_actions(cfn) == {
        "ecr:Describe*",
        "ecr:GetRegistryScanningConfiguration",
    }


def test_iam_actions_ignores_an_arn_that_merely_contains_a_colon():
    """An ARN is not an action. Without this the gate reports every resource ARN as a
    one-track action and drowns the real answer."""
    text = '"arn:aws:s3:::opsybots-agent-findings/agent_id=sunset-scanner/*"'
    assert _iam_actions(text) == set()


def test_iam_actions_ignores_a_commented_out_action():
    """A grep for a setting's name is satisfied by a comment mentioning it. That is precisely
    how performance-scanner passed Check 6 while granting no s3:ListBucket at all, so the
    parity gate strips comments before matching, in both file formats."""
    tf = '# "ecr:GetRegistryScanningConfiguration",\n"ecr:List*",'
    assert _iam_actions(_strip_hcl_comments(tf)) == {"ecr:List*"}


def test_iam_actions_reads_a_bare_service_wildcard_action():
    """The verb half used to require at least one alphanumeric before an optional trailing
    star, so a bare full-service wildcard like "kms:*" could not match at all: invisible to
    the gate rather than merely unmatched, which is the worse failure mode for a parity check."""
    assert _iam_actions('"kms:*"') == {"kms:*"}


def test_iam_actions_still_ignores_an_arn_after_the_wildcard_widening():
    """Widening the verb half to accept a bare star must not loosen the quote anchoring on
    either end, which is what keeps an ARN (also full of colons) from matching."""
    text = '"arn:aws:s3:::opsybots-agent-findings/agent_id=sunset-scanner/*"'
    assert _iam_actions(text) == set()


def test_check22_fires_on_a_terraform_only_grant(tmp_path):
    """A gate that cannot fail is not a gate. Remove a real action from the CFN side only and
    assert Check 22 reports exactly which agent, which action, and which track would see
    AccessDenied."""
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, symlinks=True, ignore=_COPYTREE_IGNORE)
    tpl = root / "cloudformation" / "opsybots-onboarding.yaml"
    text = tpl.read_text()
    new_text, n = re.subn(r'[ \t]*- "ecs:DescribeServices"\n', "", text, count=1)
    assert n == 1, "expected exactly one ecs:DescribeServices line in the CFN template"
    tpl.write_text(new_text)
    errors = run_checks(root, online=False)
    assert (
        "agent performance-scanner: IAM parity: ecs:DescribeServices is granted in "
        "terraform/performance-scanner/main.tf but not in the CFN performance-scanner role. "
        "A customer account would get AccessDenied for it after upgrading."
    ) in errors, errors


def test_check22_iam_parity_passes_on_the_real_repo():
    errors = run_checks(REAL_REPO)
    parity_errors = [e for e in errors if "IAM parity" in e or e.startswith("check 22")]
    assert parity_errors == [], parity_errors


def test_a_tf_only_exemption_does_not_silence_the_reverse_direction(tmp_path, monkeypatch):
    """The exemption table means 'this action is legitimately ONE-track', not 'ignore this
    action for this agent everywhere'. A flat, non-directional table would let an exemption
    seeded for a terraform-only grant also silence that same action name if it later showed up
    cfn-only instead. Here performance-scanner is exempted tf_only for ecs:DescribeServices, but
    the action is removed from TERRAFORM instead, producing the opposite (cfn_only) asymmetry.
    That must still be reported."""
    root = tmp_path / "repo"
    shutil.copytree(REAL_REPO, root, symlinks=True, ignore=_COPYTREE_IGNORE)
    tf = root / "terraform" / "performance-scanner" / "main.tf"
    text = tf.read_text()
    new_text, n = re.subn(r'[ \t]*"ecs:DescribeServices",?\n', "", text, count=1)
    assert n == 1, "expected exactly one ecs:DescribeServices line in performance-scanner main.tf"
    tf.write_text(new_text)
    monkeypatch.setattr(
        check_agents,
        "_IAM_PARITY_EXEMPT",
        {"performance-scanner": {("tf_only", "ecs:DescribeServices")}},
    )
    errors = run_checks(root, online=False)
    assert (
        "agent performance-scanner: IAM parity: ecs:DescribeServices is granted in the CFN "
        "performance-scanner role but not in terraform/performance-scanner/main.tf. A "
        "Terraform-deployed account "
        "would get AccessDenied for it."
    ) in errors, errors


def test_a_stale_iam_parity_exemption_is_reported(monkeypatch):
    """An exemption that suppresses nothing is a stale claim, the same principle Check 9 applies
    to _MANUAL_PAGINATION_EXEMPTIONS. s3:ListBucket is granted in BOTH tracks for cost-watchdog
    today (Check 6 requires it in each), so declaring it a tf_only exemption excuses nothing
    real, and the gate should say so rather than let the entry stand."""
    monkeypatch.setattr(
        check_agents,
        "_IAM_PARITY_EXEMPT",
        {"cost-watchdog": {("tf_only", "s3:ListBucket")}},
    )
    errors = run_checks(REAL_REPO, online=False)
    assert any(
        "check 22" in e
        and "s3:ListBucket" in e
        and "cost-watchdog" in e
        and "no longer suppresses" in e
        for e in errors
    ), errors


# --- Check 23: the environment an agent's code reads is set on its function -------------------


def _write_agent_module(root: Path, name: str, body: str) -> None:
    pkg = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog"
    pkg.mkdir(parents=True, exist_ok=True)
    (pkg / name).write_text(body)


def _add_function_env(root: Path, line: str) -> None:
    """Append one line to the fixture's CostWatchdogFunction Environment.Variables."""
    cfn_path = root / "cloudformation" / "opsybots-onboarding.yaml"
    cfn = cfn_path.read_text()
    anchor = '          AWS_MAX_ATTEMPTS: "5"\n'
    assert cfn.count(anchor) == 1
    cfn_path.write_text(cfn.replace(anchor, anchor + line))


def test_cfn_function_env_names_reads_only_direct_children_of_variables():
    cfn = (
        "Resources:\n"
        "  DemoFunction:\n"
        "    Type: AWS::Lambda::Function\n"
        "    Properties:\n"
        "      Environment:\n"
        "        Variables:\n"
        "          # REGIONS: commented out\n"
        "          FINDINGS_BUCKET: !Ref FindingsBucket\n"
        "          MODEL_TIER: balanced\n"
        "      Code:\n"
        "        S3Key: x\n"
    )
    assert _cfn_function_env_names(cfn, "Demo") == {"FINDINGS_BUCKET", "MODEL_TIER"}
    assert _cfn_function_env_names(cfn, "Missing") is None


def test_check_23_fails_when_code_reads_a_variable_the_function_does_not_set(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "regions.py", "r = regions_from_env(default='us-east-1')\n")
    errors = [e for e in run_checks(root) if "check 23" in e]
    assert len(errors) == 1, errors
    assert "REGIONS" in errors[0] and "CostWatchdogFunction" in errors[0], errors


def test_check_23_passes_once_the_template_sets_the_variable(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "regions.py", "r = regions_from_env(default='us-east-1')\n")
    _add_function_env(root, "          REGIONS: !Ref Regions\n")
    assert [e for e in run_checks(root) if "check 23" in e] == []


def test_check_23_is_not_satisfied_by_a_comment_in_the_template(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(root, "regions.py", "r = regions_from_env()\n")
    _add_function_env(root, "          # REGIONS: !Ref Regions\n")
    assert any("REGIONS" in e for e in run_checks(root) if "check 23" in e)


def test_check_23_exempts_only_listed_variables(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "env.py",
        'import os\nrole = os.environ.get("SCAN_ROLE_ARN")\nb = os.environ["FINDINGS_BUCKET"]\n',
    )
    errors = [e for e in run_checks(root) if "check 23" in e]
    assert len(errors) == 1 and "FINDINGS_BUCKET" in errors[0], errors


def test_check_23_account_global_fan_out_needs_no_regions(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _write_agent_module(
        root,
        "handler_mr.py",
        "def h(e, c):\n    return run_multiregion(handler, e, c, account_global=True)\n",
    )
    assert [e for e in run_checks(root) if "check 23" in e] == []


def test_the_real_fleet_satisfies_check_23():
    assert [e for e in run_checks(REAL_REPO) if "check 23" in e] == []


# --- Check 24: every role takes the boundary, every artifact function takes the bucket --------


def _cfn_path(root: Path) -> Path:
    return root / "cloudformation" / "opsybots-onboarding.yaml"


def test_check_24_fails_on_a_role_without_the_boundary(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    cfn = _cfn_path(root).read_text()
    _cfn_path(root).write_text(cfn.replace(f"      {check_agents.CFN_BOUNDARY_IF}\n", "", 1))
    errors = [e for e in run_checks(root) if "check 24" in e]
    assert len(errors) == 1 and "CostWatchdogRole" in errors[0], errors


def test_check_24_is_not_satisfied_by_a_commented_boundary(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    line = f"      {check_agents.CFN_BOUNDARY_IF}\n"
    cfn = _cfn_path(root).read_text()
    _cfn_path(root).write_text(cfn.replace(line, f"      # {check_agents.CFN_BOUNDARY_IF}\n", 1))
    assert any("CostWatchdogRole" in e for e in run_checks(root) if "check 24" in e)


def test_check_24_fails_on_an_artifact_function_without_the_bucket_if(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _cfn_path(root).write_text(
        _cfn_path(root).read_text() + "  ExtraFunction:\n"
        "    Type: AWS::Lambda::Function\n"
        "    Properties:\n"
        "      Code:\n"
        '        S3Bucket: !Sub "opsybots-artifacts-${AWS::Region}"\n'
        '        S3Key: !Sub "agents/${ArtifactVersion}/extra.zip"\n'
    )
    errors = [e for e in run_checks(root) if "check 24" in e]
    assert len(errors) == 1 and "ExtraFunction" in errors[0], errors


def test_check_24_accepts_the_bucket_if_and_ignores_inline_functions(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _cfn_path(root).write_text(
        _cfn_path(root).read_text() + "  ExtraFunction:\n"
        "    Type: AWS::Lambda::Function\n"
        "    Properties:\n"
        "      Code:\n"
        f"        {check_agents.CFN_ARTIFACT_BUCKET_IF}\n"
        '        S3Key: !Sub "agents/${ArtifactVersion}/extra.zip"\n'
        "  InlineFunction:\n"
        "    Type: AWS::Lambda::Function\n"
        "    Properties:\n"
        "      Code:\n"
        "        ZipFile: |\n"
        "          print(1)\n"
    )
    assert [e for e in run_checks(root) if "check 24" in e] == []


def test_the_real_template_satisfies_check_24():
    assert [e for e in run_checks(REAL_REPO) if "check 24" in e] == []


# ---- Check 15g, customer-edition release engineering: release.yml, signedTemplates and the release
# signing stack each follow homeRegions -----------------------------------------------------------

PLACEHOLDER = "arn:aws:signer:{r}:000000000000:/signing-profiles/placeholder/placeholder"


def _signed_template(root, regions, name="signed.yaml", value=PLACEHOLDER):
    entries = "".join(f"    {r}:\n      ProfileVersionArn: {value.format(r=r)}\n" for r in regions)
    (root / "cloudformation" / name).write_text(f"Mappings:\n  RegionToSigningProfile:\n{entries}Resources: {{}}\n")


def _with_signed(m, names):
    m["signedTemplates"] = [f"cloudformation/{n}" for n in names]
    return m


def test_release_workflow_taking_preflights_regions_passes(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n  publish:\n    strategy:\n      matrix:\n        region: ${{ fromJson(needs.preflight.outputs.regions) }}\n"
    )
    assert run_checks(root, online=False) == []


def test_release_workflow_hardcoding_regions_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n  publish:\n    strategy:\n      matrix:\n        region: [us-east-1, us-west-2]\n"
    )
    assert any("release.yml hardcodes a home region list" in e for e in run_checks(root, online=False))


NOT_PREFLIGHTS = "release.yml does not take preflight's regions output (needs.preflight.outputs.regions)"


def test_release_workflow_with_neither_shape_fails_rather_than_skipping(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text("jobs: {}\n")
    assert any(NOT_PREFLIGHTS in e for e in run_checks(root, online=False))


def test_release_workflow_naming_preflights_regions_only_in_a_comment_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text(
        "jobs: {}  # the matrix took ${{ fromJson(needs.preflight.outputs.regions) }}\n"
        "# region: ${{ fromJson(needs.preflight.outputs.regions) }}\n"
    )
    assert any(NOT_PREFLIGHTS in e for e in run_checks(root, online=False))


def test_a_region_list_in_a_comment_is_not_a_hardcoded_list(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n  publish:\n    strategy:\n      matrix:\n"
        "        # region: [us-east-1, us-west-2] (before preflight's output)\n"
        "        region: ${{ fromJson(needs.preflight.outputs.regions) }}\n"
    )
    assert run_checks(root, online=False) == []


def test_a_yaml_block_list_in_place_of_preflights_regions_is_named_without_claiming_none_is_hardcoded(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / ".github" / "workflows" / "release.yml").write_text(
        "jobs:\n  publish:\n    strategy:\n      matrix:\n        region:\n          - us-east-1\n          - us-west-2\n"
    )
    errors = [e for e in run_checks(root, online=False) if "release.yml" in e]
    assert len(errors) == 1 and NOT_PREFLIGHTS in errors[0] and "block list" in errors[0]
    assert "neither hardcodes" not in errors[0]


def test_a_signed_template_with_the_home_regions_placeholder_passes(tmp_path):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["signed.yaml"]))
    _signed_template(root, ["us-east-1"])
    assert run_checks(root, online=False) == []


def test_a_signed_template_missing_a_home_region_fails(tmp_path):
    m = _with_signed(_good_manifest(), ["signed.yaml"])
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    _signed_template(root, ["us-east-1"])
    assert any("RegionToSigningProfile regions ['us-east-1'] != manifest homeRegions" in e for e in run_checks(root, online=False))


def test_a_signed_template_whose_entry_is_not_the_placeholder_fails(tmp_path):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["signed.yaml"]))
    value = "arn:aws:signer:us-east-1:111122223333:/signing-profiles/opsybots_release_1/v"
    _signed_template(root, ["us-east-1"], value=value)
    assert f"cloudformation/signed.yaml's RegionToSigningProfile us-east-1 is {value}, not the placeholder" in run_checks(root, online=False)


@pytest.mark.parametrize("second", ["  RegionToSigningProfile:\n", "  RegionToSigningProfile:  # again\n"], ids=["bare", "with-a-comment"])
def test_a_template_with_two_signing_mapping_headers_fails_as_render_refuses_it(tmp_path, second):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["signed.yaml"]))
    _signed_template(root, ["us-east-1"])
    tpl = root / "cloudformation" / "signed.yaml"
    tpl.write_text(tpl.read_text().replace("Resources: {}\n", second + "Resources: {}\n"))
    assert "cloudformation/signed.yaml has 2 RegionToSigningProfile headers; a template carries one mapping" in run_checks(root, online=False)


@pytest.mark.parametrize("listed", [True, False], ids=["signed", "unlisted"])
def test_the_placeholder_account_outside_the_mapping_fails_as_render_refuses_it(tmp_path, listed):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["signed.yaml"] if listed else []))
    if listed:
        _signed_template(root, ["us-east-1"])
        tpl = root / "cloudformation" / "signed.yaml"
        tpl.write_text(tpl.read_text() + "# the placeholder account, 000000000000, is replaced at publish\n")
    else:
        tpl = root / "cloudformation" / "plain.yaml"
        tpl.write_text("Description: deploys into 000000000000\nResources: {}\n")
    rel = tpl.relative_to(root).as_posix()
    assert f"{rel} carries the placeholder account 000000000000 outside RegionToSigningProfile (1); the release's render refuses a template that still holds it" in run_checks(root, online=False)


def test_a_listed_template_that_does_not_exist_fails(tmp_path):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["gone.yaml"]))
    assert any("signedTemplates names cloudformation/gone.yaml, which does not exist" in e for e in run_checks(root, online=False))


def test_an_unlisted_template_carrying_the_mapping_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    _signed_template(root, ["us-east-1"], name="stray.yaml")
    assert any("stray.yaml carries RegionToSigningProfile but is not in" in e for e in run_checks(root, online=False))


def test_a_signer_arn_outside_the_mapping_of_a_signed_template_fails(tmp_path):
    root = _make_repo(tmp_path, _with_signed(_good_manifest(), ["signed.yaml"]))
    _signed_template(root, ["us-east-1"])
    tpl = root / "cloudformation" / "signed.yaml"
    tpl.write_text(tpl.read_text() + "# arn:aws:signer:us-east-1:111122223333:/signing-profiles/other/v1\n")
    errors = run_checks(root, online=False)
    assert any("signed.yaml carries a Signer ARN outside RegionToSigningProfile (1)" in e for e in errors)


def test_a_signer_arn_in_an_unlisted_template_fails(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / "cloudformation" / "plain.yaml").write_text(
        "Parameters:\n  Extra:\n    Type: String\n    Default: arn:aws:signer:us-east-1:111122223333:/signing-profiles/x/y\n"
    )
    assert any("plain.yaml carries a Signer ARN outside RegionToSigningProfile (1)" in e for e in run_checks(root, online=False))


def test_the_release_signing_stack_must_sign_in_every_home_region(tmp_path):
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    stack = root / "terraform" / "release-signing"
    stack.mkdir(parents=True)
    (stack / "providers.tf").write_text('provider "aws" {\n  alias  = "use1"\n  region = "us-east-1"\n}\n# region = "eu-west-1"\n')
    assert any("release-signing's provider regions ['us-east-1'] != manifest homeRegions" in e for e in run_checks(root, online=False))
    (stack / "providers.tf").write_text(
        'provider "aws" {\n  alias  = "use1"\n  region = "us-east-1"\n}\nprovider "aws" {\n  alias  = "euw1"\n  region = "eu-west-1"\n}\n'
    )
    assert not any("release-signing" in e for e in run_checks(root, online=False))


BACKEND = 'terraform {\n  backend "s3" {\n    key    = "release-signing/x.tfstate"\n    region = "us-east-1"\n  }\n}\n'
USE1 = 'provider "aws" {\n  alias  = "use1"\n  region = "us-east-1"\n}\n'
EUW1 = 'provider "aws" {\n  alias  = "euw1"\n  region = "eu-west-1"\n}\n'


@pytest.mark.parametrize(
    "text",
    [
        BACKEND + EUW1,
        BACKEND + EUW1 + "/*\n" + USE1 + "*/\n",
        BACKEND + EUW1 + "".join(f"// {line}\n" for line in USE1.splitlines()),
        BACKEND + EUW1 + "".join(f"# {line}\n" for line in USE1.splitlines()),
        BACKEND + EUW1 + 'provider "google" {\n  region = "us-east-1"\n}\n',
        # A commented-out region line inside the one provider block that is there.
        BACKEND + EUW1.replace('  region = "eu-west-1"', '  // region = "us-east-1"\n  region = "eu-west-1"'),
        BACKEND + EUW1.replace('  region = "eu-west-1"', '  /* region = "us-east-1" */\n  region = "eu-west-1"'),
        BACKEND + EUW1.replace('  region = "eu-west-1"', '  # region = "us-east-1"\n  region = "eu-west-1"'),
    ],
    ids=["no-provider", "in-a-block-comment", "in-slash-comments", "in-hash-comments", "another-providers-region",
         "a-slash-commented-region-inside-a-provider", "a-block-commented-region-inside-a-provider", "a-hash-commented-region-inside-a-provider"],
)
def test_only_an_aws_provider_block_counts_not_the_backends_region_or_a_comment(tmp_path, text):
    """us-east-1's provider is gone in each case, while us-east-1 still appears in a region line."""
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    stack = root / "terraform" / "release-signing"
    stack.mkdir(parents=True)
    (stack / "providers.tf").write_text(text)
    assert any("release-signing's provider regions ['eu-west-1'] != manifest homeRegions" in e for e in run_checks(root, online=False))
    (stack / "providers.tf").write_text(BACKEND + USE1 + EUW1)
    assert not any("release-signing" in e for e in run_checks(root, online=False))


@pytest.mark.parametrize("marker", ["#", "//"], ids=["hash", "slash"])
def test_what_a_line_comment_holds_does_not_change_the_providers_read(tmp_path, marker):
    """A brace in a comment inside a provider block does not close it, and a /* in a comment does
    not open a block comment that would swallow the providers after it: both still count."""
    m = _good_manifest()
    m["homeRegions"] = ["us-east-1", "eu-west-1"]
    root = _make_repo(tmp_path, m)
    stack = root / "terraform" / "release-signing"
    stack.mkdir(parents=True)
    use1 = USE1.replace('  alias  = "use1"', f'  {marker} a }} here closes nothing\n  alias  = "use1"')
    (stack / "providers.tf").write_text(BACKEND + f"{marker} the old layout used /* here\n" + use1 + EUW1)
    assert not any("release-signing" in e for e in run_checks(root, online=False))


# ---- The dashboard template (customer-edition install package spec 4.4, 4.5) ------------------

def _dashboard_template(version: str, boundary: bool = True, choices=("DeployCostWatchdog",),
                        passed=None) -> str:
    passed = choices if passed is None else passed
    params = "".join(f'  {c}:\n    Type: String\n    Default: "yes"\n' for c in choices)
    passes = "".join(f"        {c}: !Ref {c}\n" for c in passed)
    dep = "ApiDeploymentV" + version[1:].replace(".", "x")
    line = f"      {check_agents.CFN_BOUNDARY_IF}\n" if boundary else ""
    return (
        "# SPDX-License-Identifier: BUSL-1.1\n"
        "Mappings:\n  Release:\n    Opsybots:\n"
        f"      Version: {version}\n"
        f"Parameters:\n{params}"
        "Resources:\n"
        "  AgentsStack:\n    Type: AWS::CloudFormation::Stack\n    Properties:\n      Parameters:\n"
        f"        ResourcePrefix: x\n{passes}"
        "  DashboardRole:\n    Type: AWS::IAM::Role\n    Properties:\n"
        f"{line}"
        "      Policies:\n        - PolicyName: dashboard\n          PolicyDocument:\n            Statement:\n"
        '              - Effect: Allow\n                Action: "lambda:InvokeFunction"\n'
        '                Resource: !Sub "arn:aws:lambda:${AWS::Region}:${AWS::AccountId}:function:${ResourcePrefix}-dashboard-jobs"\n'
        f"  {dep}:\n    Type: AWS::ApiGateway::Deployment\n"
        f"  {dep}Closed:\n    Type: AWS::ApiGateway::Deployment\n"
        "  ApiStage:\n    Type: AWS::ApiGateway::Stage\n    Properties:\n"
        f"      DeploymentId: !If [DisableEndpoint, !Ref {dep}Closed, !Ref {dep}]\n"
    )


def _version(root: Path) -> str:
    return json.loads((root / "agents.manifest.json").read_text())["artifactVersion"]


def test_check_4_passes_a_current_dashboard_template_and_check_3b_leaves_its_jobs_grant_alone(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template(_version(root)))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert errors == []


def test_check_4_flags_a_stale_dashboard_template(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template("v0.0.1"))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert len(errors) == 1 and "make sync-agents" in errors[0], errors


def test_check_4_names_a_dashboard_template_it_cannot_read_and_does_not_send_you_to_sync_agents(tmp_path):
    # make sync-agents refuses the same text, so "run make sync-agents" would be advice that cannot work.
    root = _make_repo(tmp_path, _good_manifest())
    version = _version(root)
    dep = "ApiDeploymentV" + version[1:].replace(".", "x")
    stage = f"      DeploymentId: !If [DisableEndpoint, !Ref {dep}Closed, !Ref {dep}]\n"
    text = _dashboard_template(version)
    assert stage in text
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(text.replace(stage, ""))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert len(errors) == 1, errors
    assert "ApiStage DeploymentId line" in errors[0] and "make sync-agents" not in errors[0], errors


def test_check_24_covers_the_dashboard_template(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template(_version(root), boundary=False))
    errors = [e for e in run_checks(root) if "check 24" in e]
    assert len(errors) == 1 and "DashboardRole" in errors[0] and "opsybots-dashboard.yaml" in errors[0], errors


def test_check_25_passes_when_every_agent_is_a_choice_and_passed_through(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template(_version(root)))
    assert [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e] == []


def test_check_25_names_an_agent_the_dashboard_template_does_not_offer(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(
        _dashboard_template(_version(root), choices=(), passed=()))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert any("DeployCostWatchdog" in e and "not a parameter" in e for e in errors), errors


def test_check_25_names_an_agent_the_agents_stack_does_not_pass(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template(_version(root), passed=()))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert any("DeployCostWatchdog" in e and "not passed to AgentsStack" in e for e in errors), errors


def test_check_25_names_a_choice_no_agent_has(tmp_path):
    root = _make_repo(tmp_path, _good_manifest())
    both = ("DeployCostWatchdog", "DeployGhost")
    (root / check_agents.DASHBOARD_TEMPLATE).write_text(_dashboard_template(_version(root), choices=both))
    errors = [e for e in run_checks(root) if "opsybots-dashboard.yaml" in e]
    assert any("DeployGhost" in e and "no agent in the manifest" in e for e in errors), errors


# --- Check 26: every action an agent records as refused is granted by its role -----------------


def _with_refusal_repo(tmp_path, source: str, grants: str = '"guardduty:Get*", "s3:ListBucket"'):
    """A fake repo whose cost-watchdog role grants `grants` and whose scanner source is `source`."""
    root = _make_repo(tmp_path, _good_manifest())
    _cfn_path(root).write_text(
        _cfn_path(root).read_text()
        + '  Check26Role:\n    Type: AWS::IAM::Role\n    Properties:\n'
        '      RoleName: !Sub "${ResourcePrefix}-cost-watchdog"\n'
        f"      Policies: [{{PolicyDocument: {{Statement: [{{Action: [{grants}]}}]}}}}]\n"
    )
    scanner = root / "agents" / "cost-watchdog" / "src" / "cost_watchdog" / "scanners.py"
    scanner.parent.mkdir(parents=True, exist_ok=True)
    scanner.write_text(source)
    return root


def _check_26(root):
    return [e for e in run_checks(root) if e.startswith("check 26")]


def test_check_26_fails_on_an_ungranted_refused_action(tmp_path):
    root = _with_refusal_repo(
        tmp_path,
        "def scan(err):\n    skip_if_refused(err, 'kms:GetKeyRotationStatus')\n",
    )
    errors = _check_26(root)
    assert len(errors) == 1, errors
    assert "cost-watchdog" in errors[0] and "kms:GetKeyRotationStatus" in errors[0]


def test_check_26_accepts_a_wildcard_grant_case_insensitively(tmp_path):
    root = _with_refusal_repo(
        tmp_path,
        "def scan(err):\n"
        "    skip_if_refused(err, 'GuardDuty:GetDetector')\n"
        "    record_refusal('s3:ListBucket', 2)\n"
        "    record_refusal(action='guardduty:GetFindings')\n",
    )
    assert _check_26(root) == []


def test_check_26_is_not_satisfied_by_a_commented_grant(tmp_path):
    root = _with_refusal_repo(
        tmp_path, "def scan(err):\n    record_refusal('kms:Decrypt')\n", grants='"s3:ListBucket"'
    )
    cfn = _cfn_path(root)
    cfn.write_text(cfn.read_text() + '      # "kms:Decrypt"\n')
    assert len(_check_26(root)) == 1


def test_check_26_reads_a_refusal_named_helper(tmp_path):
    root = _with_refusal_repo(
        tmp_path, "def scan():\n    note_iam_refusal('iam:GetAccountSummary')\n"
    )
    errors = _check_26(root)
    assert len(errors) == 1 and "iam:GetAccountSummary" in errors[0]


def test_check_26_fails_on_a_non_literal_action(tmp_path):
    root = _with_refusal_repo(
        tmp_path, "def scan(err, act):\n    skip_if_refused(err, act)\n    record_refusal()\n"
    )
    errors = _check_26(root)
    assert len(errors) == 2 and all("cannot read" in e for e in errors), errors


def test_check_26_accepts_an_exempted_non_literal_action_and_reports_a_stale_one(
    tmp_path, monkeypatch
):
    root = _with_refusal_repo(tmp_path, "def scan(err, act):\n    skip_if_refused(err, act)\n")
    rel = "agents/cost-watchdog/src/cost_watchdog/scanners.py"
    monkeypatch.setitem(check_agents._REFUSAL_ACTION_EXEMPT, (rel, "scan"), "reviewed")
    assert _check_26(root) == []
    monkeypatch.setitem(check_agents._REFUSAL_ACTION_EXEMPT, (rel, "gone"), "stale")
    errors = _check_26(root)
    assert len(errors) == 1 and "gone" in errors[0] and "Delete the entry" in errors[0]


def test_check_26_is_vacuous_with_no_refusal_calls(tmp_path):
    root = _with_refusal_repo(tmp_path, "def scan():\n    return []\n")
    assert _check_26(root) == []


def test_check_26_reports_an_exemption_for_a_file_that_is_gone(tmp_path, monkeypatch):
    root = _with_refusal_repo(tmp_path, "def scan():\n    return []\n")
    gone = "agents/cost-watchdog/src/cost_watchdog/deleted.py"
    monkeypatch.setitem(check_agents._REFUSAL_ACTION_EXEMPT, (gone, "scan"), "stale")
    errors = _check_26(root)
    assert len(errors) == 1 and gone in errors[0] and "does not exist" in errors[0], errors


def test_check_26_reads_an_attribute_style_call(tmp_path):
    root = _with_refusal_repo(
        tmp_path, "def scan():\n    refusals.record_refusal('kms:Decrypt')\n"
    )
    errors = _check_26(root)
    assert len(errors) == 1 and "kms:Decrypt" in errors[0], errors


def test_check_26_reads_an_action_keyword_on_skip_if_refused(tmp_path):
    root = _with_refusal_repo(
        tmp_path, "def scan(err):\n    skip_if_refused(err, action='kms:Decrypt')\n"
    )
    errors = _check_26(root)
    assert len(errors) == 1 and "kms:Decrypt" in errors[0], errors


# --- Check 27: no except clause that catches ClientError may swallow it -------------------------


def _with_handler_repo(tmp_path, source: str, rel: str = "agents/cost-watchdog/src/cost_watchdog/scanners.py"):
    root = _make_repo(tmp_path, _good_manifest())
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(source)
    return root


def _check_27(root):
    return [e for e in run_checks(root) if e.startswith("check 27")]


_SWALLOW_HEAD = "from botocore.exceptions import ClientError\n\n\n"


def test_check_27_fails_a_bare_name_handler_that_passes(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD + "def scan(c):\n    try:\n        c.x()\n    except ClientError:\n        pass\n",
    )
    errors = _check_27(root)
    assert len(errors) == 1 and "scanners.py" in errors[0] and "scan" in errors[0], errors


def test_check_27_fails_a_named_handler_that_falls_through(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError as e:\n        out = str(e)\n",
    )
    assert len(_check_27(root)) == 1


def test_check_27_fails_a_tuple_handler(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except (ClientError, KeyError):\n        return []\n",
    )
    assert len(_check_27(root)) == 1


def test_check_27_fails_an_attribute_handler(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        "import botocore.exceptions\n\n\ndef scan(c):\n    try:\n        c.x()\n"
        "    except botocore.exceptions.ClientError:\n        return []\n",
    )
    assert len(_check_27(root)) == 1


def test_check_27_passes_a_handler_that_records_a_refusal(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError as e:\n"
        "        skip_if_refused(e, 'kms:Decrypt')\n",
    )
    assert _check_27(root) == []


def test_check_27_passes_a_refusal_named_helper(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError as e:\n"
        "        _store_refusal(e)\n",
    )
    assert _check_27(root) == []


def test_check_27_passes_a_handler_that_raises_even_nested(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError as e:\n"
        "        if e.response['Error']['Code'] != 'NoSuchThing':\n            raise\n",
    )
    assert _check_27(root) == []


def test_check_27_ignores_a_raise_in_a_nested_function(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError:\n"
        "        def later():\n            raise ValueError()\n",
    )
    assert len(_check_27(root)) == 1


def test_check_27_does_not_count_a_comment_as_a_raise(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD
        + "def scan(c):\n    try:\n        c.x()\n    except ClientError:\n        pass  # raise\n",
    )
    assert len(_check_27(root)) == 1


def test_check_27_leaves_a_broad_exception_handler_alone(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        "def scan(c):\n    try:\n        c.x()\n    except Exception:\n        return []\n",
    )
    assert _check_27(root) == []


def test_check_27_reads_the_shared_library_too(tmp_path):
    root = _with_handler_repo(
        tmp_path,
        _SWALLOW_HEAD + "def go(c):\n    try:\n        c.x()\n    except ClientError:\n        pass\n",
        rel="shared/opsybots_agents/src/opsybots_agents/thing.py",
    )
    errors = _check_27(root)
    assert len(errors) == 1 and "shared/opsybots_agents" in errors[0], errors


def test_check_27_passes_an_exempted_handler_and_fails_a_stale_one(tmp_path, monkeypatch):
    src = _SWALLOW_HEAD + "def scan(c):\n    try:\n        c.x()\n    except ClientError:\n        pass\n"
    root = _with_handler_repo(tmp_path, src)
    rel = "agents/cost-watchdog/src/cost_watchdog/scanners.py"
    monkeypatch.setitem(check_agents._CLIENT_ERROR_HANDLER_EXEMPTIONS, (rel, "scan"), "reviewed")
    assert _check_27(root) == []
    monkeypatch.setitem(check_agents._CLIENT_ERROR_HANDLER_EXEMPTIONS, (rel, "gone"), "stale")
    errors = _check_27(root)
    assert len(errors) == 1 and "gone" in errors[0] and "no longer" in errors[0], errors


def test_check_27_reports_an_exemption_for_a_file_that_is_gone(tmp_path, monkeypatch):
    root = _with_handler_repo(tmp_path, "def scan():\n    return []\n")
    gone = "agents/cost-watchdog/src/cost_watchdog/deleted.py"
    monkeypatch.setitem(check_agents._CLIENT_ERROR_HANDLER_EXEMPTIONS, (gone, "scan"), "stale")
    errors = _check_27(root)
    assert len(errors) == 1 and gone in errors[0] and "does not exist" in errors[0], errors
