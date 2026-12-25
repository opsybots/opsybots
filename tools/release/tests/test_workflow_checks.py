# SPDX-License-Identifier: Apache-2.0
"""The shared workflow checks guard release.yml and agents-canary.yml, so they get tests of their own:
every way a step can cache or install must be caught, and a clean workflow must pass."""

import pytest
from workflow_checks import (
    PACKAGE_MANAGERS,
    SHA_PIN,
    action_names,
    actions_used,
    caching,
    credential_references,
    every_use,
    expressions_in_runs,
    grants_id_token,
    reusable_workflows,
    runs,
)


def wf(*step_list, job="build"):
    return {"jobs": {job: {"steps": list(step_list)}}}


CATCHES = {
    "actions/cache": {"uses": "actions/cache@" + "a" * 40},
    "actions/cache/restore": {"uses": "actions/cache/restore@" + "a" * 40},
    "actions/cache/save": {"uses": "actions/cache/save@" + "a" * 40},
    "setup-node cache": {"uses": "actions/setup-node@" + "a" * 40, "with": {"cache": "pnpm", "package-manager-cache": False}},
    "setup-node cache-dependency-path": {
        "uses": "actions/setup-node@" + "a" * 40,
        "with": {"cache-dependency-path": "pnpm-lock.yaml", "package-manager-cache": False},
    },
    "setup-node caches by default (v5)": {"uses": "actions/setup-node@" + "a" * 40, "with": {"node-version": "24"}},
    "setup-node without a with block": {"uses": "actions/setup-node@" + "a" * 40},
    "setup-node package-manager-cache true": {"uses": "actions/setup-node@" + "a" * 40, "with": {"package-manager-cache": True}},
    "setup-go caches by default": {"uses": "actions/setup-go@" + "a" * 40, "with": {"go-version": "1.24"}},
    "setup-go without a with block": {"uses": "actions/setup-go@" + "a" * 40},
    "setup-go cache true": {"uses": "actions/setup-go@" + "a" * 40, "with": {"cache": True}},
    "setup-buildx caches its binary by default": {"uses": "docker/setup-buildx-action@" + "a" * 40},
    "setup-buildx cache-binary true": {"uses": "docker/setup-buildx-action@" + "a" * 40, "with": {"cache-binary": True}},
    "setup-uv caches by default": {"uses": "astral-sh/setup-uv@" + "a" * 40},
    "setup-uv enable-cache true": {"uses": "astral-sh/setup-uv@" + "a" * 40, "with": {"enable-cache": True}},
    "setup-python cache": {"uses": "actions/setup-python@" + "a" * 40, "with": {"cache": "pip"}},
    "ruby bundler-cache": {"uses": "ruby/setup-ruby@" + "a" * 40, "with": {"bundler-cache": True}},
    "buildx gha cache": {"uses": "docker/build-push-action@" + "a" * 40, "with": {"cache-from": "type=gha", "cache-to": "type=gha,mode=max"}},
    # GitHub resolves owner, repository and input names without regard to case.
    "Actions/Cache": {"uses": "Actions/Cache@" + "a" * 40},
    "ACTIONS/CACHE/RESTORE": {"uses": "ACTIONS/CACHE/RESTORE@" + "a" * 40},
    "Astral-sh/setup-uv caches by default": {"uses": "Astral-sh/setup-uv@" + "a" * 40},
    "Astral-sh/Setup-UV enable-cache true": {"uses": "Astral-sh/Setup-UV@" + "a" * 40, "with": {"enable-cache": True}},
    "Actions/Setup-Node caches by default": {"uses": "Actions/Setup-Node@" + "a" * 40, "with": {"node-version": "24"}},
    "Actions/Setup-Go caches by default": {"uses": "Actions/Setup-Go@" + "a" * 40},
    "Docker/Setup-Buildx-Action caches its binary": {"uses": "Docker/Setup-Buildx-Action@" + "a" * 40},
    "Enable-Cache: true": {"uses": "astral-sh/setup-uv@" + "a" * 40, "with": {"Enable-Cache": True}},
    "Cache: pnpm": {"uses": "actions/setup-node@" + "a" * 40, "with": {"Cache": "pnpm", "package-manager-cache": False}},
    "Package-Manager-Cache: true": {"uses": "actions/setup-node@" + "a" * 40, "with": {"Package-Manager-Cache": True}},
    # Only the type=gha rule can see these: no input is named for a cache, and bake takes it through `set`.
    "bake type=gha": {"uses": "docker/bake-action@" + "a" * 40, "with": {"set": "*.cache-from=type=gha"}},
    "bake type=GHA": {"uses": "docker/bake-action@" + "a" * 40, "with": {"set": "*.cache-from=type=GHA"}},
}


@pytest.mark.parametrize("step", CATCHES.values(), ids=CATCHES.keys())
def test_caching_catches(step):
    assert caching(wf(step)) != []


def test_caching_names_the_job_and_the_step():
    found = caching(wf({"uses": "actions/setup-go@" + "a" * 40}, job="deploy"))
    assert len(found) == 1 and found[0].startswith("deploy: actions/setup-go@")


CLEAN = [
    {"uses": "actions/checkout@" + "a" * 40, "with": {"persist-credentials": False}},
    {"uses": "actions/setup-node@" + "a" * 40, "with": {"node-version": "24", "package-manager-cache": False}},
    {"uses": "actions/setup-go@" + "a" * 40, "with": {"go-version": "1.24", "cache": False}},
    {"uses": "astral-sh/setup-uv@" + "a" * 40, "with": {"enable-cache": False}},
    {"uses": "docker/setup-buildx-action@" + "a" * 40, "with": {"cache-binary": False}},
    {"uses": "docker/build-push-action@" + "a" * 40, "with": {"no-cache": True, "push": False}},
    {"uses": "actions/setup-python@" + "a" * 40, "with": {"python-version": "3.12"}},
    {"uses": "actions/upload-artifact@" + "a" * 40, "with": {"name": "x", "path": "dist/", "retention-days": 3}},
    {"run": "bash tools/release/build.sh agents v1.2.3 dist/release/agents"},
    # The same switches off, with the input names or the action written in another case.
    {"uses": "astral-sh/setup-uv@" + "a" * 40, "with": {"Enable-Cache": False}},
    {"uses": "actions/setup-node@" + "a" * 40, "with": {"Package-Manager-Cache": "false"}},
    {"uses": "Docker/Setup-Buildx-Action@" + "a" * 40, "with": {"Cache-Binary": False}},
]


def test_a_clean_workflow_passes():
    assert caching(wf(*CLEAN)) == []


def test_a_switch_written_as_the_string_false_is_off():
    # GitHub inputs are strings, so a quoted "false" switches the cache off as well.
    steps = [
        {"uses": "actions/setup-node@" + "a" * 40, "with": {"package-manager-cache": "false"}},
        {"uses": "actions/setup-go@" + "a" * 40, "with": {"cache": "false"}},
        {"uses": "astral-sh/setup-uv@" + "a" * 40, "with": {"enable-cache": "false"}},
    ]
    assert caching(wf(*steps)) == []


def test_one_cached_step_among_clean_ones_is_found():
    found = caching(wf(*CLEAN, {"uses": "actions/cache@" + "a" * 40}))
    assert found == ["build: actions/cache@" + "a" * 40]


INSTALLERS = [
    "pip install requests",
    "pip3 install requests",
    "python3 -m pip install --quiet x",
    "pnpm install --frozen-lockfile",
    "npm ci",
    "npx esbuild x.ts",
    "uv pip install -r x",
    "corepack enable",
    "yarn install",
    "pipx run build",
    "pipx install x",
    "uvx ruff check",
    "apt-get install -y jq",
    "sudo apt-get update",
    "apt install jq",
    "brew install jq",
    "cd x && npm run build",
]


@pytest.mark.parametrize("command", INSTALLERS)
def test_package_managers_are_caught(command):
    assert PACKAGE_MANAGERS.search(command)


NOT_INSTALLERS = [
    "python3 tools/release/canary_sign.py sign --build dist/release/agents",
    "aws s3api put-object --generate-cli-skeleton input | grep -q '\"IfNoneMatch\"'",
    'bash .github/scripts/agents-canary.sh deploy "$STACK_NAME"',
    "git log -1 --format=%cd",
    "echo captured >>\"$GITHUB_OUTPUT\"",
    "sha256sum dist/release/agents/build-manifest.json | cut -d' ' -f1",
    "python3 tools/manifest/manifest.py version | sed 's/^v//'",
]


@pytest.mark.parametrize("command", NOT_INSTALLERS)
def test_ordinary_commands_are_not_package_managers(command):
    assert not PACKAGE_MANAGERS.search(command)


def test_grants_id_token():
    assert grants_id_token({"id-token": "write", "contents": "read"})
    assert grants_id_token("write-all")
    assert not grants_id_token({"id-token": "read"})
    assert not grants_id_token({"contents": "read"})
    assert not grants_id_token("read-all")
    assert not grants_id_token({})
    assert not grants_id_token(None)


def test_runs_joins_every_run_step_and_skips_uses_steps():
    job = {"steps": [{"run": "echo one"}, {"uses": "actions/checkout@" + "a" * 40}, {"run": "echo two"}]}
    assert runs(job) == "echo one\n\necho two"


REUSABLE = "octo/shared/.github/workflows/build.yml@" + "a" * 40


def job_calling(uses, **more):
    return {"jobs": {"build": {"steps": [{"run": "echo ok"}]}, "call": {"uses": uses, **more}}}


def test_every_use_includes_a_reusable_workflow_job_and_every_step():
    wf_ = {
        "jobs": {
            "call": {"uses": REUSABLE},
            "build": {"steps": [{"uses": "actions/checkout@" + "a" * 40}, {"run": "echo ok"}, {"uses": "Actions/Cache@" + "b" * 40}]},
        }
    }
    assert every_use(wf_) == [REUSABLE, "actions/checkout@" + "a" * 40, "Actions/Cache@" + "b" * 40]


def test_a_reusable_workflow_job_is_pinned_like_any_other_use():
    assert all(SHA_PIN.match(u) for u in every_use(job_calling(REUSABLE)))
    for unpinned in ("octo/shared/.github/workflows/build.yml@main", "./.github/workflows/build.yml"):
        assert [u for u in every_use(job_calling(unpinned)) if not SHA_PIN.match(u)] == [unpinned]


def test_caching_reports_a_reusable_workflow_job_even_when_it_is_pinned():
    # Its inner steps cannot be read from here, so a test that asserts caching(WF) == [] must fail on one.
    found = caching(job_calling(REUSABLE))
    assert len(found) == 1 and found[0].startswith("call: octo/shared/") and "reusable workflow" in found[0]
    assert reusable_workflows(job_calling(REUSABLE)) == ["call: " + REUSABLE]


def test_a_workflow_with_only_steps_has_no_reusable_workflow_job():
    assert reusable_workflows(wf(*CLEAN)) == []


def test_a_reusable_workflow_job_is_reported_next_to_a_cached_step():
    both = {"jobs": {"call": {"uses": REUSABLE}, "build": {"steps": [{"uses": "actions/cache@" + "a" * 40}]}}}
    assert len(caching(both)) == 2


CREDENTIALS = {
    "secrets context": {"steps": [{"run": "echo ${{ secrets.TOKEN }}"}]},
    "Secrets context": {"steps": [{"run": "echo ${{ Secrets.TOKEN }}"}]},
    "SECRETS context": {"env": {"T": "${{ SECRETS.TOKEN }}"}},
    "toJSON(secrets)": {"steps": [{"run": "echo '${{ toJSON(secrets) }}'"}]},
    "secrets: inherit": {"uses": REUSABLE, "secrets": "inherit"},
    "aws-actions": {"steps": [{"uses": "aws-actions/configure-aws-credentials@" + "a" * 40}]},
    "AWS-Actions": {"steps": [{"uses": "AWS-Actions/configure-aws-credentials@" + "a" * 40}]},
    "AWS_ACCESS_KEY_ID": {"env": {"AWS_ACCESS_KEY_ID": "x"}},
    "aws_secret_access_key": {"env": {"aws_secret_access_key": "x"}},
    "AWS_SESSION_TOKEN": {"env": {"AWS_SESSION_TOKEN": "x"}},
}


@pytest.mark.parametrize("value", CREDENTIALS.values(), ids=CREDENTIALS.keys())
def test_credential_references_catches(value):
    assert credential_references(value) != []


def test_credential_references_names_what_it_found():
    value = {"steps": [{"uses": "AWS-Actions/x@" + "a" * 40, "env": {"T": "${{ Secrets.T }}"}}]}
    assert credential_references(value) == ["secrets", "aws-actions/"]


def test_credential_references_passes_a_job_with_none():
    job = {"runs-on": "ubuntu-latest", "steps": [{"uses": "actions/checkout@" + "a" * 40}, {"run": "bash tools/release/build.sh agents v1.2.3 dist"}]}
    assert credential_references(job) == []
    assert credential_references(None) == []
    assert credential_references({"AWS_REGION": "us-east-1", "STACK_NAME": "opsybots-onboarding"}) == []


def test_action_names_are_lowercased_without_their_ref_and_include_a_reusable_job():
    job = {"uses": "Octo/Shared/.github/workflows/Build.yml@" + "a" * 40}
    assert action_names(job) == ["octo/shared/.github/workflows/build.yml"]
    steps_job = {"steps": [{"uses": "Actions/Checkout@" + "a" * 40}, {"run": "echo ok"}, {"uses": "AWS-Actions/Configure-AWS-Credentials@v6"}]}
    assert action_names(steps_job) == ["actions/checkout", "aws-actions/configure-aws-credentials"]
    assert action_names({"steps": [{"run": "echo ok"}]}) == []
    assert action_names({"uses": "./.github/workflows/x.yml"}) == ["./.github/workflows/x.yml"]


def test_actions_used_is_the_set_of_names_across_every_job_in_any_case():
    wf_ = {
        "jobs": {
            "a": {"steps": [{"uses": "actions/checkout@" + "a" * 40}, {"uses": "Actions/Checkout@" + "b" * 40}]},
            "b": {"steps": [{"uses": "ACTIONS/UPLOAD-ARTIFACT@" + "c" * 40}]},
            "c": {"uses": REUSABLE},
        }
    }
    assert actions_used(wf_) == {"actions/checkout", "actions/upload-artifact", "octo/shared/.github/workflows/build.yml"}


def test_expressions_in_runs_finds_an_interpolated_expression_and_names_the_step():
    leaky = {
        "jobs": {
            "tag": {"steps": [{"name": "Tag", "run": "git tag ${{ needs.preflight.outputs.version }}"}, {"run": "echo ok"}]},
            "other": {"steps": [{"id": "x", "run": "echo ${{ github.event.inputs.x }}"}, {"run": "echo $(date)\necho ${{ env.X }}"}]},
        }
    }
    assert expressions_in_runs(leaky) == ["tag: Tag", "other: x", "other: echo $(date)"]


def test_expressions_in_runs_passes_values_that_travel_through_env():
    safe = {
        "jobs": {
            "build": {
                "steps": [
                    {"env": {"VERSION": "${{ needs.preflight.outputs.version }}"}, "run": 'bash tools/release/build.sh agents "${VERSION}" dist'},
                    {"if": "${{ inputs.dry_run }}", "with": {"x": "${{ matrix.region }}"}, "uses": "actions/checkout@" + "a" * 40},
                ]
            }
        }
    }
    assert expressions_in_runs(safe) == []
