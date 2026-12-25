# SPDX-License-Identifier: Apache-2.0
"""Shared structure checks for the workflows that sign (release.yml and agents-canary.yml)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import yaml

REPO = Path(__file__).resolve().parents[3]
SHA_PIN = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
PACKAGE_MANAGERS = re.compile(r"\b(pip|pip3|pipx|pnpm|npm|npx|uv|uvx|corepack|yarn|apt-get|apt|brew)\b")


def load(name: str) -> dict:
    wf = yaml.safe_load((REPO / ".github" / "workflows" / name).read_text())
    # PyYAML reads the bare key `on` as the boolean True (YAML 1.1).
    if True in wf:
        wf["on"] = wf.pop(True)
    return wf


def steps(job: dict) -> list[dict]:
    return job.get("steps", [])


def every_use(wf: dict) -> list[str]:
    """Every `uses:` in the workflow: a job that calls a reusable workflow, and every step."""
    found = []
    for job in wf["jobs"].values():
        if "uses" in job:
            found.append(job["uses"])
        found.extend(s["uses"] for s in steps(job) if "uses" in s)
    return found


def action_name(uses: str) -> str:
    """The action a `uses:` names, lowercased and without its ref: GitHub reads owner and repository in any case."""
    return uses.lower().split("@")[0]


def action_names(job: dict) -> list[str]:
    """Every action a job runs, by name: a reusable workflow it calls, and each of its steps."""
    uses = ([job["uses"]] if "uses" in job else []) + [s["uses"] for s in steps(job) if "uses" in s]
    return [action_name(u) for u in uses]


def actions_used(wf: dict) -> set[str]:
    """The set of actions the whole workflow uses, by name. A test pins it, so a new action is a deliberate change."""
    return {action_name(u) for u in every_use(wf)}


def expressions_in_runs(wf: dict) -> list[str]:
    """Every `run:` that interpolates a `${{ }}` expression into its script, which is where expression
    injection happens. A value reaches a script through `env:` and is read as "$VAR"."""
    return [
        f"{name}: {s.get('name') or s.get('id') or s['run'].splitlines()[0]}"
        for name, job in wf["jobs"].items()
        for s in steps(job)
        if "${{" in str(s.get("run", ""))
    ]


def grants_id_token(perms) -> bool:
    if isinstance(perms, str):
        return perms == "write-all"
    return (perms or {}).get("id-token") == "write"


def _off(value) -> bool:
    """An input that switches a feature off: YAML false, or the string GitHub would read as false."""
    return value is False or str(value).strip().lower() == "false"


# Actions that cache with no input at all, each with the input that switches it off. Leaving it out is a cache.
CACHES_BY_DEFAULT = {
    "astral-sh/setup-uv": "enable-cache",
    "actions/setup-node": "package-manager-cache",  # v5 and later cache from the packageManager field
    "actions/setup-go": "cache",
    "docker/setup-buildx-action": "cache-binary",
}


def reusable_workflows(wf: dict) -> list[str]:
    """Every job that calls a reusable workflow. Its steps live in another file, so nothing here can
    check them for a cache, an install or a credential."""
    return [f"{name}: {job['uses']}" for name, job in wf["jobs"].items() if "uses" in job]


def caching(wf: dict) -> list[str]:
    """Every way a step could restore or save a cache, plus every job whose steps cannot be read here.

    GitHub resolves an action's owner, repository and input names without regard to case, so
    `Actions/Cache` is the cache action and `Enable-Cache` is its switch: all of it is compared lowercased."""
    found = [f"{entry} (a reusable workflow: its steps cannot be checked here)" for entry in reusable_workflows(wf)]
    for name, job in wf["jobs"].items():
        for s in steps(job):
            uses = s.get("uses", "")
            action = action_name(uses)
            w = {str(k).lower(): v for k, v in (s.get("with", {}) or {}).items()}
            if action.startswith("actions/cache"):
                found.append(f"{name}: {uses}")
            for key, value in w.items():
                # cache, cache-dependency-path, bundler-cache, cache-from, cache-to, enable-cache: true ...
                if "cache" in key and not key.startswith("no-") and key != CACHES_BY_DEFAULT.get(action) and not _off(value):
                    found.append(f"{name}: {uses} with {key}")
            switch = CACHES_BY_DEFAULT.get(action)
            if switch and not _off(w.get(switch, True)):
                found.append(f"{name}: {uses} without {switch}: false (it caches by default)")
            if "type=gha" in str(w).lower():
                found.append(f"{name}: buildx gha cache")
    return found


# Every way a job or a workflow's env reaches AWS with a credential: the secrets context, an aws-actions
# action (configure-aws-credentials and its kin), or a static key's variable name.
CREDENTIAL_NEEDLES = ("aws-actions/", "aws_access_key_id", "aws_secret_access_key", "aws_session_token")


def credential_references(value) -> list[str]:
    """Which credential routes a job (or a workflow's env) names, found in any case: GitHub reads
    `${{ Secrets.X }}` as the secrets context and `AWS-Actions/...` as the aws-actions owner."""
    text = json.dumps(value).lower()
    found = ["secrets"] if re.search(r"\bsecrets\b", text) else []
    return found + [needle for needle in CREDENTIAL_NEEDLES if needle in text]


def runs(job: dict) -> str:
    return "\n".join(s.get("run", "") for s in steps(job))
