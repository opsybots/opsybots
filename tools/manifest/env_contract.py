# SPDX-License-Identifier: BUSL-1.1
"""The environment an agent's code reads, and whether a deployment provides it.

Exists because of the v0.34.0 iam-auditor defect: the runner started reading REGIONS for Access
Analyzer, its test monkeypatched the variable, and neither deploy track set it, so the fix never
ran. `regions_from_env(default=...)` hid the gap. A default in code therefore does NOT make a
variable optional here. Only ENV_ABSENT_OK does, and every entry says why unset is correct.

Two consumers:
  - check_agents.py Check 23 compares each agent's reads against its function's environment in
    the onboarding template, before merge.
  - A deploy pipeline runs `env_contract.py verify` against the functions it just deployed, which
    catches template conditions and parameters that a static read cannot evaluate.

Scope: literal reads under agents/<id>/src plus the shared helpers in HELPER_READS. Reads inside
shared/opsybots_agents itself are not attributed to agents except through those helpers, and
MODEL_TIER stays with Check 6. Stdlib only, because check_agents.py runs with no agent venv.

Usage:
  python3 tools/manifest/env_contract.py verify <deployed.json> [--artifact-version <version>]
  where deployed.json is {"<agent id>": {"<NAME>": "<value>", ...}, ...}
"""

from __future__ import annotations

import ast
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

#: Variables an agent reads that a deployment may leave unset, each with why that is correct.
ENV_ABSENT_OK: dict[str, str] = {
    "SCAN_ROLE_ARN": "the cross-account hook; unset means scan this account with ambient creds",
    "SCAN_EXTERNAL_ID": "only meaningful alongside SCAN_ROLE_ARN",
    "DEFAULT_REGION": "fallback when an event has no region; handler_multiregion always passes one",
    "SLACK_SECRET_ARN": "the optional Slack notifier; unset means no Slack post",
}

#: Shared helpers that read a variable on the caller's behalf: callable name -> variable.
HELPER_READS: dict[str, str] = {
    "regions_from_env": "REGIONS",
    "org_context": "ORG_CONTEXT",
}

_USAGE = "usage: env_contract.py verify <deployed.json> [--artifact-version <version>]"


def _is_os_environ(node: ast.AST) -> bool:
    return (
        isinstance(node, ast.Attribute)
        and node.attr == "environ"
        and isinstance(node.value, ast.Name)
        and node.value.id == "os"
    )


def _literal(node: ast.AST) -> str | None:
    if isinstance(node, ast.Constant) and isinstance(node.value, str):
        return node.value
    return None


def _callable_name(func: ast.AST) -> str | None:
    if isinstance(func, ast.Name):
        return func.id
    if isinstance(func, ast.Attribute):
        return func.attr
    return None


def _is_account_global(call: ast.Call) -> bool:
    return any(
        kw.arg == "account_global"
        and isinstance(kw.value, ast.Constant)
        and kw.value.value is True
        for kw in call.keywords
    )


def reads_in_source(src: str) -> set[str]:
    """Environment variable names one module reads. Raises SyntaxError on unparseable source."""
    names: set[str] = set()
    for node in ast.walk(ast.parse(src)):
        if isinstance(node, ast.Subscript) and _is_os_environ(node.value):
            key = _literal(node.slice)
            if key:
                names.add(key)
            continue
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_environ_get = (
            isinstance(func, ast.Attribute)
            and func.attr == "get"
            and _is_os_environ(func.value)
        )
        is_getenv = (
            isinstance(func, ast.Attribute)
            and func.attr == "getenv"
            and isinstance(func.value, ast.Name)
            and func.value.id == "os"
        )
        if (is_environ_get or is_getenv) and node.args:
            key = _literal(node.args[0])
            if key:
                names.add(key)
        name = _callable_name(func)
        if name in HELPER_READS:
            names.add(HELPER_READS[name])
        if name == "run_multiregion" and not _is_account_global(node):
            names.add("REGIONS")
    return names


def reads_by_agent(repo_root: Path, agent_ids: list[str]) -> dict[str, set[str]]:
    """Every variable each agent's own source reads.

    Unparseable modules are skipped because check_agents Check 9 already reports them.
    """
    out: dict[str, set[str]] = {}
    for agent_id in agent_ids:
        names: set[str] = set()
        src = repo_root / "agents" / agent_id / "src"
        if src.is_dir():
            for py in sorted(src.rglob("*.py")):
                if "__pycache__" in py.parts:
                    continue
                try:
                    names |= reads_in_source(py.read_text())
                except SyntaxError:
                    continue
        out[agent_id] = names
    return out


def missing_in_deployment(
    reads: dict[str, set[str]],
    deployed: dict[str, dict[str, str]],
    artifact_version: str | None = None,
) -> list[str]:
    """Gaps between what each DEPLOYED agent reads and its function's environment.

    Agents absent from `deployed` are skipped: a stack may deploy a subset of the fleet.
    """
    errors: list[str] = []
    for agent_id in sorted(deployed):
        env = deployed[agent_id]
        for name in sorted(reads.get(agent_id, set()) - set(ENV_ABSENT_OK) - set(env)):
            errors.append(
                f"{agent_id}: the deployed function has no {name}, which its code reads"
            )
        if (
            artifact_version is not None
            and env.get("ARTIFACT_VERSION") != artifact_version
        ):
            errors.append(
                f"{agent_id}: the deployed function reports "
                f"ARTIFACT_VERSION={env.get('ARTIFACT_VERSION')}, expected {artifact_version}"
            )
    return errors


def _main(argv: list[str]) -> int:
    if len(argv) < 2 or argv[0] != "verify":
        print(_USAGE, file=sys.stderr)
        return 2
    version = None
    if "--artifact-version" in argv:
        i = argv.index("--artifact-version")
        if i + 1 >= len(argv):
            print(_USAGE, file=sys.stderr)
            return 2
        version = argv[i + 1]
    deployed = json.loads(Path(argv[1]).read_text())
    errors = missing_in_deployment(
        reads_by_agent(REPO, sorted(deployed)), deployed, version
    )
    for e in errors:
        print(f"env contract: {e}", file=sys.stderr)
    if errors:
        return 1
    print(f"env contract OK for {len(deployed)} deployed agent(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(_main(sys.argv[1:]))
