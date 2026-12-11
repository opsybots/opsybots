# SPDX-License-Identifier: BUSL-1.1
"""Every CI job that runs check_agents.py must install what check_agents.py imports.

check_agents.py imports gen_dashboard and gen_footprint at MODULE level, and gen_footprint
imports `yaml` at module level, so a job that installs botocore but not pyyaml does not fail a
check: it dies at import, before any check runs. That is exactly what happened when the footprint
generator landed. The pyyaml pin went into agents-check.yml's `check` job and nowhere else, so
`check-artifacts` would error on every run and the RELEASE pipeline would die at its `make
check-agents` step, after the immutability guard had already reserved the version and before
anything was published.

This asserts the invariant against the REAL workflow files rather than against a fixture: the
defect is a workflow that forgot a pin, and a fixture cannot forget anything.

Both pins are read from uv.lock at CI time (`uv_lock.py version <pkg>`) so CI installs what the
fleet ships. pyyaml is only a TRANSITIVE lock entry, so a future `uv lock` that drops it breaks
the pin rather than silently unpinning it. That is the right failure direction, but it will read
as an unrelated CI break, so the workflows say so at each pin site.
"""

from __future__ import annotations

from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[3]
WORKFLOWS = REPO / ".github" / "workflows"

# The monorepo's own workflows are pruned out of the public mirror, where this file still ships
# beside check_agents.py. Skip rather than fail there: the invariant is about THIS repo's CI, and
# a test that cannot see the files it asserts on has nothing to say about them.
pytestmark = pytest.mark.skipif(
    not WORKFLOWS.is_dir(),
    reason="this repo's workflows are not present in this checkout (pruned public export)",
)

# What check_agents.py needs on the interpreter that runs it, and why.
REQUIRED = {
    "botocore": "Check 9 reads botocore's paginator model and FAILS rather than skipping",
    "pyyaml": "gen_footprint imports yaml at module level and check_agents imports gen_footprint",
}


def _runs_check_agents(step: dict) -> bool:
    run = step.get("run")
    if not isinstance(run, str):
        return False
    # Comment lines are stripped first: agents-deploy.yml's tfvars script explains itself by
    # naming a check-agents check inside a shell comment, and matching that would pull an
    # unrelated job into this invariant and make the test fail on correct workflows.
    code = "\n".join(ln for ln in run.splitlines() if not ln.lstrip().startswith("#"))
    return "check_agents.py" in code or "check-agents" in code


def _jobs_running_check_agents() -> list[tuple[str, str, dict]]:
    """(workflow file, job name, job body) for every job with a check-agents step."""
    out = []
    for path in sorted(WORKFLOWS.glob("*.yml")):
        doc = yaml.safe_load(path.read_text()) or {}
        for job_name, job in (doc.get("jobs") or {}).items():
            steps = job.get("steps") or []
            if any(_runs_check_agents(s) for s in steps if isinstance(s, dict)):
                out.append((path.name, job_name, job))
    return out


def test_at_least_one_job_runs_check_agents():
    # Without this, a rename of the step or the script would turn the test below into a silent
    # no-op that passes forever while the invariant it guards goes unenforced.
    assert _jobs_running_check_agents()


@pytest.mark.parametrize("pkg", sorted(REQUIRED))
def test_every_check_agents_job_installs_what_it_imports(pkg):
    missing = []
    for filename, job_name, job in _jobs_running_check_agents():
        installs = " ".join(
            s["run"]
            for s in job.get("steps") or []
            if isinstance(s, dict) and isinstance(s.get("run"), str) and "pip install" in s["run"]
        )
        if pkg not in installs.lower():
            missing.append(f"{filename}:{job_name}")
    assert not missing, (
        f"{pkg} is imported (transitively) by check_agents.py ({REQUIRED[pkg]}), but these jobs "
        f"run it without installing it, so they die at import rather than reporting a check: "
        + ", ".join(missing)
    )


@pytest.mark.parametrize("pkg", sorted(REQUIRED))
def test_every_install_pins_from_the_lock(pkg):
    """An unpinned install validates against a version the fleet does not ship."""
    unpinned = []
    for filename, job_name, job in _jobs_running_check_agents():
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if not isinstance(run, str) or "pip install" not in run:
                continue
            if pkg not in run.lower():
                continue
            if f"uv_lock.py version {pkg}" not in run:
                unpinned.append(f"{filename}:{job_name}")
    assert not unpinned, (
        f"{pkg} must be pinned from uv.lock (uv_lock.py version {pkg}) so CI installs what the "
        f"fleet ships, but these jobs install it unpinned: " + ", ".join(unpinned)
    )
