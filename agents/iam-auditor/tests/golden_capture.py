# SPDX-License-Identifier: Apache-2.0
"""iam-auditor's golden capture adapter (#455).

`python -m opsybots_agents.golden_scenarios capture tests` (or `make golden-capture
AGENT=iam-auditor` from the repo root) imports this file by path and builds the agent's real
runner plan over each scenario's served clients. The contract is in that module's docstring,
under "Capture".

iam-auditor is account-global and its plan is built from a prefetched context, so the plan goes
through `scanners.build_context` exactly as `runner.run_account` calls it: the credential report
CSV and the authorization details are parsed by the production code. `build_context` reads every
source whatever checks a scenario names, which is why `golden_scenarios/_baseline.json` answers
them all for a clean account.
"""

from opsybots_agents.golden_scenarios import SYNTHETIC_ACCOUNT, ScenarioError

from iam_auditor import AGENT_ID as _PACKAGE_AGENT_ID
from iam_auditor import runner, scanners

# Exactly the agent id: the capture prints each candidate's reachable set from it, and a wrong id
# silently prints the default contract's. Taken from the package, so it cannot be misspelled.
AGENT_ID = _PACKAGE_AGENT_ID

# Every age the scanners compute (root sign-in, signing certificate, stale users and keys) goes
# through `scanners._now`, so the capture pins it to GOLDEN_EPOCH and a scenario's dates mean the
# same thing on every day the currency test runs.
CLOCK_TARGETS = ("iam_auditor.scanners._now",)


def context_for(scenario, session):
    """The prefetched context, built the way `runner.run_account` builds it. The runner reads
    Access Analyzer in each of the deployment's regions (`regions_from_env`); a scenario has one
    region, so the adapter builds that one client itself and reads no environment variable."""
    return scanners.build_context(
        SYNTHETIC_ACCOUNT,
        iam=session.client("iam"),
        organizations=session.client("organizations"),
        access_analyzer_by_region={
            scenario.region: session.client("accessanalyzer", region_name=scenario.region)
        },
    )


def plan_for(scenario, session):
    """The runner's own plan over the scenario's context. A prefetch error or a stored refusal is
    refused here rather than left to the checks: only the checks that read the failed source would
    notice it, so a scenario could otherwise capture cleanly over a context that is not whole."""
    ctx = context_for(scenario, session)
    if ctx.prefetch_errors or ctx.refusals:
        raise ScenarioError(
            f"build_context recorded prefetch errors {ctx.prefetch_errors} and refusals "
            f"{ctx.refusals}; every read it makes must be answered cleanly, by the scenario or "
            "by _baseline.json"
        )
    return runner._build_plan(ctx)
