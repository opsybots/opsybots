# SPDX-License-Identifier: Apache-2.0
"""security-scanner's golden capture adapter (#455).

`python -m opsybots_agents.golden_scenarios capture tests` (or `make golden-capture
AGENT=security-scanner` from the repo root) imports this file by path and builds the agent's
real runner plan over each scenario's served clients. The contract is in that module's docstring,
under "Capture".
"""

from security_scanner import AGENT_ID as _PACKAGE_AGENT_ID
from security_scanner import runner

from opsybots_agents.golden_scenarios import SYNTHETIC_ACCOUNT

# Exactly the agent id: the capture prints each candidate's reachable set from it, and a wrong id
# silently prints the default contract's. Taken from the package, so it cannot be misspelled.
AGENT_ID = _PACKAGE_AGENT_ID

# security-scanner reads no clock in any scanner, so there is nothing to pin.
CLOCK_TARGETS = ()


def plan_for(scenario, session):
    """The runner's own plan for the scenario's region and account. `_build_plan` builds every client
    through `session.client(name, region_name=...)`, which is the scenario session's."""
    return runner._build_plan(scenario.region, session, SYNTHETIC_ACCOUNT)
