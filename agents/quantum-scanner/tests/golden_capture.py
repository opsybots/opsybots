# SPDX-License-Identifier: Apache-2.0
"""quantum-scanner's golden capture adapter (#455).

`python -m opsybots_agents.golden_scenarios capture tests` (or `make golden-capture
AGENT=quantum-scanner` from the repo root) imports this file by path and builds the agent's real
runner plan over each scenario's served clients. The contract is in that module's docstring,
under "Capture".
"""

from quantum_scanner import AGENT_ID as _PACKAGE_AGENT_ID
from quantum_scanner import runner

# Exactly the agent id: the capture prints each candidate's reachable set from it, and a wrong id
# silently prints the default contract's. Taken from the package, so it cannot be misspelled.
AGENT_ID = _PACKAGE_AGENT_ID

# The two scanners that read a clock: the ACM check counts the days to Chrome's distrust date, and
# the CloudTrail check computes its eight 3-hour windows from now. Both return aware datetimes.
CLOCK_TARGETS = (
    "quantum_scanner.scanners.certificates._now",
    "quantum_scanner.scanners.api_clients._now",
)


def plan_for(scenario, session):
    """The runner's own plan for the scenario's region. `_build_plan` builds every client
    through `session.client(name, region_name=...)`, which is the scenario session's."""
    return runner._build_plan(scenario.region, session)
