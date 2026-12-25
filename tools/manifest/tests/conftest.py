# SPDX-License-Identifier: Apache-2.0
import sys
from pathlib import Path

# Make `import manifest`, `import gen_dashboard`, `import check_agents` work when running
# pytest from the repo root.
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))


import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _no_real_refusal_exemptions(monkeypatch):
    """Checks 26 and 27 keep exemption maps that name files of the real tree, so a fixture tree
    (which has none of them) would report every real entry as stale. Tests that need an entry set
    their own. A future test of the REAL tree for Check 26 or 27 must opt back in."""
    import check_agents

    monkeypatch.setattr(check_agents, "_REFUSAL_ACTION_EXEMPT", {})
    monkeypatch.setattr(check_agents, "_CLIENT_ERROR_HANDLER_EXEMPTIONS", {})
