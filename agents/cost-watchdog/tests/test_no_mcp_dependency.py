# SPDX-License-Identifier: Apache-2.0
"""The bundle ships without `mcp`, so nothing in our import graph may reach for it (#463).

`mcp` is a hard dependency of `strands-agents` that we never import. The build prunes it from
the deployed zips. This is the test that makes that prune safe: if a Strands upgrade ever
starts importing `strands.tools.mcp` eagerly, or one of our modules grows an `import mcp`, the
failure has to surface here rather than as a cold-start ImportError on every agent Lambda in a
customer's account.

Blocking the import in-process rather than asserting on the built zip keeps this cheap and
platform-independent: the zip is built from Linux x86_64 wheels and cannot be imported on a
developer's machine at all.
"""

from __future__ import annotations

import subprocess
import sys
import textwrap

BLOCK_MCP = textwrap.dedent(
    """
    import sys

    class BlockMcp:
        \"\"\"Make `mcp` unimportable, exactly as the pruned bundle does.\"\"\"

        def find_spec(self, name, path=None, target=None):
            if name == "mcp" or name.startswith("mcp."):
                raise ModuleNotFoundError(f"No module named {name!r}")
            return None

    sys.meta_path.insert(0, BlockMcp())
    """
)


def _run(body: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-c", BLOCK_MCP + textwrap.dedent(body)],
        capture_output=True,
        text=True,
    )


def test_the_blocker_really_blocks_mcp():
    # Guards the guard: if the blocker silently stopped working, every test below would pass
    # for the wrong reason.
    r = _run(
        """
        try:
            import mcp
        except ModuleNotFoundError:
            print("blocked")
        else:
            raise SystemExit("blocker did not work")
        """
    )
    assert r.returncode == 0, r.stderr
    assert "blocked" in r.stdout


def test_agent_module_imports_without_mcp():
    # cost_watchdog.agent is the module that imports Strands and builds the Bedrock Agent.
    r = _run("import cost_watchdog.agent\nprint('ok')")
    assert r.returncode == 0, r.stderr


def test_lambda_handler_imports_without_mcp():
    # The actual cold-start path: whatever this pulls in is what a Lambda loads.
    r = _run("import cost_watchdog.lambda_handler\nprint('ok')")
    assert r.returncode == 0, r.stderr


def test_constructing_the_bedrock_agent_does_not_reach_for_mcp():
    # Import-time cleanliness is not enough on its own, because Strands could import mcp
    # lazily when an Agent is built.
    r = _run(
        """
        from strands import Agent
        from strands.models import BedrockModel

        model = BedrockModel(
            model_id="us.anthropic.claude-sonnet-4-5-20250929-v1:0",
            region_name="us-east-1",
            temperature=0.2,
        )
        Agent(model=model, system_prompt="probe")
        print("ok")
        """
    )
    assert r.returncode == 0, r.stderr
