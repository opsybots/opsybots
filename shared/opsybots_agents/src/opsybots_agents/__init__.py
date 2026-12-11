# SPDX-License-Identifier: BUSL-1.1
"""Shared building blocks for Opsybots DevOps agents.

Each agent is responsible for its own scanners, severity rubric, Strands review prompt, and
runner. Everything that does NOT differ between agents lives here:

- `schema`: AgentRun / Finding / Resource / etc. — the v1.0 output contract
- `severity`: shared severity-bump helpers
- `s3_writer`: hive-partitioned write_run
- `slack`: webhook fetch + standard message builder, configurable per-agent via SlackConfig
- `suppressions`: ack/drop/partial suppression file format and apply logic, agent-id-parameterized
- `suppress_cli`: factory for per-agent CLIs (`python -m <agent>.suppress`)
- `evidence_writer`: spillover for findings whose raw evidence won't fit inline (>50KB)
- `multiregion`: single-Lambda fan-out helper for zip-deployed (self-deploy) agents
"""

SCHEMA_VERSION = "1.0"
SHARED_VERSION = "0.1.0"
