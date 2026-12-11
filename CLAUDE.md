# CLAUDE.md

Guidance for working in this repository with Claude Code (claude.ai/code).

## What this is

**Opsybots** is a fleet of scheduled AI agents that scan an AWS account for cost waste, IAM risk,
security posture, infrastructure drift, reliability gaps, performance gaps, commitment posture
(Savings Plans and Reserved Instances), and end-of-support risk, writing structured findings to S3.
Findings are read from S3, via the Opsybots dashboard, a direct S3 read, or the per-agent
suppression CLI; Slack is an optional push notifier (skipped when `SLACK_SECRET_ARN` is unset).

Everything is **prefix-driven**: a single `resource_prefix` names every resource, so one deployment
never collides with another (`opsybots` is the default). Inference runs on **Amazon Bedrock** rather than the direct Anthropic API, and the agents
are strictly read-only against the scanned account. Compliance context is injected at runtime via
`ORG_CONTEXT` → `opsybots_agents.config.org_context()`. No findings payload should contain sensitive
data, the agents read infrastructure metadata, not application data.

## Layout

```
agents/<name>/        # one uv-managed Python project per agent (cost-watchdog, iam-auditor, security-scanner,
                       # drift-watcher, reliability-scanner, performance-scanner, commitment-scanner,
                       # sunset-scanner, threat-scanner)
  src/<name>/         # scanners.py, agent.py (Strands+Bedrock review), runner.py, lambda_handler.py
  tests/              # pytest
  Dockerfile          # Lambda python:3.12 base; BUILD CONTEXT = repo root
shared/opsybots_agents/ # shared lib: schema, severity, s3_writer, slack, suppressions, config, session
terraform/            # bootstrap (local state) + shared + one stack per agent (S3 backend)
```

The dashboard is not in this repository; `cloudformation/opsybots-dashboard.yaml` is its install template.

## The agent pipeline (`runner.py`)

1. **Deterministic scanners** (`scanners.py`): pure boto3 `describe`/`list` calls returning candidate
   findings with a draft severity. A scanner that throws becomes a per-scanner error; the run completes
   as `partial`.
2. **LLM review** (`agent.py`): a Strands `Agent` on Bedrock (`<geo>.anthropic.claude-sonnet-4-6`,
   `temperature=0.2`, no tools) returns structured output: final severity, recommendation, tags, a
   drop flag, and a one-sentence narrative. `<geo>` is derived from the region the agent runs in
   (`us`, `eu`, `au` or `jp`) by `REGION_TO_GEO` in `opsybots_agents/inference.py`, so a request
   never leaves that geography. On Bedrock failure the run falls back to raw candidates.
3. **Suppressions**: if a findings bucket is set, apply `_config/<agent>/suppressions.json`.
4. **Compose headline in Python**: counts and dollar totals are computed in code, never by the LLM.
5. **Write + (optionally) notify**: `s3_writer.write_run` (KMS, hive-partitioned) is the system of
   record; Slack only fires when `SLACK_SECRET_ARN` is set.

## Common commands

```bash
# Agents (from inside agents/<name>/)
uv venv && uv pip install -e ".[dev]"
.venv/bin/pytest tests/ -v
.venv/bin/ruff check . && .venv/bin/ruff format
```

## Gotchas

- **Never let the LLM emit counts or dollar totals.** It hallucinates them. Structured output is
  qualitative only; all counts/`$/mo` are computed in Python.
- **Build images for `linux/amd64`.** The Lambdas run x86_64; an arm64 image fails at startup.
- **Anthropic models need a one-time setup per AWS account.** Bedrock enables serverless models by
  default and the per-Region "Model access" page is gone, but Anthropic's use-case form must be
  submitted once per account (console Model catalog, or the `PutUseCaseForModelAccess` API, which
  from an AWS Organizations management account covers every member account), and an administrator
  must send the model one prompt, because the first call completes an AWS Marketplace subscription
  no agent role has permission for. Until both are done, runs fall back to `[LLM_FALLBACK]`. An SCP
  must also allow Bedrock in every Region the geo profile routes to (see `DEPLOY.md`).
- **CloudTrail multi-region checks need `includeShadowTrails=True`** or a trail created elsewhere
  reads as missing.
- **Cost Explorer is us-east-1 only.**
- **`resource_prefix` is a required Terraform var (no default).**

See `README.md` for the quick-start and `DEPLOY.md` for the deployment walk-through.
