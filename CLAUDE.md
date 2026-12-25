# CLAUDE.md

Guidance for working in this repository with Claude Code (claude.ai/code).

## What this is

**OpsyBots** is ten scheduled AI agents that scan an AWS account for cost waste, IAM risk, security
posture, infrastructure drift, reliability gaps, performance gaps, commitment posture (Savings Plans
and Reserved Instances), end-of-support risk and post-quantum readiness, and write structured
findings to S3. The dashboard (`tools/dashboard/`) reads those findings, manages suppressions, starts
and schedules scans, and sends a weekly brief. The agents send no notifications of their own.

Everything is **prefix-driven**: a single prefix (the agents template's `ResourcePrefix`) names every
resource, so one deployment never collides with another (`opsybots` is the default). Inference runs
on **Amazon Bedrock** rather than the direct Anthropic API. **The agents never change a resource they
scan**: each reads what it checks and writes only its own findings (Drift Watcher and Quantum Readiness
also keep the last inventory they compare with). Compliance context is injected at
runtime via `ORG_CONTEXT` → `opsybots_agents.config.org_context()`. No findings payload should contain
sensitive data: the agents read infrastructure metadata, not application data.

The post-quantum agent (quantum-scanner) reads TLS policies, VPN and database key exchange, KMS key
specs and certificates, reports per surface what post-quantum option AWS offers and whether it is in
use, and never claims the account is quantum-safe.

## Layout

```
agents/<name>/        # one uv-managed Python project per agent (cost-watchdog, iam-auditor, security-scanner,
                       # drift-watcher, reliability-scanner, performance-scanner, commitment-scanner,
                       # sunset-scanner, threat-scanner, quantum-scanner)
  src/<name>/         # scanners.py, agent.py (Strands+Bedrock review), runner.py, lambda_handler.py
  tests/              # pytest
shared/opsybots_agents/ # shared lib: schema, severity, s3_writer, suppressions, config, session, multiregion
tools/dashboard/      # the dashboard: a Next.js app with its own database, sign-in and background jobs
cloudformation/       # opsybots-onboarding.yaml (the agents, one stack per scanned account) and
                       # opsybots-dashboard.yaml (the dashboard, one stack)
agents.manifest.json  # the list of agents; `make sync-agents` generates what derives from it
tools/manifest/       # the generators, and the checks `make check-agents` runs
tools/build-artifacts/ # the deterministic zip builder for the agents' Lambdas
tools/release/        # the release tooling: build, sign, publish, reproduce
terraform/            # bootstrap (local state) + artifacts (the per-region artifact buckets)
```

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
5. **Write**: `s3_writer.write_run` (KMS, hive-partitioned) is the system of record.

## Common commands

```bash
# Agents (from inside agents/<name>/)
uv venv && uv pip install -e ".[dev]"
.venv/bin/pytest tests/ -v
.venv/bin/ruff check . && .venv/bin/ruff format

# The dashboard (from inside tools/dashboard/). The tests need no AWS account
pnpm install
pnpm typecheck
pnpm test

# From the repository root
make sync-agents     # after a change to agents.manifest.json or a template
make check-agents    # fails on anything the line above would change
make cfn-lint        # both CloudFormation templates
```

The agents deploy only through `cloudformation/opsybots-onboarding.yaml`, as signed zips that a
release builds and publishes; `DEPLOY.md` covers launching it.

## Gotchas

- **`shared/opsybots_agents/.../schema.py` and `tools/dashboard/lib/schema/findings.ts` describe the
  same findings.** The second is written by hand to match the first, so change both.
- **`*.generated.ts` files in the dashboard are written by `make sync-agents`.** Never edit them.
- **The dashboard's database is Aurora DSQL in AWS and Postgres on your computer.** DSQL refuses some
  Postgres features, and `lib/tenancy/dsql-compat.test.ts` fails on them.
- **A database migration runs before the new code does**, and a failed update puts the old code back.
  So a migration must never break the version before it.
- **Every source file starts with `SPDX-License-Identifier: Apache-2.0`** in a comment.
- **Never let the LLM emit counts or dollar totals.** It hallucinates them. Structured output is
  qualitative only; all counts/`$/mo` are computed in Python.
- **The agents template enforces code signing.** Every function deploys only a zip a trusted AWS
  Signer profile signed, so any other zip fails the stack's create or update.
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
- **`ResourcePrefix` defaults to `opsybots`, and S3 bucket names are global**, so give every stack a
  prefix of its own (the dashboard's connect wizard uses `opsybots-<account id>`).

## More

- `docs/development.md`: how the agents work, in detail, and how to add one.
- `tools/dashboard/README.md`: how the dashboard is put together, and how to run it.
- `DEPLOY.md`: deploying the agents. `cloudformation/README.md`: both templates.
- `CONTRIBUTING.md`: how a change gets in, and what the "spec" and issue numbers in some comments are.
