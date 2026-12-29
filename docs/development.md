# Developer guide

How the OpsyBots agents work, and how to run and change them on your own computer. The dashboard has its own guide,
[`tools/dashboard/README.md`](../tools/dashboard/README.md), and [`DEPLOY.md`](../DEPLOY.md) covers deploying.

## How it is designed

- **Ordinary code first, AI second.** Plain boto3 scanners do the measuring. The model only classifies, prioritizes
  and explains. Counts and dollar figures are computed in Python and never come from the model.
- **One output format** (the v1.0 schema) for every agent, so all findings go to the same S3 bucket and the
  dashboard needs no special case for any of them.
- **Everything is a record.** A finding never changes once written. Suppressions are a separate file.
- **One prefix names everything.** The agents template's `ResourcePrefix` starts the name of every resource, so two
  installs never collide.
- **Your context shapes the severity.** `ORG_CONTEXT` is a sentence about your organization that goes in every prompt.
  An organization under HIPAA says so there. The default favors no compliance rule.

## Architecture

```mermaid
flowchart TD
    EB["EventBridge schedule<br/>(one rule per agent)"] --> LH
    KMSEV["Findings key deletion<br/>(CloudTrail → EventBridge)"] -->|email| SNS["SNS: &lt;prefix&gt;-findings-key-alerts"]

    subgraph LAMBDA["Agent Lambda, a signed zip from the artifact bucket"]
        LH["lambda_handler<br/>(each region in REGIONS, or once<br/>for iam-auditor / commitment-scanner)"] --> SCAN["Deterministic scanners<br/>(boto3, reads only)"]
        SCAN -->|candidate findings| LLM["Strands Agent on Bedrock<br/>Claude Sonnet 4.6, classify · drop · narrate"]
        LLM --> SUP["Apply suppressions<br/>(_config/&lt;agent&gt;/suppressions.json)"]
    end

    SUP --> S3[("S3: &lt;prefix&gt;-agent-findings<br/>KMS-encrypted · hive-partitioned")]

    S3 --> READ["Read findings: dashboard / direct S3 / CLI"]
    READ -->|"PutObject (suppressions only)"| S3
```

### The pipeline (every agent, in `runner.py`)

1. **Deterministic scanners** (`scanners.py`): pure boto3 `describe`/`list` calls. Each scanner
   returns candidate `Finding`s with a *draft* severity and recommendation. Scanners run independently;
   one that throws is recorded as a per-scanner error and the run completes as `partial` rather than
   crashing.
2. **LLM review** (`agent.py`): a [Strands](https://github.com/strands-agents) `Agent` on Bedrock
   (`<geo>.anthropic.claude-sonnet-4-6`, `temperature=0.2`, no tools) returns structured output: final
   severity, polished recommendation, tags, a drop-if-false-positive flag, and a one-sentence
   narrative. `<geo>` is derived from the region the agent runs in (`us`, `eu`, `au` or `jp`) by
   `REGION_TO_GEO` in `opsybots_agents/inference.py`, so a request never
   leaves that geography, and `MODEL_TIER=economy` swaps the base model for Claude Haiku 4.5. The
   deployment's `ORG_CONTEXT` is woven into the prompt. If Bedrock fails, the run falls back to the
   raw candidates.
3. **Suppressions** (`shared/.../suppressions.py`): when a findings bucket is configured, ack/drop/
   partial entries from `_config/<agent>/suppressions.json` are applied and a summary notice finding
   is appended.
4. **Mechanical headline**: counts and `$/mo` totals are computed in Python and concatenated with
   the LLM narrative.
5. **Persist** (`lambda_handler.py`): write the run to S3 (KMS, hive-partitioned), the system of
   record.

iam-auditor and commitment-scanner run account-global (one run, whatever `Regions` lists);
drift-watcher skips the LLM step entirely, since its scanner is a deterministic
existence diff; otherwise the shape is identical across agents.

### What's shared vs. per-agent

`shared/opsybots_agents/` is the plumbing: `schema`, `severity` helpers, `s3_writer`,
`suppressions` + a `suppress_cli` factory, `config` (org-context), `session` (cross-account),
`multiregion` (the per-region fan-out), and an evidence-spillover writer. **Change behavior there,
not per-agent.** Each agent owns only its `scanners.py`, its system prompt + severity rubric, and a
thin `suppress.py` wrapper.

Three of the ten agents, for illustration; the same shape holds across the rest of the fleet:

| | cost-watchdog | iam-auditor | security-scanner |
|---|---|---|---|
| Severity rubric | `$/mo` bands | risk-based | posture + compliance bump |
| Compliance-bump cap | `high` | `critical` | `critical` |
| Runner entrypoint | `run_region` | `run_account` | `run_region` |

### Output schema (the v1.0 contract)

[`shared/opsybots_agents/src/opsybots_agents/schema.py`](../shared/opsybots_agents/src/opsybots_agents/schema.py)
defines `AgentRun → { scope, summary, metrics, findings[] }`. Findings are **immutable** (no
resolved or acknowledged status: that lives in suppressions), and `summary` is pre-computed so a list view
never iterates findings. S3 layout:

```
s3://<prefix>-agent-findings/
  agent_id=<agent>/account_id=<acct>/year=YYYY/month=MM/day=DD/run_id=<ulid>.json   # hive-partitioned
  _config/<agent>/suppressions.json                                                # the one file per agent the dashboard writes
  _inventory/<agent>/account_id=<acct>/region=<region>/latest.json                 # drift-watcher, quantum-scanner: the last inventory
```

The dashboard's [`lib/schema/findings.ts`](../tools/dashboard/lib/schema/findings.ts) is a hand-written **Zod mirror** of
this schema. If you change one, change the other.

### AWS infrastructure

- **Compute:** Lambda, one function per agent, running a signed zip on the managed `python3.12`
  runtime. Fargate is the escape hatch for any future agent that needs >15 min.
- **Trigger:** EventBridge schedules, one rule per agent. A run covers every region in the template's
  `Regions` (iam-auditor and commitment-scanner run once for the account). A KMS
  `ScheduleKeyDeletion` of the findings key is emailed through the SNS topic
  `<prefix>-findings-key-alerts`.
- **Storage:** one `<prefix>-agent-findings` S3 bucket per scanned account, KMS CMK
  `alias/<prefix>-agent-findings`.
- **Interface:** findings are read from S3, through the dashboard or directly. Suppressions
  are managed in the dashboard or with the command line tool below.
- **IaC:** one CloudFormation stack per scanned account, from `cloudformation/opsybots-onboarding.yaml`
  (see [DEPLOY.md](../DEPLOY.md)).

## Repository layout

```
agents/<name>/             one Python project per agent
  src/<name>/              runner.py and lambda_handler.py; scanners.py or a scanners/ package; agent.py for the
                           agents that use a model; suppress.py, except in commitment-scanner. drift-watcher has
                           inventory.py, snapshot.py and diff.py instead of scanners
  tests/                   pytest
shared/opsybots_agents/    what every agent shares: schema, severity, s3_writer, suppressions, config, session,
                           multiregion, inference
tools/dashboard/           the dashboard, a Next.js app
cloudformation/            opsybots-onboarding.yaml (the agents) and opsybots-dashboard.yaml (the dashboard)
agents.manifest.json       the list of agents. What derives from it is generated by `make sync-agents`
tools/manifest/            the checks and generators that read the manifest and the templates
tools/build-artifacts/     builds the agents' Lambda zips, the same bytes every time
tools/release/             builds, signs, publishes and reproduces a release
terraform/                 the buckets a release publishes to; you need it only to publish your own releases
```

The Python projects share one `uv` workspace: the root `pyproject.toml` and `uv.lock` resolve the agents and the
shared library together. To change a dependency, edit the agent's `pyproject.toml` and run `make lock`, which updates
`uv.lock` and every `agents/<id>/requirements.lock.txt`.

## Run and test an agent

You need **Python 3.12** and [**uv**](https://docs.astral.sh/uv/). Each agent is its own project, so work from inside
`agents/<name>/`:

```bash
cd agents/cost-watchdog
uv venv && uv pip install -e ".[dev]"   # editable; pulls shared opsybots_agents via [tool.uv.sources]
```

### Run a scan from your computer

A scan reads a **real AWS account** with your own credentials and, unless you pass `--no-llm`, **calls Bedrock**, which
costs a little and needs the one-time setup in [DEPLOY.md](../DEPLOY.md#prerequisites). The findings are written to
`agents/<name>/out/`.

```bash
# Cost Watchdog: one region; add --no-llm for scanners only; --findings-bucket to apply suppressions
.venv/bin/python -m cost_watchdog.runner --region us-east-1
.venv/bin/python -m cost_watchdog.runner --region us-east-1 --no-llm
.venv/bin/python -m cost_watchdog.runner --region us-east-1 --findings-bucket <prefix>-agent-findings

# Guardrail Auditor (module path keeps the original agent id)
.venv/bin/python -m security_scanner.runner --region us-east-1

# IAM Auditor: account-global, no --region
.venv/bin/python -m iam_auditor.runner
```

cost-watchdog also ships two local helpers: `inspect_findings.py` (diff findings JSON across runs)
and `diff_severity.py` (run-to-run severity stability).

### Tests and lint

The tests need no AWS account.

```bash
.venv/bin/pytest tests/ -v
.venv/bin/pytest tests/test_schema_and_severity.py::test_name -v   # single test (or -k <expr>)
.venv/bin/ruff check . && .venv/bin/ruff format                    # line-length 100, target py312
```

`make test` from the repo root runs the shared lib + all agent suites.

### Managing suppressions (CLI)

Suppressions are an S3 config file per agent (`_config/<agent>/suppressions.json`) with whole-finding
`ack`/`drop` and partial (resource-level) modes; entries default to a 90-day expiry.

```bash
.venv/bin/python -m cost_watchdog.suppress list   --bucket <prefix>-agent-findings
.venv/bin/python -m cost_watchdog.suppress add <finding_id> \
    --reason "Accepted risk, tracked in TICKET-123" --bucket <prefix>-agent-findings
.venv/bin/python -m cost_watchdog.suppress add <finding_id> \
    --resource-ids "arn1,arn2" --reason "Known-good LBs" --bucket <prefix>-agent-findings
.venv/bin/python -m cost_watchdog.suppress remove <finding_id> --bucket <prefix>-agent-findings
```

(The same CLI exists for nine of the ten agents: `python -m iam_auditor.suppress …`,
`python -m security_scanner.suppress …`. The exception is commitment-scanner: its runner applies
suppressions from `_config/commitment-scanner/suppressions.json` same as every other agent, but it
ships no `suppress.py`, so there is no CLI yet to author them for it.)

## Things that have bitten before

- **The LLM never emits counts or dollar totals.** It hallucinates them. Structured output is
  qualitative only; all counts/`$/mo` are computed in Python. Keep the system prompts enforcing this.
- **Bedrock IAM needs the inference-profile ARN *and* the underlying foundation-model ARNs**, in
  every region the deploy region's geography fans out to (`GEO_DESTINATIONS` in
  `opsybots_agents/inference.py`): a `us.*` profile fans out to three US regions, an `eu.*` one to
  six EU regions.
- **A local run uses your own credentials, not the agent's role**, so a permission the template's
  role lacks shows up only in a deployed run.
- **The security-scanner (Guardrail Auditor) compliance bump reads tags, not just names**
  (`Compliance=HIPAA`); `looks_phi_adjacent` checks both.
- **CloudTrail multi-region checks need `includeShadowTrails=True`**, or a trail created elsewhere
  reads as "missing" and produces false-positive criticals.
- **Cost Explorer is us-east-1 only.** CE-driven scanners run only in the us-east-1 pass.
- **`aws lambda invoke` for runs >60s needs `--cli-read-timeout 600`**, or the client retries and
  you get duplicate runs (wasted Bedrock tokens).
- **Distrust throwaway discovery shell scripts.** Re-verify any discovery finding against the
  deterministic Python scanner before treating it as real.

## Adding a new agent

Mirror an existing one: a new `agents/<name>/` uv project depending on `opsybots-agents` via
`[tool.uv.sources]`; an agent-specific `scanners.py`, system prompt, and severity rubric; a
`lambda_handler` with the `handler_multiregion` entrypoint the template calls; the agent's resources
in `cloudformation/opsybots-onboarding.yaml` (a `Deploy<Agent>` parameter, `"no"` until a release
offers the agent and `"yes"` from then on, and its condition, a
role that reads what it scans and writes only its own `agent_id=<name>/` findings (and its own `_inventory/` file, if it keeps one), a log group, a signed function
and its schedule); the same `"no"` or `"yes"` twice in `cloudformation/opsybots-dashboard.yaml`
(`AgentsStack` and `Install`); and one entry in `agents.manifest.json`. `make sync-agents` and `make lock`
regenerate what derives from the manifest, and `make check-agents` fails on anything still missing.
**Do a Cost-Explorer / discovery pass against the target account first**: a spec's service list is
reliably incomplete.
