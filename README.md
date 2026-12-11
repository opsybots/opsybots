# OpsyBots

A fleet of scheduled AI agents that keep an AWS account healthy, scanning on a schedule for
**cost waste**, **IAM risk**, **security posture**, **infrastructure drift**, **reliability gaps**,
**performance gaps**, **commitment posture** (Savings Plans and Reserved Instances), and
**end-of-support risk**, and publishing structured findings to S3. Findings are read straight from
S3, reviewed in the **OpsyBots dashboard**, which runs in your own AWS account, or pushed to
**Slack** (optional, per-agent).

Everything is **prefix-driven**, a single `resource_prefix` names every resource, so one deployment
never collides with another (`opsybots` is the default; pick your own). Inference runs on **Amazon
Bedrock** rather than the direct Anthropic API, keeping data inside the AWS account boundary; the
agents are strictly read-only against the scanned account. A free-text `ORG_CONTEXT` describes your
deployment to the model and shapes its compliance-severity reasoning (e.g. a HIPAA-regulated org sets
it accordingly); the default is compliance-neutral.

> **License:** This repository, including the agents, the CloudFormation templates and the release
> tooling, is under the [Business Source License 1.1](LICENSE). Production use needs a subscription
> ([opsybots.com/pricing](https://opsybots.com/pricing)); see [LICENSE](LICENSE) for what the license
> grants. Each version becomes available under the Apache License 2.0 two years after it is first
> published, and each release's record states the date.

> **The dashboard is the commercial product.** It is installed into your AWS account by the same
> release as the agents, it is licensed under the subscription terms, and its source is not published.
> This repository holds its CloudFormation template, `cloudformation/opsybots-dashboard.yaml`. The
> dashboard checks in with OpsyBots once a day for licenses and updates; the Privacy Policy describes
> what it sends.

---

## Objectives

- **Catch waste and risk early, cheaply, and on a schedule**, without standing up heavyweight
  infrastructure. Each agent is a short-lived Lambda that finishes in seconds-to-minutes.
- **Deterministic-first, LLM-second.** Boring boto3 scanners do the measuring; the model only
  classifies, prioritizes, and narrates. Counts and dollar figures are computed in Python and are
  never trusted to the LLM.
- **One uniform output contract** (the v1.0 schema) so every agent's findings flow into the same
  S3 bucket, and the optional Slack format, with zero per-agent special-casing.
- **Auditable and reversible.** Findings are immutable records in S3; suppressions are an explicit,
  versioned config file; deploys are pinned container images rolled back with a one-line tfvar change.

## The fleet

Nine agents, grouped by the AWS Well-Architected pillar they report against. Each runs on its
own EventBridge schedule, set in Terraform. The **Runs** column is each stack's default
`schedule_expression`; change it per agent to suit your account.

### Cost

| Agent | What it finds | Execution | Runs |
|---|---|---|---|
| **Cost Watchdog** (`cost-watchdog`) | Idle, oversized and unattached resources, untagged spend, log-retention waste, with a `$/mo` rubric | per-region | weekly (Mon) |
| **Commitment Scanner** (`commitment-scanner`) | Savings Plans and Reserved Instance coverage and expiry gaps | account-global | weekly (Mon) |

### Security

| Agent | What it finds | Execution | Runs |
|---|---|---|---|
| **IAM Auditor** (`iam-auditor`) | Stale credentials, over-broad trust and privilege, root hygiene | account-global | weekly (Mon) |
| **Guardrail Auditor** (`security-scanner`) | Detection coverage, exposure, encryption, TLS and rotation posture | per-region | daily |
| **Threat Digest** (`threat-scanner`) | Active threat signal from GuardDuty and friends, summarised | per-region | weekly (Mon) |

### Reliability and performance

| Agent | What it finds | Execution | Runs |
|---|---|---|---|
| **Reliability Scanner** (`reliability-scanner`) | Single points of failure, backup and multi-AZ gaps | per-region | weekly (Mon) |
| **Performance Scanner** (`performance-scanner`) | Undersized and misconfigured resources against measured utilisation | per-region | weekly (Mon) |

### Operations

| Agent | What it finds | Execution | Runs |
|---|---|---|---|
| **Drift Watcher** (`drift-watcher`) | Resources that appeared or disappeared since the last snapshot. No LLM, pure existence diff | per-region | daily |
| **Sunset Scanner** (`sunset-scanner`) | Deprecated runtimes, end-of-life engines, expiring certificates, forced maintenance | per-region | weekly (Mon) |

Agents scan the account across the regions you configure (`scanned_regions`). Every agent except
Drift Watcher sends its candidate findings through Bedrock for classification and narration;
Drift Watcher is deterministic end to end.

---

## Architecture

```mermaid
flowchart TD
    EB["EventBridge schedules<br/>(per region, or one account-global<br/>rule for iam-auditor / commitment-scanner)"] -->|"{region} or {}"| LH
    KMSEV["KMS key-deletion event<br/>(CloudTrail → EventBridge)"] -->|alert| LH

    subgraph LAMBDA["Agent Lambda, container image from ECR"]
        LH["lambda_handler"] --> SCAN["Deterministic scanners<br/>(read-only boto3)"]
        SCAN -->|candidate findings| LLM["Strands Agent on Bedrock<br/>Claude Sonnet 4.6, classify · drop · narrate"]
        LLM --> SUP["Apply suppressions<br/>(_config/&lt;agent&gt;/suppressions.json)"]
    end

    SUP --> S3[("S3: &lt;prefix&gt;-agent-findings<br/>KMS-encrypted · hive-partitioned")]
    SUP --> SLACK["Slack (optional, per-agent channel)"]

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
5. **Persist + (optionally) notify** (`lambda_handler.py`): write the run to S3 (KMS,
   hive-partitioned), the system of record. If a Slack webhook is configured (`SLACK_SECRET_ARN`),
   also post a digest to the agent's channel; with it unset, findings are read straight from S3.

iam-auditor and commitment-scanner run account-global (one run, no `region` in the trigger
payload); drift-watcher skips the LLM step entirely, since its scanner is a deterministic
existence diff; otherwise the shape is identical across agents.

### What's shared vs. per-agent

`shared/opsybots_agents/` is the plumbing: `schema`, `severity` helpers, `s3_writer`, `slack`
(with per-agent `SlackConfig`), `suppressions` + a `suppress_cli` factory, `config` (org-context),
`session` (cross-account), and an evidence-spillover writer. **Change behavior there, not per-agent.**
Each agent owns only its `scanners.py`, its system prompt + severity rubric, and thin
`slack.py`/`suppress.py` wrappers.

Three of the nine agents, for illustration; the same shape holds across the rest of the fleet:

| | cost-watchdog | iam-auditor | security-scanner |
|---|---|---|---|
| Severity rubric | `$/mo` bands | risk-based | posture + compliance bump |
| Compliance-bump cap | `high` | `critical` | `critical` |
| Runner entrypoint | `run_region` | `run_account` | `run_region` |
| Slack dollar impact | yes | no | no |

### Output schema (the v1.0 contract)

[`shared/opsybots_agents/src/opsybots_agents/schema.py`](shared/opsybots_agents/src/opsybots_agents/schema.py)
defines `AgentRun → { scope, summary, metrics, findings[] }`. Findings are **immutable** (no
resolved/ack status, that lives in suppressions), and `summary` is pre-computed so a list view
never iterates findings. S3 layout:

```
s3://<prefix>-agent-findings/
  agent_id=<agent>/account_id=<acct>/year=YYYY/month=MM/day=DD/run_id=<ulid>.json   # hive-partitioned
  _config/<agent>/suppressions.json                                                # the one writable file per agent
```

The OpsyBots dashboard keeps a hand-written **Zod mirror** of this schema, so the two evolve together.

### AWS infrastructure

- **Compute:** Lambda (container images from ECR). Fargate is the escape hatch for any future agent
  that needs >15 min.
- **Trigger:** EventBridge schedules (one rule per agent per region; iam-auditor and
  commitment-scanner instead run a single account-global rule). A KMS `ScheduleKeyDeletion`
  event also routes into the cost-watchdog Lambda, which fans out a Slack alert.
- **Storage:** one shared `<prefix>-agent-findings` S3 bucket, KMS CMK `alias/<prefix>-agent-findings`.
- **Interface:** findings are read from S3, via the OpsyBots dashboard, a direct S3 read, or the
  suppression CLI below.
- **Notifications (optional):** per-agent Slack webhooks in Secrets Manager (`<prefix>/slack/<agent>`),
  each scoped so an agent can read only its own. Leave `SLACK_SECRET_ARN` unset to read findings from S3 only.
- **IaC:** Terraform with S3 remote state + DynamoDB locking.

---

## Repository layout

```
agents/<name>/             # one uv-managed Python project per agent (nine: cost-watchdog, iam-auditor,
                            # security-scanner, drift-watcher, reliability-scanner, performance-scanner,
                            # commitment-scanner, sunset-scanner, threat-scanner)
  src/<name>/              # runner.py · lambda_handler.py always; scanners.py or a scanners/ package
                            # (drift-watcher has neither: diff.py/inventory.py/snapshot.py instead, no
                            # LLM step); agent.py for the eight LLM agents; slack.py for two
                            # (cost-watchdog, commitment-scanner); suppress.py for eight of nine
                            # (commitment-scanner has none yet, see "Managing suppressions" below)
  tests/                   # pytest
  Dockerfile               # Lambda python:3.12 base, BUILD CONTEXT = repo root
shared/opsybots_agents/   # shared lib (schema, severity, s3_writer, slack, suppressions, suppress_cli, config, session, evidence_writer)
terraform/
  bootstrap/               # local state, state bucket + lock table only (apply once, never touch)
  shared/                  # S3 bucket, KMS CMK, cost-watchdog ECR repo, Slack secrets
  <agent>/                 # IAM role, ECR repo, Lambda, EventBridge schedule(s)
```

There is **no top-level task runner**, but there is a top-level `uv` workspace: a root `pyproject.toml`
plus a committed `uv.lock` resolve the agents and the shared lib together, rather than each independently.
Per-agent tests, linting and deploys stay independent, and each Terraform stack is applied on its own.
Changing a dependency means editing the agent's `pyproject.toml` floor and running `make lock`, which
regenerates `uv.lock` and every `agents/<id>/requirements.lock.txt`.

### What's intentionally not tracked

See [`.gitignore`](.gitignore):

| Excluded | Why |
|---|---|
| `terraform/**/*.tfstate*`, `*.tfplan`, `**/.terraform/` | State lives in the S3 backend, not in git. |
| `terraform/**/*.tfvars`, `terraform/backend.hcl`, `secrets/`, `.env*` | Per-deployment config and secret material, copy from the committed `*.example` files. |
| `.venv/`, `node_modules/`, `.next/`, `__pycache__/`, `out/` | Build artifacts, dependencies, and local scan output. |

The Terraform provider lockfiles (`.terraform.lock.hcl`) **are** committed on purpose, they pin
provider versions. After cloning, `terraform init -backend-config=…` pulls live state from S3.

---

## Prerequisites

- **Python 3.12** and [**uv**](https://docs.astral.sh/uv/)
- **Docker** (for building Lambda images; builds target `linux/amd64`)
- **Terraform ≥ 1.6**
- **AWS credentials** for the target account (the deploying principal should be able to assume each
  agent role, so local runs exercise the exact Lambda policy)
- **Bedrock access** to Claude Sonnet 4.6 (and Claude Haiku 4.5 if you run `MODEL_TIER=economy`)
  in the geography your deploy region belongs to. Agents invoke `<geo>.anthropic.claude-sonnet-4-6`,
  where `<geo>` is `us`, `eu`, `au` or `jp` per `REGION_TO_GEO` in
  `shared/opsybots_agents/src/opsybots_agents/inference.py`, so an `eu-west-1` deploy needs the `eu.`
  profile and never the `us.` one. Bedrock enables its serverless models by default, but Anthropic
  models need a one-time setup in each AWS account: Anthropic's use-case form (Bedrock console
  Model catalog, or the `PutUseCaseForModelAccess` API), then one prompt from an administrator,
  which completes the account's AWS Marketplace subscription for the model. See
  [DEPLOY.md](DEPLOY.md) for the detail

---

## Setup & local development

Each agent is its own project. Work from inside `agents/<name>/`:

```bash
cd agents/cost-watchdog
uv venv && uv pip install -e ".[dev]"   # editable; pulls shared opsybots_agents via [tool.uv.sources]
```

### Run a scan locally

Local runs hit **live AWS** (read-only) and, by default, **call Bedrock**. Output is written to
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

### Tests & lint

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

(The same CLI exists for eight of the nine agents: `python -m iam_auditor.suppress …`,
`python -m security_scanner.suppress …`. The exception is commitment-scanner: its runner applies
suppressions from `_config/commitment-scanner/suppressions.json` same as every other agent, but it
ships no `suppress.py`, so there is no CLI yet to author them for it.)

---

## Build & deploy

Images **build with the repo root as the Docker context** (the Dockerfile COPYs both `shared/` and
the agent source into `LAMBDA_TASK_ROOT`), resource names derive from `var.resource_prefix`, and the
common steps are wrapped by the [`Makefile`](Makefile). Full walk-through: **[DEPLOY.md](DEPLOY.md)**.

```bash
make image  AGENT=cost-watchdog PREFIX=<prefix> IMAGE_TAG=<version>   # docker build (repo-root context, linux/amd64) + ECR push
make deploy AGENT=cost-watchdog IMAGE_TAG=<version>                   # terraform apply (reads terraform.tfvars)
```

Always pin `IMAGE_TAG` to an explicit version for prod. **Rollback is then just re-deploying the
previous tag.**

### Terraform state & apply order

State lives in an S3 backend with DynamoDB locking. The bucket + lock table are named
`<prefix>-terraform-state` / `<prefix>-terraform-locks`; the deployable stacks find them via a
gitignored partial-backend file (`terraform/backend.hcl`), so `terraform init` needs
`-backend-config=../backend.hcl`. See [DEPLOY.md](DEPLOY.md).

Apply order, **one-time bring-up:**

1. `terraform/bootstrap/`: creates the state bucket + lock table (local state; apply once, never touch again).
2. `terraform/shared/`: S3 findings bucket, KMS CMK, cost-watchdog ECR repo, Slack secrets.
3. `terraform/<agent>/`: IAM role, ECR repo (every agent owns its own except cost-watchdog, which
   uses the one in `shared`), Lambda, EventBridge schedules.

The `shared` stack's outputs (`findings_kms_key_arn`, `ecr_repository_url`,
`slack_webhook_secret_arn_<agent>`) go into each agent stack's `terraform.tfvars`.

```bash
terraform -chdir=terraform/<agent> plan    # routine: should show "No changes" if HEAD matches deploy
```

### Slack is optional

Leave `SLACK_SECRET_ARN` unset (the Terraform var blank) to read findings from S3 only, the agents skip
Slack entirely. To wire it up: create a channel + incoming webhook, add a `slack_webhook_url_<agent>`
variable + secret + output to `terraform/shared/main.tf`, `apply` with a temporary tfvars file, pass
the resulting secret ARN into the agent stack, then delete the tfvars file. Existing secret versions
carry `lifecycle.ignore_changes = [secret_string]`, so rotate a URL with
`aws secretsmanager put-secret-value` rather than a plain apply.

---

## Conventions & gotchas

These have bitten before:

- **The LLM never emits counts or dollar totals.** It hallucinates them. Structured output is
  qualitative only; all counts/`$/mo` are computed in Python. Keep the system prompts enforcing this.
- **Build images for `linux/amd64`.** The Lambdas run x86_64; an arm64 image (e.g. built on Apple
  Silicon without `--platform`) fails at startup with `Runtime.InvalidEntrypoint`. The Makefile pins it.
- **Bedrock IAM needs the inference-profile ARN *and* the underlying foundation-model ARNs**, in
  every region the deploy region's geography fans out to (`GEO_DESTINATIONS` in
  `opsybots_agents/inference.py`), a `us.*` profile fans out to three US regions, an `eu.*` one to
  six EU regions.
- **Local dev runs through the Lambda role** (each role's trust policy allows the configured dev
  principal to assume it), so any over-permission surfaces as `AccessDenied` before deploy.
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
`lambda_handler` that builds its `SlackConfig`; a repo-root-context `Dockerfile`; and a
`terraform/<name>/` stack (read-only IAM + write to `agent_id=<name>/*`, its own ECR repo, Lambda,
schedule). Provision a Slack webhook secret in `terraform/shared/` if you want notifications. **Do a
Cost-Explorer / discovery pass against the target account first**: a spec's service list is reliably
incomplete.

## Cost

Cost scales with how many agents and regions you enable, not a fixed number. Secrets Manager runs
about $0.40/month per Slack webhook you wire up (one per agent, all optional, up to nine); Bedrock
token spend is the larger driver and grows with the number of agents and regions scheduled. Lambda
compute and S3 storage stay in the pennies regardless of fleet size.

## Further reading

- [`DEPLOY.md`](DEPLOY.md): full deployment walk-through
- [`CLAUDE.md`](CLAUDE.md): guidance for working in this repo with Claude Code
- [`LICENSE`](LICENSE): Business Source License 1.1, and [`NOTICE`](NOTICE)
