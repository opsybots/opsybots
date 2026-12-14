# Deploying Opsybots

How to stand up the agent fleet in your own AWS account. All resource names are
driven by a single `resource_prefix`, so one deployment never collides with
another. Most steps are wrapped by the [`Makefile`](Makefile).

## Prerequisites

- **Python 3.12** + [**uv**](https://docs.astral.sh/uv/), **Docker**, **Terraform ≥ 1.6**
- **AWS credentials** for the target account (the deploying principal also needs
  to be able to assume each agent role for local runs, see the role trust policy)
- **Bedrock access** to Claude Sonnet 4.6, and to Claude Haiku 4.5 if you run
  `MODEL_TIER=economy`. Bedrock enables its serverless models by default in every commercial
  Region, so there is no per-Region grant to make, but Anthropic models need a **one-time setup in
  each AWS account** the agents run in, described below

> The model id is **geo-derived, not US-pinned**: an agent invokes
> `<geo>.anthropic.claude-sonnet-4-6`, where `<geo>` comes from `REGION_TO_GEO` in
> `shared/opsybots_agents/src/opsybots_agents/inference.py` applied to the region the Lambda runs
> in. A request never leaves its geography, and a region with no honest geo profile raises
> `UnsupportedRegionError` rather than falling back to a worldwide one.
>
> **The one-time Anthropic setup, per AWS account.** Since October 2025 AWS enables serverless
> models by default, and the Bedrock console's per-Region "Model access" page is gone. Two steps
> remain, and the roles the agents and the dashboard use can do neither of them:
>
> 1. **Anthropic's use-case form.** Submit it once per AWS account, from the Bedrock console's
>    **Model catalog** (choose an Anthropic model and open it in the playground, or open the
>    Anthropic provider page) or with the `PutUseCaseForModelAccess` API. One submission covers
>    every commercial Region except opt-in Regions, and all six home regions below are standard
>    Regions. In AWS Organizations, submitting it **through the API from the management account**
>    covers every member account; AWS describes that inheritance for the API submission, so do not
>    count on a console submission reaching member accounts.
> 2. **One prompt from an administrator.** The first call to a model in an account also completes
>    that model's AWS Marketplace subscription, which needs `aws-marketplace:Subscribe`,
>    `aws-marketplace:Unsubscribe` and `aws-marketplace:ViewSubscriptions` on the caller. No agent
>    or dashboard role holds them, so in each account an administrator opens Claude Sonnet 4.6 in
>    the playground and sends it one prompt. The subscription can take up to 15 minutes to finish.
>
> Do both in every account you scan, and in the account the dashboard runs in. A form AWS is still
> processing keeps answering `AccessDeniedException` until AWS emails to say it is done. AWS's
> guide is "Request access to models" in the Bedrock user guide.
>
> **SCPs and IAM must allow every Region the geography routes to.** `GEO_DESTINATIONS` in the same
> module is the list: `us` = us-east-1, us-east-2, us-west-2;
> `eu` = eu-central-1, eu-north-1, eu-south-1, eu-south-2, eu-west-1, eu-west-3;
> `au` = ap-southeast-2, ap-southeast-4; `jp` = ap-northeast-1, ap-northeast-3. Bedrock authorizes
> the foundation model in each candidate destination Region, so an SCP that denies Bedrock in any
> of them fails the call even though the Region the agent runs in is allowed. Allow them all, or
> exempt inference profiles with the `bedrock:InferenceProfileArn` condition key (AWS's
> "Geographic cross-Region inference" guide shows the pattern). The agents' own IAM grants already
> name the foundation-model ARNs in every Region for this reason. Some destinations are opt-in
> Regions, and AWS routes to them whether or not the account has enabled them.
>
> **Supported launch regions are the six in `agents.manifest.json` `homeRegions`:** `us-east-1`
> and `us-west-2` (geo `us`), `eu-west-1` and `eu-central-1` (geo `eu`), `ap-southeast-2`
> (geo `au`), `ap-northeast-1` (geo `jp`). The customer stack refuses to launch anywhere else,
> because that is where the artifact buckets live. **`ca-central-1` is deliberately not offered**:
> the only geo profile reachable from Canada is `us.`, which routes to the United States, so it
> cannot carry the residency promise the other six do. Adding it fails `make check-agents`.
>
> The Anthropic setup is per account, not per Region, so launching in a second home region in an
> account that already runs Claude needs no new form or prompt. The verification gate below is
> per Region, though.
>
> **Expect one denial that is NOT your fault.** The first Bedrock call an account makes in a given
> Region trips AWS's account-verification gate, which answers `AccessDeniedException` with
> "Your account is currently being verified". Nothing is misconfigured; it usually clears within
> two hours on its own. Verified live against `eu-central-1` on 2026-08-30. The dashboard and the
> agents both name this case specifically rather than sending you to redo setup you already did,
> so a scan in that window is written without model review and then recovers by itself.
>
> **Missing setup does not fail the deploy, and that is the trap.** The agents run, scan, and
> write findings on schedule; those findings are simply written WITHOUT model review, recorded as
> `[LLM_FALLBACK: AccessDenied]` with the likely causes named in the run error. The weekly brief
> falls back to the dashboard's own Bedrock access in the same Region, so it keeps working only if
> the dashboard's account has done the setup too; if that call is refused as well, the brief is
> written without its narrative. Do the setup before the first scheduled run. The dashboard tells
> you if you did not, on the connect wizard and on the account page, with a recheck beside it.

## 1. Configure

Pick a `resource_prefix` (lowercase, e.g. `opsybots`). It prefixes every
resource name and the ECR namespace. Then, per stack, copy the example tfvars
and fill it in:

```bash
cp terraform/shared/terraform.tfvars.example          terraform/shared/terraform.tfvars
cp terraform/cost-watchdog/terraform.tfvars.example   terraform/cost-watchdog/terraform.tfvars
# ...and one per agent stack you plan to deploy
```

`terraform.tfvars` is gitignored. Set `resource_prefix` the same in every stack.
The agent stacks also need ARNs that the **shared** stack outputs, which you fill
in at step 4.

## 2. State backend (one-time)

The remote-state bucket + lock table are named `<prefix>-terraform-state` /
`<prefix>-terraform-locks`. The deployable stacks find them via a single
partial-backend config file (the only place those names are repeated, since
`backend` blocks can't take variables):

```bash
cp terraform/backend.hcl.example terraform/backend.hcl                                # set bucket + dynamodb_table
cp terraform/bootstrap/terraform.tfvars.example terraform/bootstrap/terraform.tfvars  # set resource_prefix
```

Create the state bucket, its access log bucket and the lock table (the bootstrap stack uses local state itself):

```bash
terraform -chdir=terraform/bootstrap init
terraform -chdir=terraform/bootstrap apply
```

Every other stack then initialises against that backend:

```bash
terraform -chdir=terraform/shared init -backend-config=../backend.hcl
# ...same for every agent stack you deploy
```

> **Already-deployed instance:** re-point each stack once with
> `terraform -chdir=terraform/<stack> init -reconfigure -backend-config=../backend.hcl`.
> Same bucket + key, so it's a reconfigure, not a state migration, and no resources change.

## 3. Shared stack

Creates the findings S3 bucket, the KMS CMK, the cost-watchdog ECR repo, and the
(optional) Slack webhook secrets:

```bash
terraform -chdir=terraform/shared init -backend-config=../backend.hcl
make deploy-shared          # = terraform -chdir=terraform/shared apply
```

## 4. Build images, then deploy agents

Grab the ARNs the agent stacks need and paste them into each agent's
`terraform.tfvars`:

```bash
terraform -chdir=terraform/shared output
```

Build + push each agent image, then apply its stack (pin `IMAGE_TAG` for prod so
rollback is just re-applying the previous tag):

```bash
make image  AGENT=cost-watchdog PREFIX=<prefix> IMAGE_TAG=0.2.2
terraform -chdir=terraform/cost-watchdog init -backend-config=../backend.hcl
make deploy AGENT=cost-watchdog IMAGE_TAG=0.2.2
# ...then the same three steps per agent, for each agent you deploy
```

**Which stack owns the ECR repo matters for ordering.** cost-watchdog is the exception: the
**shared** stack already created its repo, so the sequence above works as written. Every other
agent creates its own repo in its own stack, so there is nothing to push to until that repo
exists. For those, create the repo first, then build, then deploy:

```bash
terraform -chdir=terraform/<agent> init -backend-config=../backend.hcl
make ecr-create AGENT=<agent>
make image      AGENT=<agent> PREFIX=<prefix> IMAGE_TAG=<version>
make deploy     AGENT=<agent> IMAGE_TAG=<version>
```

## 5. Verify

- **One-off run**: `aws lambda invoke --function-name <prefix>-cost-watchdog --cli-read-timeout 600 /dev/stdout`
- **Findings**: read them straight from S3 (`<prefix>-agent-findings`), via the per-agent
  suppression CLI (`python -m cost_watchdog.suppress list --bucket <prefix>-agent-findings`), or
  in the Opsybots dashboard, which you install in your own AWS account (see the README).

## Notes

- **Slack is optional.** Leave `SLACK_SECRET_ARN` unset (the Terraform var blank)
  and the agents skip Slack entirely, writing their findings to S3 only.
- **Org context.** Set the `org_context` Terraform var (`ORG_CONTEXT` env) to
  describe your deployment. It's woven into the agents' LLM prompts and shapes
  their compliance-severity reasoning (e.g. a HIPAA-regulated org). Generic and
  compliance-neutral if unset.
- **Cross-account scanning.** Set `SCAN_ROLE_ARN` (and optionally
  `SCAN_EXTERNAL_ID`) on a Lambda to have it assume a read-only role in a target
  account instead of scanning its own. Wired into every agent, inert by default.
- **Rollback** an agent: `make deploy AGENT=<a> IMAGE_TAG=<previous-version>`.
- **Tests**: `make test`.

