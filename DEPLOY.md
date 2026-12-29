# Deploying OpsyBots

How to run the agent fleet in your own AWS account. The agents are deployed by one CloudFormation
template, [`cloudformation/opsybots-onboarding.yaml`](cloudformation/opsybots-onboarding.yaml): one
stack per AWS account you scan. The stack runs each agent you choose as a signed zip Lambda on its
own EventBridge schedule. It also creates the account's encrypted findings bucket and the two roles
your OpsyBots dashboard assumes: one reads findings and saves suppressions, the other runs the
agents on demand and changes their schedules. Its `ResourcePrefix` names every resource it
creates, so one deployment never collides with another.
[`cloudformation/README.md`](cloudformation/README.md) covers both templates in more detail,
teardown included.

## Prerequisites

- **AWS credentials** for the account you scan that can create the stack, including its named IAM
  roles (`CAPABILITY_NAMED_IAM`)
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

## 1. Launch the stack

**Your dashboard normally launches it for you.** In the dashboard's own account, the dashboard
stack creates it as its nested stack `AgentsStack`, unless that stack's `ScanThisAccount` parameter
is `no`. In every other account you scan, the dashboard's **Connect account** wizard opens a launch
link with the connection parameters filled in. Launch one stack in each account.

**Launch it in one of the six home regions** above. The template's `SupportedLaunchRegion` rule
refuses any other region. One stack covers the account: the per-region agents scan every region in
`Regions` from their one function in the launch region.

To launch it by hand, use the copy each release publishes. The template is larger than
CloudFormation accepts inline, and the copy in this repository holds placeholder signing profiles,
which the release replaces with the OpsyBots release profile of each region:

```bash
aws cloudformation create-stack \
  --stack-name opsybots-onboarding \
  --region <region> \
  --capabilities CAPABILITY_NAMED_IAM \
  --template-url https://opsybots-artifacts-<region>.s3.<region>.amazonaws.com/cloudformation/<version>/opsybots-onboarding.yaml \
  --parameters \
    ParameterKey=DashboardPrincipalArn,ParameterValue=<your dashboard's role ARN> \
    ParameterKey=ExternalId,ParameterValue=<the value your dashboard gives you> \
    ParameterKey=ResourcePrefix,ParameterValue=opsybots-<account id> \
    'ParameterKey=Regions,ParameterValue="us-east-1,us-west-2"'
```

`<region>` is the launch region and `<version>` is the release, written as its tag with the leading
`v`.

### The parameters

| Parameter | Default | What it sets |
|---|---|---|
| `DashboardPrincipalArn` | none | Your dashboard's IAM role. The stack's reader and manager roles trust only this principal |
| `ExternalId` | none | The value your dashboard sends when it assumes those roles, at least 8 characters. Keep the value the dashboard gives you |
| `ResourcePrefix` | `opsybots` | Names every resource; the findings bucket is `<prefix>-agent-findings`. S3 bucket names are global, so pick a prefix of your own: the wizard uses `opsybots-<account id>` |
| `Regions` | `us-east-1` | The comma-separated regions the per-region agents scan |
| `DeployCostWatchdog`, `DeployIamAuditor`, `DeploySecurityScanner`, `DeployDriftWatcher`, `DeployReliabilityScanner`, `DeployThreatScanner`, `DeployPerformanceScanner`, `DeployCommitmentScanner`, `DeploySunsetScanner`, `DeployQuantumScanner` | `yes` | Whether to deploy that agent. You can also pause one from the dashboard later |
| `OrgContext` | `an organization running on AWS` | The compliance context woven into each agent's model prompt, which shapes how the model grades compliance-sensitive findings (a HIPAA-regulated organization says so here) |
| `ArtifactVersion` | the template's own release | The release whose zips the stack loads. With the default `ArtifactBucket`: a published version, v2.0.0 or later |
| `ArtifactBucket` | empty | Empty loads the zips from the OpsyBots artifact bucket in the launch region; see section 2 |
| `AdditionalSigningProfileArns` | empty | AWS Signer profile versions the stack trusts beside the OpsyBots release profile; see section 2 |
| `PermissionsBoundaryArn` | empty | An IAM permissions boundary every role in the stack carries. Leave it empty unless your account requires one |

Each agent runs on its own schedule: security-scanner and drift-watcher daily at 13:00 UTC, the
other eight weekly on Monday. iam-auditor and commitment-scanner are account-global, so each runs
once whatever `Regions` lists.

## 2. A copy of a release, or a build you re-sign

Every function the stack creates carries its code-signing configuration, which is set to enforce:
Lambda deploys only code a trusted AWS Signer profile signed, and checks the signature each time the
stack deploys code, never when an agent runs. The stack trusts the OpsyBots release profile of its
region, plus every profile version named in `AdditionalSigningProfileArns`. A zip that no trusted
profile signed fails the stack's create or update.

The stack loads its zips from one bucket, at these keys:

- `agents/<ArtifactVersion>/<agent>.zip`, for each agent it deploys
- `functions/<ArtifactVersion>/empty-bucket.zip` and `functions/<ArtifactVersion>/first-run.zip`,
  the stack's two helper functions, which it always creates: one empties the findings bucket when
  the stack is deleted, the other runs each agent once when the stack is created, and an agent an
  update switches on

**A copy of a release.** To deploy without depending on the OpsyBots artifact bucket, copy one
version's objects into a bucket of your own in the launch region and name that bucket in
`ArtifactBucket`. The zips keep the OpsyBots signature, so the stack trusts them as it is.

**A build you re-sign.** Beside each signed zip, a release publishes its unsigned build as
`<name>.unsigned.zip`. To run zips signed with your own AWS Signer profile instead:

1. Sign each unsigned zip with your profile.
2. Put the signed zips in a bucket of your own in the launch region, at the keys above.
3. Create or update the stack with `ArtifactBucket` naming that bucket, `ArtifactVersion` naming the
   version folder the zips sit under, and your profile's version ARN in
   `AdditionalSigningProfileArns` (up to 19, comma-separated).

## 3. Check the first run

- **The first run starts by itself.** Creating the stack runs each agent it deploys once, and so
  does an update that switches an agent on, for that agent, so the first findings arrive within
  minutes rather than at the first scheduled run. Any other update, a move to a new release
  included, starts no run. It is best effort: a kickoff that fails is logged and never fails the
  stack.
- **Run an agent by hand:**
  `aws lambda invoke --function-name <prefix>-cost-watchdog --cli-read-timeout 600 /dev/stdout`.
  Keep the read timeout: a run over 60 seconds outlasts the CLI's default, and the CLI's retry is a
  second, duplicate run.
- **Read its log** in `/aws/lambda/<prefix>-<agent>`.
- **Read the findings** in your OpsyBots dashboard, or straight from S3 under
  `s3://<prefix>-agent-findings/agent_id=<agent>/`. An agent's suppression CLI
  (`python -m cost_watchdog.suppress list --bucket <prefix>-agent-findings`, from a checkout set up
  as the README describes) lists that agent's suppressions, not its findings.
- **A run written without model review** carries `[LLM_FALLBACK: ...]`: see the Anthropic setup in
  Prerequisites.

## Notes

- **More accounts.** Launch one stack in each account you scan, from the dashboard's Connect
  account wizard. The one-time Anthropic setup in **Prerequisites** (the use-case form and an
  administrator's first prompt) applies to every account you scan, not just the first one.
- **Updates.** A stack moves to a newer release only through a stack update to that release's
  template; your dashboard's Settings, Updates page lists the steps. Downgrades are not supported.
- **The findings key deletion alert.** The stack emails a scheduled deletion of its findings key
  through an SNS topic, its `FindingsKeyAlertTopicArn` output. Subscribe an address to the topic
  (in the dashboard's own account, the dashboard stack subscribes its `AlarmEmail`, when one is set).
  The alert needs a CloudTrail trail in the account that records management events.
- **Uninstalling deletes your scan history.** Deleting the stack deletes the findings bucket with
  everything else and schedules its key for deletion; copy the findings out first if you want to
  keep them. See "Teardown of the agents stack" in
  [`cloudformation/README.md`](cloudformation/README.md).
- **Notifications.** The agents send none of their own. Your dashboard is where findings are
  reviewed, and it delivers its weekly report by email or Slack.
