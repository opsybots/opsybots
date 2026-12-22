# Opsybots CloudFormation templates

Two templates, each released with every Opsybots version: one copy per home region (the dashboard
template's from v1.0.0). Every copy's `RegionToSigningProfile` mapping carries the Opsybots release
signing profile of every home region, and a stack uses the entry for the region it is launched in.

| Template | Launch it | It creates |
|---|---|---|
| `opsybots-dashboard.yaml` | once, in the account and home region you choose for the dashboard | the dashboard: its web function behind an API Gateway REST API, its jobs function on a ten-minute schedule, an Aurora DSQL database, a Cognito user pool, the install function that migrates and checks each version, and optionally a custom domain, a WAF web ACL and alarms. Unless Scan this account is no, it also creates this account's agents, as a nested stack of its own (below) |
| `opsybots-onboarding.yaml` | from the dashboard's Connect account wizard, in each other account to scan (the dashboard's own account gets its agents from the dashboard template) | the agents, their findings bucket and key, an email alert if anyone schedules that key for deletion, and the read-only and run-control roles the dashboard assumes |

The dashboard is the commercial product, and its source is not published: the public repository
holds its install template, `opsybots-dashboard.yaml`, and none of its code. From v1.0.0 each release
publishes the dashboard's built zips under `dashboard/<version>/` (`web.zip` and `jobs.zip`, each
signed, with its unsigned build and SBOM beside it, and `web-assets.zip`) and a copy of
`opsybots-dashboard.yaml` under `cloudformation/<version>/`, to the artifact bucket of every home
region. The install guide's launch links open that copy.

`functions/` holds the onboarding template's two custom-resource functions, built into signed zips
by the release.

Every function in both templates deploys only code that a trusted AWS Signer profile signed: the
Opsybots release profile for its region, plus any profile version you add in
`AdditionalSigningProfileArns`. Lambda checks the signature each time the stack deploys code.

The install guide, at https://opsybots.com/docs/install/, covers launching, every parameter,
connecting accounts, upgrading, mirroring the artifacts to your own bucket, and uninstalling.

## Scan this account (the dashboard template's agents)

The dashboard template has a **Scan this account** parameter group, so a single-account install is
one stack: launch it, choose the agents and regions on its form, and the account is connected and
scanning when the stack completes. One update of the dashboard stack then updates the dashboard and
this account's agents together.

| Parameter | Default | Meaning |
|---|---|---|
| `ScanThisAccount` | `yes` | `yes` creates this account's agents in this stack, as the nested stack `AgentsStack`. `no` leaves the account to the Connect account wizard, or to an agents stack of your own |
| `ScanRegions` | empty | the regions the agents scan (the agents template's `Regions`); empty is the stack's own region |
| `Deploy<Agent>`, `OrgContext` | the agents template's own | passed straight through |
| `AgentsResourcePrefix` | empty | Advanced. Empty names the agents `opsybots-<account id>`, as the wizard does; only set it to avoid a taken bucket name or to adopt a stack you already have |
| `AgentsExternalId` | empty | Advanced. Empty derives one from the stack's id; only for adopting a stack you already have |
| `AgentsTemplateUrl`, `AgentsArtifactVersion` | empty | Advanced, for testing a release candidate only. A value here pins the agents to it on every later update |

- **The nested stack is kept when the dashboard stack is deleted, or when `ScanThisAccount` is set to
  `no`**, so your agents and their findings stay. Delete that agents stack yourself, as in "Teardown of
  the agents stack" below, when you want it gone.
  A first install that fails deletes it, so the retry is not refused for a taken bucket name.
- **Change this account's agents through the dashboard stack's parameters**, not by updating the
  nested stack, which CloudFormation expects to be changed only through its parent.
- **Set `ScanThisAccount` to `no`** when this account already has Opsybots agents (connected from the
  wizard or launched by hand), and when you run only the agents without the dashboard. A console
  update gives a parameter added by a new release its default, `yes`, so an install whose account is
  already connected must set `no` on that update. Before it changes anything, the install refuses a
  `yes` in two cases: on an update, when this account is already connected to this dashboard with
  agents of its own (or a teardown or disconnect of it is in progress on the Accounts page), and when
  the findings bucket name (`<prefix>-agent-findings`) is already taken. Each message says what to do.
  It does not look for other agents: agents in this account that this dashboard has not connected,
  under another prefix, are not caught, so set `no` yourself for those.
- **Mirroring the artifacts to your own bucket (`ArtifactBucket`):** the nested stack loads
  `cloudformation/<version>/opsybots-onboarding.yaml` from that bucket, so copy it there along with
  the dashboard template and the zips.

## Launching `opsybots-onboarding.yaml` (the agents stack)

The stack deploys the agents you select, with one `Deploy<Agent>` yes/no parameter for each agent in
`agents.manifest.json`, as zip Lambdas pulled from
`s3://opsybots-artifacts-<launch-region>/agents/<version>/` on their EventBridge schedules. It also
creates the in-account findings S3 bucket (KMS-encrypted) and its CMK, and a read-only
`<prefix>-dashboard-reader` role the Opsybots dashboard assumes (ExternalId-guarded).

**Launch region must be one of the home regions** in `agents.manifest.json` (`homeRegions`):
that is where the artifact buckets live, and the template's `SupportedLaunchRegion` rule refuses
any other region. Per-region agents scan every region listed in the `Regions` parameter from that
single home-region Lambda.

Launch (the dashboard wizard normally pre-fills these):

    aws cloudformation create-stack \
      --stack-name opsybots-onboarding \
      --region <region> \
      --capabilities CAPABILITY_NAMED_IAM \
      --template-url https://opsybots-artifacts-<region>.s3.<region>.amazonaws.com/cloudformation/<version>/opsybots-onboarding.yaml \
      --parameters \
        ParameterKey=DashboardPrincipalArn,ParameterValue=<dashboard role/user ARN> \
        ParameterKey=ExternalId,ParameterValue=<shared secret> \
        ParameterKey=ResourcePrefix,ParameterValue=opsybots-<account id> \
        'ParameterKey=Regions,ParameterValue="us-east-1,us-west-2"'

`<region>` is the launch region and `<version>` is the release, written as its tag with the leading
`v`. `<account id>` is the 12-digit id of the account being scanned, as the wizard uses: the findings
bucket is named `<prefix>-agent-findings` and S3 bucket names are global, so the template's default
prefix, `opsybots`, can be taken by only one account anywhere. The template is larger than the
51,200 bytes CloudFormation accepts inline, so it is launched from its published copy with
`--template-url`.

`ArtifactVersion` defaults to the template's own release. If you supply a different value, it must be a version from v0.38.0 on that is already published to the `opsybots-artifacts-<region>` buckets (each region's `releases/index.json` lists every version released from v0.36.0 on; earlier versions have no record there). The template reads `functions/<version>/empty-bucket.zip` and `first-run.zip`, which v0.38.0 was the first release to publish, so any earlier version, and any version not published, fails Lambda creation with `NoSuchKey`. Downgrades are unsupported.

## The findings key deletion alert

Scheduling the findings key for deletion makes every finding in the bucket unreadable once its 7-day
waiting period ends, and the agents cannot report it, because they can no longer encrypt. So the
agents stack watches for it: the rule `<prefix>-findings-key-deletion` sends a message naming the key,
who scheduled the deletion, when it happens and how to cancel it, to the SNS topic
`<prefix>-findings-key-alerts` (the stack's `FindingsKeyAlertTopicArn` output).

- **Subscribe an address to the topic**, in the SNS console or with
  `aws sns subscribe --region <launch-region> --topic-arn <FindingsKeyAlertTopicArn> --protocol email --notification-endpoint <address>`,
  then confirm from the email AWS sends. The dashboard's own account needs no step: when its stack has
  an `AlarmEmail` and Scan this account is yes, it subscribes that address (another confirmation email).
- **The alert depends on CloudTrail.** EventBridge sees the `ScheduleKeyDeletion` call only while a
  trail in the account records management events.
- **Deleting the stack sends no alert**: CloudFormation removes the rule before it schedules the key's
  deletion.

## Teardown of the agents stack (`opsybots-onboarding.yaml`)

`opsybots-onboarding` is the name the dashboard's wizard gives the stack; a stack launched by hand
under another name is deleted by that name.

`aws cloudformation delete-stack --stack-name opsybots-onboarding --region <launch-region>` deletes everything
the stack created, **your scan history included**: the agents, their roles, schedules and log groups,
the dashboard's reader and manager roles, the **findings bucket and its KMS key**. Before the bucket
goes, the `EmptyFindingsBucket` custom resource deletes every object version in it (findings,
suppressions and reports among them), and the key is scheduled for deletion with the template's
7-day waiting period. To keep your scan history, copy it out of the bucket before you delete the
stack.

The emptying is best-effort: if it fails, the bucket's own delete fails and the stack ends in
`DELETE_FAILED` with the bucket and its key still there; empty the bucket (every object version)
and delete the stack again. The two helper functions (`<prefix>-empty-findings-bucket` and
`<prefix>-first-run-kickoff`) log to `/aws/lambda/<prefix>-empty-findings-bucket/stack` and
`/aws/lambda/<prefix>-first-run-kickoff/stack`, which the stack owns, keeps for 30 days and deletes
with everything else. A stack created before those two groups existed also has
`/aws/lambda/<prefix>-empty-findings-bucket` and `/aws/lambda/<prefix>-first-run-kickoff`, which
Lambda created itself with no retention. Updating the stack does not remove them, and nothing writes
to them afterwards; delete them yourself.

### If a log group comes back after the delete

Deleting a stack on v1.5.0 or earlier can leave a log group behind. Lambda delivers a function's last
logs a little late, and up to that version the functions could create log groups, so a group
CloudFormation had just deleted came back, with no retention and no stack owning it. A new stack with
the same `ResourcePrefix` is then refused before it creates anything, with `NAME_CONFLICT_VALIDATION`
and "Resource of type 'AWS::Logs::LogGroup' ... already exists". After v1.5.0 no function in the stack
can create a log group, so update the stack before you delete it and none comes back.

The two that come back are the helper functions', because deleting the stack is what runs them. Once
the stack is gone (`DELETE_COMPLETE`), delete whichever of them is there, then create the stack again:

    aws logs delete-log-group --region <launch-region> \
      --log-group-name /aws/lambda/<prefix>-first-run-kickoff/stack
    aws logs delete-log-group --region <launch-region> \
      --log-group-name /aws/lambda/<prefix>-empty-findings-bucket/stack

`ResourceNotFoundException` means that one did not come back. If you already tried to create the stack
again, the refused attempt is still listed, in `ROLLBACK_COMPLETE` and holding nothing: delete that
stack too, or its name is taken.

An agent that was running while the stack was deleted could bring back its own group the same way; the
refusal names it, and `/aws/lambda/<prefix>-<agent>` is deleted with the same command. Check that no
other stack uses the prefix first: the same names belong to a stack that is still there.
