# OpsyBots

Ten scheduled AI agents that check your AWS accounts and tell you what to fix: money you could save, security
gaps, missing backups, and software that is going out of support. A dashboard shows what they found and sends a
short weekly brief by email and Slack.

It all runs in your own AWS account. The agents never change a resource they scan.

![The dashboard's overview page, showing the weekly brief and five areas: security, operations, cost, availability and performance](docs/images/dashboard.png)

*The dashboard, with made-up findings.*

> **License:** Everything in this repository is under the [Apache License 2.0](LICENSE). You can use, change and
> share it, in production too. The license does not cover the OpsyBots name or logos (see
> [`NOTICE`](NOTICE)).

**On this page:** [What it finds](#what-it-finds) · [What it costs](#what-it-costs) · [Install](#install) ·
[What it can and can't do in your account](#what-it-can-and-cant-do-in-your-account) ·
[Run the dashboard on your own computer](#run-the-dashboard-on-your-own-computer) · [Contributing](#contributing)

## What it finds

| Agent | What it looks for | Runs |
|---|---|---|
| **Cost Watchdog** (`cost-watchdog`) | Idle, oversized and unattached resources, untagged spending, logs kept forever | weekly |
| **Commitment Scanner** (`commitment-scanner`) | Gaps in Savings Plans and Reserved Instances, and ones about to expire | weekly |
| **IAM Auditor** (`iam-auditor`) | Old credentials, access that is too broad, root account hygiene | weekly |
| **Guardrail Auditor** (`security-scanner`) | Public exposure, missing encryption, key rotation, logging and detection that is switched off | daily |
| **Threat Digest** (`threat-scanner`) | What GuardDuty, Security Hub and Inspector are already reporting, summed up | weekly |
| **Quantum Readiness** (`quantum-scanner`) | Where AWS offers post-quantum encryption and you are not using it yet | weekly |
| **Reliability Scanner** (`reliability-scanner`) | Single points of failure, missing backups, databases in one zone | weekly |
| **Performance Scanner** (`performance-scanner`) | Resources that are too small or badly set up for the load they carry | weekly |
| **Sunset Scanner** (`sunset-scanner`) | Old runtimes and database engines, expiring certificates, maintenance AWS will force | weekly |
| **Drift Watcher** (`drift-watcher`) | Resources that appeared or disappeared since the last scan | daily |

Ordinary code does the checking and the counting. For nine of the agents, Claude on Amazon Bedrock then reviews what
was found: it sets the severity, drops false alarms and writes the advice. Drift Watcher uses no AI. Only Cost
Watchdog and Commitment Scanner give dollar figures, and those are estimates.

## What it costs

You run it yourself, so the only bill is from AWS:

| | About |
|---|---|
| The agents, for each AWS account they scan | $10 a month, most of it Amazon Bedrock |
| The dashboard, once | $2 a month |
| Optional: a firewall (AWS WAF) for the dashboard | $6 a month |

These are estimates from one busy account in November 2026, with nine agents scanning three regions. A smaller
account should cost less. [The cost page](https://opsybots.com/docs/cost/) has the full table.

## Install

You need an AWS account and permission to create stacks and IAM roles in it.

1. **Turn on Claude in Amazon Bedrock.** This is a one-time step in each AWS account you scan: fill in Anthropic's
   short form, then send the model one message. [DEPLOY.md](DEPLOY.md#prerequisites) has the details.
2. **Launch the dashboard's stack.** The [install guide](https://opsybots.com/docs/install/) has a button for each
   region that opens CloudFormation with the newest release filled in. Enter a name for your organization and your
   email address. It takes about 10 minutes. Unless you choose otherwise, it also sets up four of the agents to
   scan the account it is in.
3. **Sign in.** AWS emails you a temporary password.
4. **Connect more accounts** from the dashboard's AWS Connections page, if you have them.

It can be installed in `us-east-1`, `us-west-2`, `eu-west-1`, `eu-central-1`, `ap-southeast-2` and
`ap-northeast-1`. From there the agents can scan your other regions.

Every release is signed, and you can [rebuild one from this source](tools/release/README.md) and compare. Only the
newest release gets fixes, so keep up to date. Once a day the dashboard downloads the public list of OpsyBots
releases, to say when there is an update. The request carries nothing about you, and you can turn it off.

## What it can and can't do in your account

**It can't:**

- change, stop or delete anything it scans. It tells you what to do, and you do it.
- read what you store: the contents of your files in S3, your databases, your application logs, or the values in
  Secrets Manager and Parameter Store.
- let us in. We, the people who make OpsyBots, have no access to your account, and it sends us none of your data.

**It can:**

- read how your account is set up. [The agents' template](cloudformation/opsybots-onboarding.yaml) holds every
  permission.
- see a password that is written into a setting. AWS includes environment variables (Lambda, Amplify, ECS), startup
  scripts (EC2) and stack parameters (CloudFormation) in what these permissions can list. Keep secrets in Secrets
  Manager or Parameter Store instead.
- save findings and reports in a storage bucket its own stack creates. The dashboard keeps its accounts, people and
  settings in its own database.
- start a scan, or change or pause its own scan schedule, when you ask it to in the dashboard.
- use Claude on Amazon Bedrock, billed to you. Requests stay in your part of the world: the US, the EU, Japan or
  Australia.

**Your findings leave your own AWS accounts only if you set that up:** a sender address for the weekly brief's emails, a
Slack channel, or your own AI agent connected to the dashboard. All three are off until you do. The dashboard reads
every connected account's findings from the one account it is installed in.

**Deleting an agents stack deletes that account's findings.** Copy the bucket first if you want to keep them.

[The security page](https://opsybots.com/security/) goes through every role. To report a security problem, see
[SECURITY.md](SECURITY.md).

## Run the dashboard on your own computer

The dashboard's tests need no AWS account. With [Node.js](https://nodejs.org) 24 or later and
[pnpm](https://pnpm.io):

```bash
cd tools/dashboard
pnpm install
pnpm test
```

**To open the dashboard and sign in, you do need an AWS account.** Sign-in uses Amazon Cognito, and there is no way
to skip it on your own computer. [The dashboard's README](tools/dashboard/README.md) has every step, and
[the developer guide](docs/development.md) covers the agents.

## Contributing

Bug reports, ideas and pull requests are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) explains how changes get in.

## More

- [`docs/development.md`](docs/development.md): how the agents work, and how to run and change them
- [`tools/dashboard/README.md`](tools/dashboard/README.md): how the dashboard works, and how to run it
- [`DEPLOY.md`](DEPLOY.md): deploying the agents, including your own build of them
- [`cloudformation/README.md`](cloudformation/README.md): both templates in detail, and how to uninstall
- [`docs/releases`](docs/releases/README.md): what changed in each release
- [`LICENSE`](LICENSE): Apache License 2.0, and [`NOTICE`](NOTICE)
