# The OpsyBots dashboard

The web app that shows what the agents found. It is a [Next.js](https://nextjs.org) app that people install in their
own AWS account. It reads findings from the storage bucket in each connected account, lets you hide the ones you have
accepted, starts and schedules scans, and sends the weekly brief.

**To use OpsyBots, follow the [install guide](https://opsybots.com/docs/install/) instead.** This page is for people who
want to change the dashboard.

## Test it, with no AWS account

You need [Node.js](https://nodejs.org) 24 or later and [pnpm](https://pnpm.io) 10.

```bash
cd tools/dashboard
pnpm install
pnpm typecheck
pnpm test
```

The tests start their own small database and never call AWS. A single file runs with `pnpm vitest run <path>`.

## Run it on your own computer

**You need an AWS account for this, because sign-in uses Amazon Cognito.** There is no way to skip it. You also need
Docker (or any Postgres), and the [AWS CLI](https://aws.amazon.com/cli/) signed in to an account you can experiment in.
A user pool for one person costs nothing.

**1. Start a database.** Every command here runs in `tools/dashboard`.

```bash
cd tools/dashboard
pnpm install
docker compose up -d
```

If something else already uses port 5432, start it with `OPSYBOTS_DB_PORT=5433 docker compose up -d` instead, and put
that port in `DATABASE_URL` in step 3.

**2. Create a user pool to sign in with.** Use a region near you in all three commands.

```bash
export AWS_REGION=us-east-1

POOL=$(aws cognito-idp create-user-pool --pool-name opsybots-dev \
  --username-attributes email --auto-verified-attributes email \
  --username-configuration CaseSensitive=false \
  --admin-create-user-config AllowAdminCreateUserOnly=true \
  --policies 'PasswordPolicy={MinimumLength=12,RequireUppercase=true,RequireLowercase=true,RequireNumbers=true,RequireSymbols=false}' \
  --query UserPool.Id --output text)

aws cognito-idp set-user-pool-mfa-config --user-pool-id "$POOL" \
  --software-token-mfa-configuration Enabled=true --mfa-configuration OPTIONAL

aws cognito-idp create-user-pool-client --user-pool-id "$POOL" --client-name opsybots-dev \
  --generate-secret --explicit-auth-flows ALLOW_USER_PASSWORD_AUTH ALLOW_REFRESH_TOKEN_AUTH \
  --prevent-user-existence-errors ENABLED --enable-token-revocation \
  --query 'UserPoolClient.[UserPoolId,ClientId,ClientSecret]' --output text
```

The last command prints three values: the pool's ID, the client's ID and the client's secret.

**3. Write your settings.**

```bash
cp .env.example .env
```

Put the three values in `.env` as `COGNITO_USER_POOL_ID`, `COGNITO_CLIENT_ID` and `COGNITO_CLIENT_SECRET`, and set
`COGNITO_REGION` and `AWS_REGION` to your region. Leave the rest for now. Git ignores this file; never commit it.

**4. Set up the database and your login.**

```bash
pnpm db:migrate
pnpm install:bootstrap --org "Dev" --admin-email you@example.com
```

The second command creates your login, and AWS emails you a temporary password.

**5. Start it.**

```bash
pnpm dev
```

Open http://localhost:3030/app and sign in. It asks you to choose a password.

### Connect an account

The dashboard is empty until you connect an AWS account that runs the agents. That costs money: see
[what it costs](../../README.md#what-it-costs).

1. Create an encryption key, which the dashboard uses to store each connection's secret (about $1 a month), and put
   what this prints in `.env` as `CONTROL_PLANE_KMS_KEY_ARN`:

   ```bash
   aws kms create-key --description "OpsyBots on my computer" --query KeyMetadata.Arn --output text
   ```

2. If you sign in to AWS through IAM Identity Center (SSO), also add `OPSYBOTS_HUB_PRINCIPAL_ARN` to `.env`, set to
   the full ARN of your role as the IAM console shows it. The agents stack will trust that role. With an IAM user or a
   plain role, the dashboard works it out.
3. Start `pnpm dev` again, open **AWS Connections**, and follow the steps.

### Clean up

Delete any agents stack you launched, then:

```bash
aws cognito-idp delete-user-pool --user-pool-id <your pool's ID>
aws kms schedule-key-deletion --key-id <your key's ARN> --pending-window-in-days 7
docker compose down -v
```

## How it is put together

| Folder | What is in it |
|---|---|
| `app/` | The pages and API routes. Everything is served under `/app` |
| `components/` | The React components |
| `lib/aws/` | Every call to a connected account: findings in S3, the agents' functions and schedules |
| `lib/schema/` | The shape of a finding. `findings.ts` is written by hand to match the agents' [`schema.py`](../../shared/opsybots_agents/src/opsybots_agents/schema.py), so change both |
| `lib/tenancy/` | The database: accounts, people and settings. Findings are never stored in it |
| `lib/auth/` | Signing in, and who can see what |
| `lib/onboarding/` | Connecting an account |
| `lib/reports/`, `lib/slack/`, `lib/email/` | The weekly brief and how it is sent |
| `lib/jobs/` | What runs in the background every ten minutes. `pnpm jobs:run` runs it once |
| `lib/mcp/` | The read-only server a person's own AI agent can connect to. Off by default |
| `lib/install/` | What runs when the stack is installed or updated |
| `drizzle/` | The database migrations |
| `opennext/` | What adapts the Next.js build to API Gateway and Lambda |
| `scripts/` | The commands in `package.json`, and the Lambda entry points |

Files named `*.generated.ts` come from `make sync-agents` in the repository's root. Don't edit them by hand.

**In AWS** it runs on Lambda behind API Gateway, with an Aurora DSQL database and a Cognito user pool.
[`cloudformation/opsybots-dashboard.yaml`](../../cloudformation/opsybots-dashboard.yaml) creates all of it. Aurora DSQL
is not quite Postgres: a test refuses database code it can't run, even though that code works on your computer.

## Change the database

Edit `lib/tenancy/schema.ts`, run `pnpm db:generate`, and commit the new file in `drizzle/`. A migration runs before the
new code does, and a failed update puts the old code back. So a migration must never break the version before it: add
first, and remove in a later release.

## Build it as a release does

```bash
export NEXT_DEPLOYMENT_ID=dev
pnpm build:lambda:api-gateway
REQUIRE_OPENNEXT_BUNDLE=1 pnpm vitest run scripts/opennext-bundle.test.ts
```

The build lands in `.open-next/`. [`tools/release`](../release/README.md) has what turns it into a signed release, and
what checks a published release against this source.
