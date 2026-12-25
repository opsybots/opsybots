// SPDX-License-Identifier: Apache-2.0
/**
 * The install function (customer-edition install package spec 4.6): the customer edition's stack runs
 * it as three CloudFormation custom resources. It is the second handler in jobs.zip, beside the jobs
 * function's (scripts/jobs-handlers.json).
 *
 *   ServerActionsKey (Custom::OpsybotsServerActionsKey): the install's Server Actions key, once.
 *   Prepare (Custom::OpsybotsPrepare): the checks, the migrations and the assets, before the web and jobs functions take new code (lib/install/prepare.ts).
 *   Install (Custom::OpsybotsInstall): the smoke check, then ensureInstall, last (lib/install/finish.ts).
 *
 * Prepare and Install act only while this stack is itself being created, updated or deleted
 * (lib/install/caller.ts): anyone allowed to invoke Lambda functions in the account can send this one an
 * event, and Install names an admin.
 *
 * Every request is answered exactly once (lib/install/cfn.ts's serve). Database work runs as DSQL's
 * admin through openAdminDb, the role this function's IAM grants map to: ensureInstall's default
 * connection is the app's own role, which this function cannot use (finding 2).
 */
import { CloudFormationClient, DescribeStacksCommand } from "@aws-sdk/client-cloudformation";
import { S3Client } from "@aws-sdk/client-s3";
import { openAdminDb } from "../lib/tenancy/admin-db";
import type { TenancyDb } from "../lib/tenancy/db";
import { runMigrations } from "../lib/tenancy/migrate-runner";
import { getCognitoAdmin } from "../lib/people/cognito-admin";
import { ensureInstall } from "../lib/install/bootstrap";
import { agentsStackId, bucketTaken, installAccountRow } from "../lib/install/prepare-guard-deps";
import { registerThisAccount } from "../lib/install/register-this-account";
import { kmsCrypto } from "../lib/tenancy/crypto";
import { RELEASE_LINE } from "../lib/updates/release-line";
import { copyAssets, emptyAssets, fsAssetSource, s3AssetStore } from "../lib/install/assets";
import { refuseUnlessOwnStack } from "../lib/install/caller";
import {
  SUCCESS,
  failed,
  isRollingBack,
  putResponse,
  readStack,
  serve,
  sleep,
  type CfnEvent,
  type CfnOutcome,
  type LambdaContext,
  type StackNow,
} from "../lib/install/cfn";
import { runPrepare, type PrepareDeps } from "../lib/install/prepare";
import { runInstall, type InstallStepDeps } from "../lib/install/finish";
import { newServerActionsKey } from "../lib/install/server-actions-key";
import { waitForHealthy } from "../lib/install/smoke";

export const RESOURCE_TYPES = {
  serverActionsKey: "Custom::OpsybotsServerActionsKey",
  prepare: "Custom::OpsybotsPrepare",
  install: "Custom::OpsybotsInstall",
} as const;

/** One constant physical id per resource, so CloudFormation never reads an answer as a replacement. */
export const PHYSICAL_IDS: Record<string, string> = {
  [RESOURCE_TYPES.serverActionsKey]: "opsybots-server-actions-key",
  [RESOURCE_TYPES.prepare]: "opsybots-prepare",
  [RESOURCE_TYPES.install]: "opsybots-install",
};

/**
 * One step per resource type. Prepare and Install take serve's abort signal, which serve aborts when
 * its watchdog answers before the function times out: Lambda can later resume the abandoned work in
 * the same sandbox, and each of those steps checks the signal before its next side effect.
 */
export interface Steps {
  serverActionsKey(event: CfnEvent, signal?: AbortSignal): Promise<CfnOutcome>;
  prepare(event: CfnEvent, signal?: AbortSignal): Promise<CfnOutcome>;
  install(event: CfnEvent, signal?: AbortSignal): Promise<CfnOutcome>;
}

export function dispatch(event: CfnEvent, steps: Steps, signal?: AbortSignal): Promise<CfnOutcome> {
  switch (event.ResourceType) {
    case RESOURCE_TYPES.serverActionsKey:
      return steps.serverActionsKey(event, signal);
    case RESOURCE_TYPES.prepare:
      return steps.prepare(event, signal);
    case RESOURCE_TYPES.install:
      return steps.install(event, signal);
    default:
      // A resource this function does not serve can still be deleted, so a mistyped template rolls back.
      return Promise.resolve(
        event.RequestType === "Delete" ? SUCCESS : failed(`The install function does not serve ${event.ResourceType}.`),
      );
  }
}

/** Create (and an Update a template change forced): a new key, as NoEcho data. Delete: nothing. */
export async function serverActionsKeyStep(event: CfnEvent): Promise<CfnOutcome> {
  if (event.RequestType === "Delete") return SUCCESS;
  return { status: "SUCCESS", data: { Key: await newServerActionsKey() }, noEcho: true };
}

const log = (message: string): void => console.log(message);

/** Opens the admin connection for one piece of work and always closes it. */
async function withAdminDb<T>(work: (db: TenancyDb) => Promise<T>): Promise<T> {
  const admin = openAdminDb(process.env);
  try {
    return await work(admin.db);
  } finally {
    await admin.close().catch((e: unknown) => log(`closing the database connection failed: ${String(e)}`));
  }
}

function liveSteps(event: CfnEvent): Steps {
  const region = process.env.AWS_REGION;
  const cloudformation = new CloudFormationClient({ region });
  const s3 = new S3Client({ region });
  // Read once per request: the status that matters is the one the request was sent under.
  let reading: Promise<StackNow> | undefined;
  const stack = () =>
    (reading ??= readStack(event.StackId, async (stackId) => {
      const found = (await cloudformation.send(new DescribeStacksCommand({ StackName: stackId }))).Stacks?.[0];
      if (!found?.StackStatus) return undefined;
      const parameters = (found.Parameters ?? []).map((p) => [p.ParameterKey ?? "", p.ParameterValue ?? ""] as const);
      return { status: found.StackStatus, parameters: Object.fromEntries(parameters) };
    }));
  const rollingBack = async () => isRollingBack(await stack());

  const prepare: PrepareDeps = {
    releaseLine: RELEASE_LINE,
    isRollingBack: rollingBack,
    migrate: async () => {
      await runMigrations(process.env, log);
    },
    copyAssets: (bucket) => copyAssets(fsAssetSource(), s3AssetStore(s3, bucket)),
    emptyAssets: (bucket) => emptyAssets(s3AssetStore(s3, bucket)),
    agentsStackId: () => agentsStackId(cloudformation, event.StackId),
    installAccountRow: () => withAdminDb((db) => installAccountRow(db, event.StackId)),
    bucketTaken: (name) => bucketTaken(s3, name),
    log,
  };

  const install: InstallStepDeps = {
    isRollingBack: rollingBack,
    waitForHealthy: (url) => waitForHealthy(url, { fetch: (u, init) => fetch(u, init), sleep, now: Date.now }),
    ensureInstall: (input, beforeAdmin) =>
      withAdminDb((db) => ensureInstall({ db, cognito: getCognitoAdmin(), beforeAdmin }, input)),
    thisAccount: (e, parsed) =>
      withAdminDb((db) => registerThisAccount({ db, crypto: kmsCrypto, region: region ?? "", log }, e, parsed)),
    log,
  };

  return {
    serverActionsKey: serverActionsKeyStep,
    prepare: async (e, signal) => (await refuseUnlessOwnStack("prepare", e, stack, log)) ?? runPrepare(e, prepare, signal),
    install: async (e, signal) => (await refuseUnlessOwnStack("install", e, stack, log)) ?? runInstall(e, install, signal),
  };
}

export async function handler(event: CfnEvent, context: LambdaContext): Promise<void> {
  const physicalId = PHYSICAL_IDS[event.ResourceType] ?? event.PhysicalResourceId ?? context.logStreamName;
  await serve(event, context, physicalId, (signal) => dispatch(event, liveSteps(event), signal), {
    put: putResponse(),
    log,
  });
}
