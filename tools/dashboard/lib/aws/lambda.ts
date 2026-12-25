// SPDX-License-Identifier: Apache-2.0
import "server-only";
import {
  GetFunctionCommand,
  InvokeCommand,
  ListFunctionsCommand,
  ResourceNotFoundException,
} from "@aws-sdk/client-lambda";
import { ambientContext, type AccountContext } from "./client";
export { AwsAccessError } from "./errors";
import { AwsAccessError } from "./errors";

export interface LambdaState {
  exists: boolean;
  function_name: string;
  arn?: string;
  role_arn?: string;
  last_modified?: string;
  image_uri?: string;
  image_tag?: string;
  state?: string;
  state_reason?: string;
  memory_mb?: number;
  timeout_s?: number;
  package_type?: string;
  artifact_version?: string;
  regions?: string;
  org_context?: string;
}

/** The role name from an execution-role ARN, or null. Used to verify a declared role BY
 *  REFERENCE: the dashboard holds no iam:* grant, but GetFunction tells us which role the
 *  function actually runs as, which is enough to confirm the expected role exists. */
export function roleNameFromArn(arn: string | undefined): string | null {
  if (!arn) return null;
  const match = /^arn:[^:]*:iam::[^:]*:role\/(.+)$/.exec(arn);
  const rolePath = match?.[1];
  if (!rolePath) return null;
  const name = rolePath.split("/").pop();
  return name ? name : null;
}

/** Every function name in the account starting with the account's OpsyBots prefix. Used to spot
 *  resources present under our prefix that our own template does not declare. */
export async function listPrefixedFunctions(
  ctx: AccountContext = ambientContext(),
): Promise<string[]> {
  const names: string[] = [];
  let marker: string | undefined;
  do {
    const out = await ctx.clients.lambda.send(new ListFunctionsCommand({ Marker: marker }));
    for (const f of out.Functions ?? []) {
      if (f.FunctionName?.startsWith(`${ctx.resourcePrefix}-`)) names.push(f.FunctionName);
    }
    marker = out.NextMarker;
  } while (marker);
  return names.sort();
}

export async function describeAgentLambda(
  agent_id: string,
  ctx: AccountContext = ambientContext(),
): Promise<LambdaState> {
  if (ctx.source) return ctx.source.describeAgentLambda(agent_id);
  const function_name = `${ctx.resourcePrefix}-${agent_id}`;
  try {
    const out = await ctx.clients.lambda.send(
      new GetFunctionCommand({ FunctionName: function_name }),
    );
    const cfg = out.Configuration;
    const code = out.Code;
    const image_uri = code?.ImageUri;
    const image_tag = image_uri?.split(":").pop();
    return {
      exists: true,
      function_name,
      arn: cfg?.FunctionArn,
      role_arn: cfg?.Role,
      last_modified: cfg?.LastModified,
      image_uri,
      image_tag,
      state: cfg?.State,
      state_reason: cfg?.StateReason,
      memory_mb: cfg?.MemorySize,
      timeout_s: cfg?.Timeout,
      package_type: cfg?.PackageType,
      artifact_version: cfg?.Environment?.Variables?.ARTIFACT_VERSION,
      regions: cfg?.Environment?.Variables?.REGIONS,
      org_context: cfg?.Environment?.Variables?.ORG_CONTEXT,
    };
  } catch (err) {
    if (err instanceof ResourceNotFoundException) {
      return { exists: false, function_name };
    }
    const e = err as { name?: string; message?: string };
    if (e.name === "AccessDeniedException") {
      throw new AwsAccessError(
        `lambda:${function_name}`,
        e.name,
        e.message ?? "AccessDenied",
      );
    }
    throw new AwsAccessError(
      `lambda:${function_name}`,
      e.name ?? "UnknownError",
      e.message ?? String(err),
    );
  }
}

/** Fire-and-forget invoke of an agent's Lambda (run-now). Async (`Event`) — returns once accepted,
 *  not once the scan finishes. Requires the WRITE-scoped manager context. */
export async function invokeAgentAsync(
  agent_id: string,
  ctx: AccountContext,
  payload: Record<string, unknown>,
): Promise<void> {
  const function_name = `${ctx.resourcePrefix}-${agent_id}`;
  try {
    await ctx.clients.lambda.send(
      new InvokeCommand({
        FunctionName: function_name,
        InvocationType: "Event",
        Payload: new TextEncoder().encode(JSON.stringify(payload)),
      }),
    );
  } catch (err) {
    const e = err as { name?: string; message?: string };
    throw new AwsAccessError(
      `lambda:${function_name}`,
      e.name ?? "UnknownError",
      e.message ?? String(err),
    );
  }
}
