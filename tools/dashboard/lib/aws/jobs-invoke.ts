// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { InvokeCommand, type LambdaClient } from "@aws-sdk/client-lambda";
import { ambientContext } from "@/lib/aws/client";

/**
 * The jobs Lambda's name, from JOBS_FUNCTION_NAME (set by the dashboard template on the web
 * function). Null when unset, as in local dev: the Regenerate control then does not render and the
 * action refuses. Never set it locally, or a dev server would invoke a deployed jobs function.
 */
export function jobsFunctionName(env: Record<string, string | undefined> = process.env): string | null {
  const v = env.JOBS_FUNCTION_NAME?.trim();
  return v ? v : null;
}

/**
 * Fire and forget. `InvocationType: "Event"` returns once Lambda has queued the event (about
 * 100 ms) and never waits for the brief; a synchronous invoke would hold the request open for the
 * whole generation, which the 60 s API Gateway integration and web function timeouts cut (spec
 * 4.2). The dashboard's
 * own credentials in its own region, via the ambient context: the function lives in the
 * dashboard's own account.
 */
export async function invokeJobsAsync(
  functionName: string,
  payload: Record<string, unknown>,
  client: Pick<LambdaClient, "send"> = ambientContext().clients.lambda,
): Promise<void> {
  await client.send(
    new InvokeCommand({
      FunctionName: functionName,
      InvocationType: "Event",
      Payload: new TextEncoder().encode(JSON.stringify(payload)),
    }),
  );
}
