// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { BedrockRuntimeClient, InvokeModelCommand } from "@aws-sdk/client-bedrock-runtime";
import { BEDROCK_REGION, BEDROCK_REQUEST_TIMEOUT_MS, AWS_CONNECTION_TIMEOUT_MS } from "./client";

const _hubClients = new Map<string, BedrockRuntimeClient>();

/**
 * The region the dashboard's OWN Bedrock calls use when no connected account supplies one (a brief
 * for a tenant with no connected account): the install's own region (AWS_REGION, which Lambda
 * sets), so an install sends nothing to a region it did not choose (install package spec 4.13,
 * decision 17). Local development without AWS_REGION falls back to BEDROCK_REGION.
 */
export function ownBedrockRegion(): string {
  return process.env.AWS_REGION || BEDROCK_REGION;
}

/**
 * The dashboard's OWN Bedrock client, on ambient credentials, IN A GIVEN REGION.
 *
 * Two callers reach it: a context with no connected account, which passes `ownBedrockRegion()`
 * explicitly (the brief narrative does); and the brief's fallback for a connected account whose
 * own credentials Bedrock refused, which passes THAT ACCOUNT'S region so the retry stays inside
 * the customer's geography. A call that passes nothing gets `ownBedrockRegion()` too.
 *
 * That second case is why this takes a region at all. Retrying in the default us-east-1 region
 * would move an EU customer's findings to the United States for as long as their access stayed
 * broken, which is the exact transfer the geo-profile work exists to prevent. Whose credentials
 * pay is a spend question; which geography processes the data is a residency one, and only the
 * first should change when a customer's access breaks.
 *
 * Cached per region, not per call: the client is credential-free and there is one per geography
 * at most, so a Map costs nothing and saves a TLS handshake on every brief.
 */
export function hubBedrockClient(region: string = ownBedrockRegion()): BedrockRuntimeClient {
  let client = _hubClients.get(region);
  if (!client) {
    client = new BedrockRuntimeClient({
      region,
      requestHandler: {
        requestTimeout: BEDROCK_REQUEST_TIMEOUT_MS,
        connectionTimeout: AWS_CONNECTION_TIMEOUT_MS,
      },
    });
    _hubClients.set(region, client);
  }
  return client;
}

/** True for the AccessDenied shape a pre-grant customer stack produces. */
export function isBedrockAccessDenied(err: unknown): boolean {
  const name = err && typeof err === "object" && "name" in err ? (err as { name: unknown }).name : "";
  return name === "AccessDeniedException" || name === "AccessDenied";
}

/** Invoke a Claude model on Bedrock and return the text content. */
export async function invokeClaudeJson(opts: {
  modelId: string;
  system: string;
  user: string;
  maxTokens?: number;
  /** Whose Bedrock to call. Omit for the dashboard's own (ambient) credentials. */
  client?: BedrockRuntimeClient;
}): Promise<string> {
  const body = JSON.stringify({
    anthropic_version: "bedrock-2023-05-31",
    max_tokens: opts.maxTokens ?? 2000,
    temperature: 0.2,
    system: opts.system,
    messages: [{ role: "user", content: [{ type: "text", text: opts.user }] }],
  });
  const res = await (opts.client ?? hubBedrockClient()).send(
    new InvokeModelCommand({ modelId: opts.modelId, contentType: "application/json", accept: "application/json", body }),
  );
  const decoded = JSON.parse(new TextDecoder().decode(res.body)) as { content?: { text?: string }[] };
  return decoded.content?.[0]?.text ?? "";
}
