// SPDX-License-Identifier: Apache-2.0
import "server-only";
import { errors } from "jose";
import { AUDIT_ACTIONS } from "@/lib/audit/actions";
import { makeAuditRepo } from "@/lib/audit/audit-repo";
import { auditBestEffort } from "@/lib/audit/best-effort";
import { logOpsError, logOpsInfo, OPS_EVENTS } from "@/lib/observability/ops-event";
import { withTx, type TenancyDb } from "@/lib/tenancy/db";
import type { Caller } from "./accounts";
import type { AgentAccess } from "./config";

const GENERIC = "an AI agent";

// For a listed app the token's client_id is the app's own address, and only the listed apps can
// sign in, so it can be trusted to name the app. Matched exactly, never by prefix.
export const APPS: { name: string; address: RegExp }[] = [
  { name: "Claude Code", address: /^https:\/\/claude\.ai\/oauth\/claude-code-client-metadata$/ },
  { name: "Claude", address: /^https:\/\/claude\.ai\/oauth\/mcp-oauth-client-metadata$/ },
  { name: "VS Code", address: /^https:\/\/vscode\.dev\/oauth\/client-metadata\.json$/ },
  // One optional path segment, which must not be empty or hold a slash, a query or a fragment.
  { name: "Codex", address: /^https:\/\/chatgpt\.com\/oauth\/codex\/(?:[^/?#]+\/)?client\.json$/ },
];

/** The name of the app behind a token's client_id, for the Activity page. */
export function appName(clientId: string, access: AgentAccess): string {
  if (clientId === access.opsAgentClientId) return "AWS Ops Agent";
  return APPS.find((a) => a.address.test(clientId))?.name ?? GENERIC;
}

/**
 * Record that this person read findings through this app on this account, once per UTC day.
 * Agents make many calls, so the key names the day and later calls write nothing. Never throws:
 * the read has already been served, and the database is resolved inside the guard.
 */
export async function recordRead(
  caller: Caller,
  access: AgentAccess,
  account: { id: string; label: string },
  now: Date,
  db?: TenancyDb,
): Promise<void> {
  const { tenantId, userId, email, role } = caller.tenant;
  const day = now.toISOString().slice(0, 10);
  const action = AUDIT_ACTIONS.agentAppReadFindings;
  const key = JSON.stringify([action, tenantId, userId, caller.clientId, account.id, day]);
  await auditBestEffort(action, () =>
    withTx(
      (tx) =>
        makeAuditRepo({ db: tx }).recordOnce(key, {
          tenantId,
          actorUserId: userId,
          actorEmail: email,
          actorRole: role,
          action,
          outcome: "success",
          targetType: "connected_account",
          targetId: account.id,
          targetLabel: account.label,
          detail: { app: appName(caller.clientId, access), clientId: caller.clientId },
          sourceIp: caller.sourceIp,
        }),
      db,
    ),
  );
}

/** One structured log line for a tool call: names and ids, never what the tool returned. */
export function logCall(call: {
  tool: string;
  caller: Caller;
  accountId: string | null;
  ms: number;
  result: "ok" | "refused" | "error";
}): void {
  logOpsInfo(OPS_EVENTS.agentToolCall, {
    tool: call.tool,
    userId: call.caller.tenant.userId,
    clientId: call.caller.clientId,
    accountId: call.accountId,
    ms: call.ms,
    result: call.result,
  });
}

/**
 * A fixed name for an error, never its message, which can hold an ARN, a secret's name or what a
 * client sent. jose names its errors after their classes, which the build shortens to a letter, so
 * they go by their `code`.
 */
function nameOf(error: unknown): string {
  if (error instanceof errors.JOSEError) return error.code;
  return error instanceof Error ? error.name : "unknown";
}

/** One structured log line for a failure on our side, in a tool or, with null, around one. */
export function logFailure(tool: string | null, error: unknown): void {
  logOpsError(OPS_EVENTS.agentToolFailed, { tool, error: nameOf(error) });
}

/** One structured log line for a good token whose person has no access to OpsyBots any more. */
export function logRefusedLogin(login: { sub: string; clientId: string }): void {
  logOpsInfo(OPS_EVENTS.agentLoginRefused, { sub: login.sub, clientId: login.clientId });
}

/** One structured log line for a request the MCP package refused, which is the client's mistake. */
export function logRefusedRequest(error: unknown): void {
  logOpsInfo(OPS_EVENTS.agentRequestRefused, { error: nameOf(error) });
}
