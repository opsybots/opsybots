// SPDX-License-Identifier: Apache-2.0
"use server";

import { revalidatePath } from "next/cache";
import { z } from "zod";
import { readSuppressions, writeSuppressions, AwsAccessError } from "@/lib/aws/s3";
import { resolveRequestContext } from "@/lib/tenancy/request-context";
import { isDuplicateSuppression, isActiveSuppression } from "@/lib/suppressions";
import { todayIso } from "@/lib/format";
import { isAgentIdShaped } from "@/lib/agent-ids";
import type { AccountContext } from "@/lib/aws/client";
import {
  Suppression,
  SuppressionFile,
  type SuppressionFile as SuppressionFileT,
} from "@/lib/schema/suppressions";
import { requireTenantAccess } from "@/lib/entitlement/guard";
import { auditedGate, recordFor, auditBestEffort } from "@/lib/audit/gate";
import { AUDIT_ACTIONS, type AuditAction, type TargetRef } from "@/lib/audit/actions";
import type { TenantContext } from "@/lib/tenancy/current-tenant";

export interface SaveResult {
  ok: boolean;
  error?: { resource: string; code: string; message: string } | { message: string };
}

type EditorGate = { ok: true; ctx: TenantContext } | { ok: false; result: SaveResult };

/**
 * Editor gate for the suppression writes, routed through `auditedGate` so a refusal is recorded.
 *
 * The context is RETURNED rather than stashed in a module-level variable: a server action module is
 * shared across concurrent requests, so a module-level actor would be a cross-request data leak.
 *
 * NoAccessError (unauthenticated) and every unexpected error still propagate out of the gate rather
 * than being swallowed into a benign {ok:false}, so the request fails closed. That property used to
 * live in this function's own try/catch; it now lives in `auditedGate` and must not be undone by a
 * broad catch at either call site.
 */
async function ensureEditor(action: AuditAction, target?: TargetRef): Promise<EditorGate> {
  const g = await auditedGate("editor", action, target);
  if (!g.ok) {
    return {
      ok: false,
      result: { ok: false, error: { message: "You don't have permission to change suppressions." } },
    };
  }
  return { ok: true, ctx: g.ctx };
}

/**
 * The account the page was showing, as sent back by the page. The selected account lives in a cookie
 * that another tab, a link in a report, or the account switcher can change after the page loaded, so
 * the cookie alone would write one account's suppressions into another's bucket.
 */
const PageTarget = z.object({
  agent_id: z.string().refine(isAgentIdShaped, "Unknown agent."),
  account_id: z.string().nullable(),
});

const ACCOUNT_CHANGED: SaveResult = {
  ok: false,
  error: {
    message:
      "Nothing was saved. Another AWS account has been selected since this page loaded. Reload the page, then try again.",
  },
};

/** The selected account, or null when it is no longer the one the page was showing. */
async function contextOfPage(accountId: string | null): Promise<AccountContext | null> {
  const ctx = await resolveRequestContext();
  return ctx.accountId === accountId ? ctx : null;
}

const NewDocPayload = PageTarget.extend({
  doc: SuppressionFile,
});

export async function saveSuppressions(input: {
  agent_id: string;
  account_id: string | null;
  doc: SuppressionFileT;
}): Promise<SaveResult> {
  await requireTenantAccess(); // outsiders cannot write, before any parse/IO
  let parsed;
  try {
    parsed = NewDocPayload.parse(input);
  } catch (err) {
    const message = err instanceof z.ZodError ? err.issues[0]!.message : "validation failed";
    return { ok: false, error: { message } };
  }

  const g = await ensureEditor(AUDIT_ACTIONS.suppressionSaved, {
    type: "suppression",
    id: parsed.agent_id,
  });
  if (!g.ok) return g.result;

  // Re-validate every entry — defense in depth on top of client validation.
  for (const s of parsed.doc.suppressions) {
    Suppression.parse(s);
  }

  try {
    const ctx = await contextOfPage(parsed.account_id);
    if (!ctx) return ACCOUNT_CHANGED;
    await writeSuppressions(parsed.agent_id, parsed.doc, ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return {
        ok: false,
        error: {
          resource: err.resource,
          code: err.code,
          message: err.message,
        },
      };
    }
    return {
      ok: false,
      error: { message: err instanceof Error ? err.message : String(err) },
    };
  }

  // Recorded AFTER the write, not inside a transaction: the document lives in the customer's S3
  // bucket, which no database transaction can span (spec section 7.3).
  await auditBestEffort(AUDIT_ACTIONS.suppressionSaved, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.suppressionSaved,
      "success",
      { type: "suppression", id: parsed.agent_id },
      { accountId: parsed.account_id, entries: parsed.doc.suppressions.length },
    ),
  );

  revalidatePath(`/agents/${parsed.agent_id}/suppressions`);
  return { ok: true };
}

const AddPayload = PageTarget.extend({
  entry: Suppression,
});

export async function addSuppression(input: {
  agent_id: string;
  account_id: string | null;
  entry: Suppression;
}): Promise<SaveResult> {
  await requireTenantAccess(); // outsiders cannot write, before any parse/IO
  let parsed;
  try {
    parsed = AddPayload.parse(input);
  } catch (err) {
    return { ok: false, error: { message: err instanceof z.ZodError ? err.issues[0]!.message : "validation failed" } };
  }

  const g = await ensureEditor(AUDIT_ACTIONS.suppressionAdded, {
    type: "suppression",
    id: parsed.agent_id,
  });
  if (!g.ok) return g.result;

  // Read-modify-write against the account the page was showing.
  const ctx = await contextOfPage(parsed.account_id);
  if (!ctx) return ACCOUNT_CHANGED;

  let file: SuppressionFileT;
  try {
    file = await readSuppressions(parsed.agent_id, ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return { ok: false, error: { resource: err.resource, code: err.code, message: err.message } };
    }
    return { ok: false, error: { message: err instanceof Error ? err.message : String(err) } };
  }

  const active = file.suppressions.filter((s) => isActiveSuppression(s, todayIso()));
  if (isDuplicateSuppression(active, parsed.entry)) {
    return {
      ok: false,
      error: { message: "A matching suppression already exists. Manage it in the editor." },
    };
  }

  const next: SuppressionFileT = {
    ...file,
    suppressions: [...file.suppressions, parsed.entry],
  };

  try {
    await writeSuppressions(parsed.agent_id, next, ctx);
  } catch (err) {
    if (err instanceof AwsAccessError) {
      return { ok: false, error: { resource: err.resource, code: err.code, message: err.message } };
    }
    return { ok: false, error: { message: err instanceof Error ? err.message : String(err) } };
  }

  // Recorded AFTER the write, for the same reason as saveSuppressions above.
  await auditBestEffort(AUDIT_ACTIONS.suppressionAdded, () =>
    recordFor(
      g.ctx,
      AUDIT_ACTIONS.suppressionAdded,
      "success",
      { type: "suppression", id: parsed.agent_id, label: parsed.entry.finding_id },
      { accountId: parsed.account_id, findingId: parsed.entry.finding_id, mode: parsed.entry.mode },
    ),
  );

  revalidatePath(`/agents/${parsed.agent_id}/suppressions`);
  return { ok: true };
}
