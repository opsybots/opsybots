// SPDX-License-Identifier: Apache-2.0
/**
 * The contract between the web tier's Regenerate action (app/(app)/reports/actions.ts) and the
 * jobs Lambda's brief path (lib/jobs/brief-regenerate.ts). Spec: the reports read-only and
 * Regenerate spec, 4.2 and 4.3.
 *
 * Pure, and deliberately NOT under lib/jobs/: the action imports it, and
 * lib/no-page-generation.test.ts forbids app/ and components/ from importing lib/jobs/ beyond
 * limits.ts.
 */

export const BRIEF_REQUEST_KEY = "opsybotsBrief";

export interface BriefRequest {
  tenantId: string;
  accountId: string;
  /** The holder token from claimLease, so the handler can release exactly this claim. */
  lease: string;
}

export type BriefRequestRejection =
  | "extra_top_level_keys"
  | "bad_shape"
  | "bad_tenant_id"
  | "bad_account_id"
  | "bad_lease";

export type ParsedBriefRequest =
  | { ok: true; request: BriefRequest }
  | { ok: false; reason: BriefRequestRejection };

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ACCOUNT_RE = /^\d{12}$/;
const FIELDS = "accountId,lease,tenantId";

/** The job_leases name for one account's in-flight regeneration. No week in it, so one row per account. */
export function briefRegenLeaseKey(tenantId: string, accountId: string): string {
  return `brief-regen:${tenantId}:${accountId}`;
}

/** The async Invoke payload. Built server side from verified ids only, never from client input. */
export function briefRequestPayload(r: BriefRequest): Record<string, unknown> {
  return { [BRIEF_REQUEST_KEY]: { tenantId: r.tenantId, accountId: r.accountId, lease: r.lease } };
}

/**
 * null means "not a brief request": no `opsybotsBrief` key, or a scheduled EventBridge event
 * (refused the same way parseInjection in scripts/lambda-jobs.ts refuses one), and the handler
 * runs a normal pass.
 *
 * ANY event that names the key gets a non-null answer, a rejection included, and takes the brief
 * path. A malformed or mixed payload is therefore refused and logged, and can never fall through
 * to a pass.
 */
export function parseBriefRequest(event: unknown): ParsedBriefRequest | null {
  if (!event || typeof event !== "object" || Array.isArray(event)) return null;
  const ev = event as Record<string, unknown>;
  if (ev.source === "aws.events") return null;
  if (!(BRIEF_REQUEST_KEY in ev)) return null;
  if (Object.keys(ev).length !== 1) return { ok: false, reason: "extra_top_level_keys" };
  const raw = ev[BRIEF_REQUEST_KEY];
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) return { ok: false, reason: "bad_shape" };
  const f = raw as Record<string, unknown>;
  if (Object.keys(f).sort().join(",") !== FIELDS) return { ok: false, reason: "bad_shape" };
  if (typeof f.tenantId !== "string" || !UUID_RE.test(f.tenantId)) {
    return { ok: false, reason: "bad_tenant_id" };
  }
  if (typeof f.accountId !== "string" || !ACCOUNT_RE.test(f.accountId)) {
    return { ok: false, reason: "bad_account_id" };
  }
  if (typeof f.lease !== "string" || !UUID_RE.test(f.lease)) return { ok: false, reason: "bad_lease" };
  return { ok: true, request: { tenantId: f.tenantId, accountId: f.accountId, lease: f.lease } };
}
