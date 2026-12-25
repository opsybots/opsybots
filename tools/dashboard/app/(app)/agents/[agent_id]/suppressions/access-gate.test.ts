// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";

// Suppression writes are part of the product's write surface, so an outsider must be refused.
// The layout gate can't help (the action runs first), so the action itself calls the access gate
// before it reads or writes anything.
//
// requireTenantAccess is the membership check and auditedGate is the role check. They are
// separate, they both run, and the access gate runs FIRST. That ordering is what these pin.

class Blocked extends Error {
  constructor() {
    super("blocked");
    this.name = "Blocked";
  }
}
class AwsAccessError extends Error {
  resource = "";
  code = "";
}
const ACCOUNT = "111122223333";
const requireTenantAccess = vi.fn();
const resolveRequestContext = vi.fn(async () => ({ accountId: ACCOUNT }));
const readSuppressions = vi.fn();
const writeSuppressions = vi.fn();
const auditedGate = vi.fn();
// Rest-typed so the assertions below can index into mock.calls; a bare vi.fn() infers a
// zero-argument signature and tsc rejects calls[0][1].
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);

vi.mock("@/lib/entitlement/guard", () => ({ requireTenantAccess }));
vi.mock("@/lib/tenancy/request-context", () => ({ resolveRequestContext }));
vi.mock("@/lib/audit/gate", () => ({
  auditedGate,
  recordFor,
  // Mirrors the real helper's swallow-on-failure behavior, so a test can pass a rejecting
  // recordFor and assert the caller's own effect (the S3 write) is unaffected.
  auditBestEffort: async (_action: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch {
      /* swallow */
    }
  },
}));
vi.mock("@/lib/aws/s3", () => ({ readSuppressions, writeSuppressions, AwsAccessError }));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

beforeEach(() => {
  vi.clearAllMocks();
  auditedGate.mockResolvedValue({
    ok: true,
    ctx: { tenantId: "t-1", userId: "u-1", email: "a@example.com", role: "editor" },
  });
});

const entry = {
  finding_id: "cost-idle-ebs-abc",
  mode: "ack",
  reason: "accepted risk",
  added_by: "a@example.com",
  added_at: "2026-07-22",
} as unknown as import("@/lib/schema/suppressions").Suppression;

describe("addSuppression access gate", () => {
  it("refuses an outsider before reading or writing suppressions", async () => {
    requireTenantAccess.mockRejectedValue(new Blocked());
    const { addSuppression } = await import("./actions");
    await expect(addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).rejects.toBeInstanceOf(
      Blocked,
    );
    expect(readSuppressions).not.toHaveBeenCalled();
    expect(writeSuppressions).not.toHaveBeenCalled();
    expect(auditedGate).not.toHaveBeenCalled();
  });

  it("refuses a viewer without reading or writing suppressions", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    auditedGate.mockResolvedValue({ ok: false });
    const { addSuppression } = await import("./actions");
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual({
      ok: false,
      error: { message: "You don't have permission to change suppressions." },
    });
    expect(readSuppressions).not.toHaveBeenCalled();
    expect(writeSuppressions).not.toHaveBeenCalled();
    // The gate already wrote the denial; the action must not add a second row.
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("records the suppression after the S3 write returns", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    readSuppressions.mockResolvedValue({ version: 1, suppressions: [] });
    writeSuppressions.mockResolvedValue(undefined);
    const { addSuppression } = await import("./actions");
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual({ ok: true });
    expect(recordFor).toHaveBeenCalledTimes(1);
    const call = recordFor.mock.calls[0]!;
    expect(call[1]).toBe("suppression.added");
    expect(call[2]).toBe("success");
    expect(call[3]).toMatchObject({ type: "suppression", id: "cost-watchdog" });
  });

  // The record must follow the write, not precede it: a failed write leaves the customer's
  // suppression file unchanged, so a row claiming otherwise would be a lie in an append-only log.
  it("records nothing when the S3 write fails", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    readSuppressions.mockResolvedValue({ version: 1, suppressions: [] });
    writeSuppressions.mockRejectedValue(new Error("s3 down"));
    const { addSuppression } = await import("./actions");
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry }).then((r) => r.ok)).toBe(false);
    expect(recordFor).not.toHaveBeenCalled();
  });

  // The document already saved to S3 by the time this write runs, so a failed audit insert must
  // not turn a successful save into a reported failure (spec section 7.3, via auditBestEffort).
  it("still reports success when the audit write fails", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    readSuppressions.mockResolvedValue({ version: 1, suppressions: [] });
    writeSuppressions.mockResolvedValue(undefined);
    recordFor.mockRejectedValueOnce(new Error("db down"));
    const { addSuppression } = await import("./actions");
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual({ ok: true });
  });
});

it("addSuppression points to the editor when the suppression is already there", async () => {
  requireTenantAccess.mockResolvedValue(undefined);
  readSuppressions.mockResolvedValue({ version: 1, suppressions: [entry] });
  const { addSuppression } = await import("./actions");
  expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual({
    ok: false,
    error: { message: "A matching suppression already exists. Manage it in the editor." },
  });
  expect(writeSuppressions).not.toHaveBeenCalled();
});

describe("saveSuppressions access gate", () => {
  it("refuses an outsider before writing suppressions", async () => {
    requireTenantAccess.mockRejectedValue(new Blocked());
    const { saveSuppressions } = await import("./actions");
    await expect(
      saveSuppressions({ agent_id: "cost-watchdog", account_id: ACCOUNT, doc: { version: 1, suppressions: [] } }),
    ).rejects.toBeInstanceOf(Blocked);
    expect(writeSuppressions).not.toHaveBeenCalled();
    expect(auditedGate).not.toHaveBeenCalled();
  });

  it("refuses a viewer without writing suppressions", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    auditedGate.mockResolvedValue({ ok: false });
    const { saveSuppressions } = await import("./actions");
    expect(
      await saveSuppressions({ agent_id: "cost-watchdog", account_id: ACCOUNT, doc: { version: 1, suppressions: [] } }),
    ).toEqual({ ok: false, error: { message: "You don't have permission to change suppressions." } });
    expect(writeSuppressions).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  // NoAccessError (unauthenticated) has to keep propagating out of the gate rather than being
  // flattened into a polite {ok:false}, so the request fails closed. That property used to live in
  // this file's own try/catch and now lives in auditedGate; nothing here may re-swallow it.
  it("propagates an unauthenticated failure rather than refusing politely", async () => {
    requireTenantAccess.mockResolvedValue(undefined);
    auditedGate.mockRejectedValue(new Error("no access"));
    const { saveSuppressions } = await import("./actions");
    await expect(
      saveSuppressions({ agent_id: "cost-watchdog", account_id: ACCOUNT, doc: { version: 1, suppressions: [] } }),
    ).rejects.toThrow("no access");
    expect(writeSuppressions).not.toHaveBeenCalled();
  });
});

// The selected account is a cookie, which another tab, a link in a report or the account switcher
// can change after the page loaded. The page says which account it was showing.
describe("the account the page was showing", () => {
  const doc = { version: 1 as const, suppressions: [entry] };
  const other = "444455556666";
  const refusal = {
    ok: false,
    error: {
      message:
        "Nothing was saved. Another AWS account has been selected since this page loaded. Reload the page, then try again.",
    },
  };

  beforeEach(() => {
    requireTenantAccess.mockResolvedValue(undefined);
    readSuppressions.mockResolvedValue({ version: 1, suppressions: [] });
    writeSuppressions.mockResolvedValue(undefined);
  });

  it("never writes one account's list into another's bucket", async () => {
    resolveRequestContext.mockResolvedValueOnce({ accountId: other });
    const { saveSuppressions } = await import("./actions");
    expect(await saveSuppressions({ agent_id: "cost-watchdog", account_id: ACCOUNT, doc })).toEqual(refusal);
    expect(writeSuppressions).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("never adds one account's finding to another's list", async () => {
    resolveRequestContext.mockResolvedValueOnce({ accountId: other });
    const { addSuppression } = await import("./actions");
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual(refusal);
    expect(readSuppressions).not.toHaveBeenCalled();
    expect(writeSuppressions).not.toHaveBeenCalled();
    expect(recordFor).not.toHaveBeenCalled();
  });

  it("writes to that account and names it in the activity log", async () => {
    const { saveSuppressions, addSuppression } = await import("./actions");
    expect(await saveSuppressions({ agent_id: "cost-watchdog", account_id: ACCOUNT, doc })).toEqual({ ok: true });
    expect(await addSuppression({ agent_id: "cost-watchdog", account_id: ACCOUNT, entry })).toEqual({ ok: true });
    for (const call of writeSuppressions.mock.calls) expect(call[2]).toEqual({ accountId: ACCOUNT });
    expect(recordFor.mock.calls.map((c) => c[4])).toEqual([
      expect.objectContaining({ accountId: ACCOUNT }),
      expect.objectContaining({ accountId: ACCOUNT }),
    ]);
  });
});

it("refuses an agent that is not on the roster, which would name another object in the bucket", async () => {
  requireTenantAccess.mockResolvedValue(undefined);
  const { saveSuppressions, addSuppression } = await import("./actions");
  for (const agent_id of ["", "../x", "cost-watchdog/account_id=444455556666", "a".repeat(64)]) {
    const doc = { version: 1 as const, suppressions: [] };
    expect((await saveSuppressions({ agent_id, account_id: ACCOUNT, doc })).ok).toBe(false);
    expect((await addSuppression({ agent_id, account_id: ACCOUNT, entry })).ok).toBe(false);
  }
  expect(writeSuppressions).not.toHaveBeenCalled();
});
