// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { revalidatePath } from "next/cache";

/**
 * The member actions (spec 4.5): addMember, resendLogin, resetPassword, removeMember's login-deleting path and
 * changeMemberRole's install-admin refusal.
 *
 * The seams: the audit gate is mocked wholesale (the real one imports @/lib/auth/rbac, which
 * reaches the tenancy database), withTx just runs its callback, and the repos are stubs over a
 * mutable map. provisionMember is mocked because its database behaviour has its own PGlite suite
 * (lib/people/provision-member.test.ts); the stub still calls onWritten, so the audit row
 * addMember writes inside the transaction, and its demotion refusal, run for real.
 *
 * Every test imports ./actions dynamically, after the consts the vi.mock factories close over exist.
 */

vi.mock("next/cache", () => ({ revalidatePath: vi.fn() }));

const auditedGate = vi.fn();
// Rest-typed so the assertions can index into mock.calls.
const recordFor = vi.fn(async (..._args: unknown[]) => undefined);
const auditRecord = vi.fn(async (..._args: unknown[]) => undefined);
const resendCognito = vi.fn(async (_email: string): Promise<void> => {});
const endSignIns = vi.fn(async (_email: string): Promise<void> => {});
const replacePassword = vi.fn(async (_email: string): Promise<void> => {});
const deleteLogin = vi.fn(async (_email: string): Promise<{ deleted: boolean }> => ({ deleted: true }));
const writeRole = vi.fn(async (_id: string, _role: string): Promise<void> => {});
const removeRow = vi.fn(async (_id: string): Promise<void> => {});
const countAdmins = vi.fn(async (_tenantId: string): Promise<number> => 2);
const listAccountIdsForMembership = vi.fn(async (_id: string): Promise<string[]> => []);

type Provisioned = {
  userId: string;
  membershipId: string;
  loginCreated: boolean;
  membershipCreated: boolean;
  previousRole: string | null;
};
type ProvisionDeps = { onWritten?: (tx: unknown, result: Provisioned) => Promise<void> };
const provisionMember = vi.fn(async (_deps: ProvisionDeps, _input: unknown): Promise<Provisioned> => {
  throw new Error("provisionMember was not stubbed for this test");
});

type Row = {
  id: string;
  userId: string;
  tenantId: string;
  role: "admin" | "editor" | "viewer";
  scoped: boolean;
  email: string;
};
let rows: Map<string, Row>;
const listForTenant = vi.fn(async (tenantId: string) =>
  [...rows.values()].filter((r) => r.tenantId === tenantId),
);
const membersRepo = () => ({
  getById: async (id: string) => rows.get(id) ?? null,
  countAdmins,
  writeRole,
  remove: removeRow,
  listForTenant,
});

vi.mock("@/lib/audit/gate", () => ({
  auditedGate,
  recordFor,
  auditBestEffort: async (_action: string, write: () => Promise<void>) => {
    try {
      await write();
    } catch {
      /* mirrors the real helper: swallow */
    }
  },
}));
vi.mock("@/lib/audit/context", () => ({ currentSourceIp: async () => null }));
vi.mock("@/lib/audit/audit-repo", () => ({ makeAuditRepo: () => ({ record: auditRecord }) }));
vi.mock("@/lib/tenancy/db", () => ({
  getDb: () => ({ kind: "db" }),
  withTx: async (fn: (tx: unknown) => Promise<unknown>) => fn({ kind: "tx" }),
}));
vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: membersRepo,
  makeMembershipsRepo: membersRepo,
}));
vi.mock("@/lib/tenancy/scopes-repo", () => ({
  getScopesRepo: () => ({ listAccountIdsForMembership }),
  makeScopesRepo: () => ({ listAccountIdsForMembership }),
}));
vi.mock("@/lib/people/cognito-admin", () => ({
  getCognitoAdmin: () => ({ resendLogin: resendCognito, endSignIns, replacePassword, deleteLogin }),
}));
// Spread the real module so LoginCreateError stays the class the action checks with instanceof.
vi.mock("@/lib/people/provision-member", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/people/provision-member")>()),
  provisionMember,
}));

const ctx = {
  tenantId: "t-1",
  userId: "u-admin",
  name: "Acme",
  email: "admin@example.com",
  role: "admin",
};

beforeEach(() => {
  // resetAllMocks rather than clearAllMocks: it also drops any unconsumed mockResolvedValueOnce,
  // and restores each vi.fn's original implementation (vitest 3 and later).
  vi.resetAllMocks();
  rows = new Map();
  auditedGate.mockImplementation(async () => ({ ok: true, ctx }));
});

// Tests below stub OPSYBOTS_INSTALL_ADMIN_EMAIL; none may leak it into the next test.
afterEach(() => {
  vi.unstubAllEnvs();
});

function member(row: Pick<Row, "id" | "email"> & Partial<Row>): Row {
  const full: Row = { userId: `user-${row.id}`, tenantId: "t-1", role: "viewer", scoped: false, ...row };
  rows.set(full.id, full);
  return full;
}

/** Stub provisionMember to its contract: run onWritten inside "the transaction", then return. A
 *  throw from onWritten propagates, as the real transaction's rollback would. */
function provisions(over: Partial<Provisioned> = {}): Provisioned {
  const result: Provisioned = {
    userId: "u-new",
    membershipId: "m-new",
    loginCreated: true,
    membershipCreated: true,
    previousRole: null,
    ...over,
  };
  provisionMember.mockImplementation(async (deps) => {
    await deps.onWritten?.({ kind: "tx" }, result);
    return result;
  });
  return result;
}

/** The entry handed to makeAuditRepo(...).record: a row written inside a transaction. */
const recorded = (i = 0) => auditRecord.mock.calls[i]![0] as Record<string, unknown>;
/** [action, outcome, target, detail] of every recordFor call: the rows written outside one. */
const outsideRows = () => recordFor.mock.calls.map((c) => c.slice(1));
const named = (name: string) => Object.assign(new Error(name), { name });

describe("addMember", () => {
  it("refuses non-admins before anything else happens", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "new@example.com", role: "viewer" })).toEqual({
      ok: false,
      message: "Managing members requires an admin role.",
    });
    expect(provisionMember).not.toHaveBeenCalled();
  });

  it("rejects an address that is not an email", async () => {
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "not-an-email", role: "viewer" })).toEqual({
      ok: false,
      message: "Enter a valid email.",
    });
    expect(provisionMember).not.toHaveBeenCalled();
  });

  it("refuses a scoped admin before any login is created (D2)", async () => {
    const { addMember } = await import("./actions");
    expect(
      await addMember({ email: "new@example.com", role: "admin", scoped: true, scopeAccountIds: ["111111111111"] }),
    ).toEqual({ ok: false, message: "an admin membership cannot be scoped to specific accounts" });
    expect(provisionMember).not.toHaveBeenCalled();
  });

  it("adds a new member and records member.added inside the transaction", async () => {
    provisions();
    const { addMember } = await import("./actions");
    expect(await addMember({ email: " New@Example.com ", role: "editor" })).toEqual({
      ok: true,
      notice: "Added new@example.com. Amazon Cognito emailed them a temporary password.",
    });
    expect(provisionMember).toHaveBeenCalledTimes(1);
    expect(provisionMember.mock.calls[0]![1]).toEqual({
      tenantId: "t-1",
      email: "new@example.com",
      role: "editor",
      scopeAccountIds: null,
    });
    expect(auditRecord).toHaveBeenCalledTimes(1);
    expect(recorded()).toMatchObject({
      tenantId: "t-1",
      actorUserId: "u-admin",
      actorEmail: "admin@example.com",
      action: "member.added",
      outcome: "success",
      targetType: "membership",
      targetId: "m-new",
      targetLabel: "new@example.com",
      detail: {
        role: "editor",
        scoped: false,
        accountIds: [],
        loginCreated: true,
        membershipCreated: true,
        previousRole: null,
      },
    });
    expect(revalidatePath).toHaveBeenCalledWith("/members");
  });

  it("passes a scope through and records the accounts actually granted", async () => {
    provisions();
    listAccountIdsForMembership.mockResolvedValueOnce(["111111111111"]);
    const { addMember } = await import("./actions");
    expect(
      await addMember({
        email: "new@example.com",
        role: "viewer",
        scoped: true,
        scopeAccountIds: ["111111111111", "999999999999"],
      }),
    ).toEqual({ ok: true, notice: "Added new@example.com. Amazon Cognito emailed them a temporary password." });
    expect(provisionMember.mock.calls[0]![1]).toMatchObject({ scopeAccountIds: ["111111111111", "999999999999"] });
    // 999999999999 is not this tenant's, so it was dropped: the log says what was granted.
    expect(recorded().detail).toMatchObject({ scoped: true, accountIds: ["111111111111"] });
  });

  it("adds a person who already has a login, and says so in the detail", async () => {
    provisions({ loginCreated: false });
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "known@example.com", role: "viewer" })).toEqual({
      ok: true,
      notice: "Added known@example.com. They already had a login, so no email was sent.",
    });
    expect(recorded().detail).toMatchObject({ loginCreated: false, membershipCreated: true });
  });

  it("says a role or scope was updated, not that someone was added, for an existing membership", async () => {
    provisions({ membershipCreated: false, previousRole: "viewer" });
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "carol@example.com", role: "editor" })).toEqual({
      ok: true,
      notice: "Updated carol@example.com's role and account access.",
    });
  });

  // Add upserts, so without this refusal an Add of the only admin's address as a viewer would
  // leave the organization with no admin. No pre-existing row in `rows` for this email, so the
  // pre-check below finds nothing and this exercises the in-transaction, authoritative guard.
  it("refuses to demote an admin through Add member, rolling the write back", async () => {
    provisions({ membershipCreated: false, previousRole: "admin" });
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "boss@example.com", role: "viewer" })).toEqual({
      ok: false,
      message: "boss@example.com is already an admin. To change their role, use the role menu in the member list.",
    });
    expect(auditRecord).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      ["member.added", "failed", undefined, { reason: "already_admin", email: "boss@example.com", role: "viewer" }],
    ]);
    expect(revalidatePath).not.toHaveBeenCalled();
  });

  // The pre-check (spec 4.5's refusal rule): a membership already on record as admin refuses
  // before any Cognito call, never reaching provisionMember at all.
  it("refuses to demote an admin before any Cognito call, when the pre-check already knows", async () => {
    member({ id: "m-1", email: "boss@example.com", role: "admin" });
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "boss@example.com", role: "viewer" })).toEqual({
      ok: false,
      message: "boss@example.com is already an admin. To change their role, use the role menu in the member list.",
    });
    expect(provisionMember).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      ["member.added", "failed", undefined, { reason: "already_admin", email: "boss@example.com", role: "viewer" }],
    ]);
  });

  it("says so when Amazon Cognito rejects the address", async () => {
    const { addMember } = await import("./actions");
    const { LoginCreateError } = await import("@/lib/people/provision-member");
    provisionMember.mockRejectedValue(new LoginCreateError(named("InvalidParameterException")));
    expect(await addMember({ email: "new@example.com", role: "viewer" })).toEqual({
      ok: false,
      message: "Amazon Cognito did not accept new@example.com as an email address.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.added",
        "failed",
        undefined,
        { reason: "login_failed", email: "new@example.com", role: "viewer", errorName: "InvalidParameterException" },
      ],
    ]);
  });

  it("reports any other Cognito failure as nothing saved", async () => {
    const { addMember } = await import("./actions");
    const { LoginCreateError } = await import("@/lib/people/provision-member");
    provisionMember.mockRejectedValue(new LoginCreateError(named("TooManyRequestsException")));
    expect(await addMember({ email: "new@example.com", role: "viewer" })).toEqual({
      ok: false,
      message: "Couldn't create a login for new@example.com in Amazon Cognito, so nothing was saved. Try again.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.added",
        "failed",
        undefined,
        { reason: "login_failed", email: "new@example.com", role: "viewer", errorName: "TooManyRequestsException" },
      ],
    ]);
  });

  it("tells the admin to add again when the membership write fails after the login", async () => {
    provisionMember.mockRejectedValue(new Error("connection reset"));
    const { addMember } = await import("./actions");
    expect(await addMember({ email: "new@example.com", role: "viewer" })).toEqual({
      ok: false,
      message:
        "The login for new@example.com is ready, but saving the membership failed. Select Add member again with the same email to finish.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.added",
        "failed",
        undefined,
        { reason: "membership_write_failed", email: "new@example.com", role: "viewer", errorName: "Error" },
      ],
    ]);
  });
});

describe("resendLogin", () => {
  it("refuses non-admins", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    member({ id: "m-2", email: "bob@example.com" });
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-2")).toEqual({ ok: false, message: "Managing members requires an admin role." });
    expect(resendCognito).not.toHaveBeenCalled();
  });

  it("refuses a membership from another tenant", async () => {
    member({ id: "m-x", email: "x@example.com", tenantId: "t-other" });
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-x")).toEqual({ ok: false, message: "Member not found." });
    expect(resendCognito).not.toHaveBeenCalled();
  });

  it("sends a new temporary password, then records it", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-2")).toEqual({ ok: true });
    expect(resendCognito).toHaveBeenCalledWith("bob@example.com");
    expect(outsideRows()).toEqual([
      ["member.login_resent", "success", { type: "membership", id: "m-2", label: "bob@example.com" }],
    ]);
    // Best-effort AFTER the effect: the email has gone whether or not the row lands.
    expect(resendCognito.mock.invocationCallOrder[0]!).toBeLessThan(recordFor.mock.invocationCallOrder[0]!);
    expect(revalidatePath).toHaveBeenCalledWith("/members");
  });

  it("says the person has already signed in when Cognito refuses RESEND", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    resendCognito.mockRejectedValue(named("UnsupportedUserStateException"));
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-2")).toEqual({
      ok: false,
      message: "bob@example.com has already signed in, so there is no temporary password to resend.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.login_resent",
        "failed",
        { type: "membership", id: "m-2", label: "bob@example.com" },
        { reason: "already_signed_in", errorName: "UnsupportedUserStateException" },
      ],
    ]);
  });

  it("says to add them again with their current role when Cognito has no login for them", async () => {
    member({ id: "m-2", email: "bob@example.com", role: "editor" });
    resendCognito.mockRejectedValue(named("UserNotFoundException"));
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-2")).toEqual({
      ok: false,
      message: "bob@example.com has no login. Add them again with the same email and their current role, editor, to create one.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.login_resent",
        "failed",
        { type: "membership", id: "m-2", label: "bob@example.com" },
        { reason: "no_login", errorName: "UserNotFoundException" },
      ],
    ]);
  });

  it("still reports success when the audit write after the send fails", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    recordFor.mockRejectedValue(new Error("db down"));
    const { resendLogin } = await import("./actions");
    expect(await resendLogin("m-2")).toEqual({ ok: true });
  });
});

describe("resetPassword", () => {
  const bob = { type: "membership", id: "m-2", label: "bob@example.com" };
  const noCognitoCall = () => {
    expect(endSignIns).not.toHaveBeenCalled();
    expect(replacePassword).not.toHaveBeenCalled();
    expect(resendCognito).not.toHaveBeenCalled();
  };

  it("refuses non-admins", async () => {
    auditedGate.mockResolvedValue({ ok: false });
    member({ id: "m-2", email: "bob@example.com" });
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({ ok: false, message: "Managing members requires an admin role." });
    expect(auditedGate).toHaveBeenCalledWith("admin", "member.password_reset", { type: "membership", id: "m-2" });
    noCognitoCall();
  });

  it("refuses a membership from another tenant", async () => {
    member({ id: "m-x", email: "x@example.com", tenantId: "t-other" });
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-x")).toEqual({ ok: false, message: "Member not found." });
    noCognitoCall();
  });

  it("refuses yourself, and says where your own password is changed", async () => {
    member({ id: "m-me", email: "admin@example.com", userId: "u-admin", role: "admin" });
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-me")).toEqual({
      ok: false,
      message: "To change your own password, open Settings, then Profile.",
    });
    expect(outsideRows()).toEqual([
      [
        "member.password_reset",
        "failed",
        { type: "membership", id: "m-me", label: "admin@example.com" },
        { reason: "self" },
      ],
    ]);
    noCognitoCall();
  });

  it("ends their sign-ins, replaces the password, emails a temporary one, then records it", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: true,
      notice: "Amazon Cognito emailed bob@example.com a temporary password. Their old one no longer works.",
    });
    for (const call of [endSignIns, replacePassword, resendCognito]) {
      expect(call).toHaveBeenCalledTimes(1);
      expect(call).toHaveBeenCalledWith("bob@example.com");
    }
    const order = [endSignIns, replacePassword, resendCognito, recordFor].map((f) => f.mock.invocationCallOrder[0]!);
    expect(order).toEqual([...order].sort((a, b) => a - b));
    expect(outsideRows()).toEqual([["member.password_reset", "success", bob]]);
    expect(revalidatePath).toHaveBeenCalledWith("/members");
  });

  // Unlike Remove and a demotion, a reset changes nothing the next stack update would put back.
  it("resets the install admin for another admin", async () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "Owner@Example.com");
    member({ id: "m-1", email: "owner@example.com", role: "admin" });
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-1")).toMatchObject({ ok: true });
    expect(replacePassword).toHaveBeenCalledWith("owner@example.com");
  });

  it("stops before touching the password when their sign-ins could not be ended", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    endSignIns.mockRejectedValue(named("InternalErrorException"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: false,
      message: "Couldn't reset the password for bob@example.com. Try again.",
    });
    expect(replacePassword).not.toHaveBeenCalled();
    expect(resendCognito).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      [
        "member.password_reset",
        "failed",
        bob,
        { reason: "cognito_error", step: "end_sign_ins", errorName: "InternalErrorException" },
      ],
    ]);
  });

  it("sends no email when the password could not be replaced", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    replacePassword.mockRejectedValue(named("TimeoutError"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: false,
      message: "bob@example.com was signed out, but their password couldn't be reset. Try again.",
    });
    expect(resendCognito).not.toHaveBeenCalled();
    // A timeout can hide a change Cognito made, so the list has to show the login's real state.
    expect(revalidatePath).toHaveBeenCalledWith("/members");
    expect(outsideRows()[0]![3]).toEqual({ reason: "cognito_error", step: "replace_password", errorName: "TimeoutError" });
  });

  // The old password is dead by now, so the row has to offer Resend without a reload.
  it("points at Resend, and refreshes the list, when only the email failed", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    resendCognito.mockRejectedValue(named("LimitExceededException"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: false,
      message:
        "The old password for bob@example.com no longer works, but the email with a temporary one wasn't sent. Select Resend next to their name.",
    });
    expect(outsideRows()[0]![3]).toEqual({
      reason: "cognito_error",
      step: "send_email",
      errorName: "LimitExceededException",
    });
    expect(revalidatePath).toHaveBeenCalledWith("/members");
  });

  it.each([
    ["end_sign_ins", endSignIns, ""],
    ["replace_password", replacePassword, " bob@example.com was signed out, but their password is unchanged."],
  ])("names both permissions when AWS refuses %s", async (step, call, after) => {
    member({ id: "m-2", email: "bob@example.com" });
    call.mockRejectedValue(named("AccessDeniedException"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: false,
      message:
        "AWS doesn't allow this dashboard to reset passwords. If its stack sets Permissions boundary ARN, that policy must allow cognito-idp:AdminUserGlobalSignOut and cognito-idp:AdminSetUserPassword." +
        after,
    });
    expect(outsideRows()[0]![3]).toEqual({ reason: "access_denied", step, errorName: "AccessDeniedException" });
  });

  it("says to add them again with their current role when Cognito has no login for them", async () => {
    member({ id: "m-2", email: "bob@example.com", role: "editor" });
    endSignIns.mockRejectedValue(named("UserNotFoundException"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toEqual({
      ok: false,
      message: "bob@example.com has no login. Add them again with the same email and their current role, editor, to create one.",
    });
    expect(outsideRows()[0]![3]).toEqual({
      reason: "no_login",
      step: "end_sign_ins",
      errorName: "UserNotFoundException",
    });
  });

  it("still reports success when the audit write after the email fails", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    recordFor.mockRejectedValue(new Error("db down"));
    const { resetPassword } = await import("./actions");
    expect(await resetPassword("m-2")).toMatchObject({ ok: true });
  });
});

describe("removeMember", () => {
  it("deletes the login first, then the membership with its audit row", async () => {
    member({ id: "m-2", email: "bob@example.com", role: "editor" });
    const order: string[] = [];
    deleteLogin.mockImplementation(async () => {
      order.push("login");
      return { deleted: true };
    });
    removeRow.mockImplementation(async () => {
      order.push("membership");
    });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-2")).toEqual({ ok: true });
    expect(order).toEqual(["login", "membership"]);
    expect(deleteLogin).toHaveBeenCalledWith("bob@example.com");
    expect(recorded()).toMatchObject({
      action: "member.removed",
      outcome: "success",
      targetType: "membership",
      targetId: "m-2",
      targetLabel: "bob@example.com",
      detail: { removedRole: "editor", loginDeleted: true },
    });
    expect(revalidatePath).toHaveBeenCalledWith("/members");
  });

  it("counts a login Cognito no longer has as already deleted", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    deleteLogin.mockResolvedValueOnce({ deleted: false });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-2")).toEqual({ ok: true });
    expect(recorded().detail).toEqual({ removedRole: "viewer", loginDeleted: false });
  });

  it("changes nothing, and says so, when Cognito cannot delete the login", async () => {
    member({ id: "m-2", email: "bob@example.com" });
    deleteLogin.mockRejectedValueOnce(named("AccessDeniedException"));
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-2")).toEqual({
      ok: false,
      message: "Couldn't delete the login for bob@example.com in Amazon Cognito, so nothing changed. Try again.",
    });
    expect(removeRow).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      [
        "member.removed",
        "failed",
        { type: "membership", id: "m-2", label: "bob@example.com" },
        { reason: "login_delete_failed", errorName: "AccessDeniedException" },
      ],
    ]);
  });

  it("finishes on a second Remove when the membership delete failed after the login was deleted", async () => {
    member({ id: "m-2", email: "bob@example.com", role: "editor" });
    removeRow.mockRejectedValueOnce(new Error("connection reset"));
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-2")).toEqual({
      ok: false,
      message:
        "The login for bob@example.com was deleted, but removing their membership failed. Select Remove again to finish.",
    });
    expect(auditRecord).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      [
        "member.removed",
        "failed",
        { type: "membership", id: "m-2", label: "bob@example.com" },
        { reason: "membership_delete_failed", errorName: "Error" },
      ],
    ]);

    // Cognito no longer has the login, which counts as done, so the second attempt completes.
    deleteLogin.mockResolvedValueOnce({ deleted: false });
    expect(await removeMember("m-2")).toEqual({ ok: true });
    expect(removeRow).toHaveBeenCalledTimes(2);
    expect(recorded().detail).toEqual({ removedRole: "editor", loginDeleted: false });
  });

  it("refuses the install admin, compared case-insensitively, before touching Cognito", async () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "Owner@Example.com");
    member({ id: "m-1", email: "owner@example.com", role: "admin" });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-1")).toEqual({
      ok: false,
      message:
        "owner@example.com is the install admin, set by Admin email on the dashboard's stack. To change the install admin, update that setting.",
    });
    expect(deleteLogin).not.toHaveBeenCalled();
    expect(outsideRows()[0]![3]).toEqual({ reason: "install_admin" });
  });

  it("refuses the last admin before touching Cognito", async () => {
    countAdmins.mockResolvedValue(1);
    member({ id: "m-1", email: "only-admin@example.com", role: "admin" });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-1")).toEqual({
      ok: false,
      message: "Can't remove the last admin. Promote someone else first.",
    });
    expect(deleteLogin).not.toHaveBeenCalled();
  });

  it("keeps the membership when the re-check inside the transaction finds them the last admin", async () => {
    member({ id: "m-2", email: "second@example.com", role: "admin" });
    // Two admins when the first guard ran; one by the time the transaction looked (another admin
    // was removed in between).
    countAdmins.mockResolvedValueOnce(2).mockResolvedValueOnce(1);
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-2")).toEqual({
      ok: false,
      message:
        "The login for second@example.com was deleted, but they are now the last admin, so their membership was kept. Promote someone else first, or add them again as an admin with the same email to give them a new login.",
    });
    expect(deleteLogin).toHaveBeenCalledTimes(1);
    expect(removeRow).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      [
        "member.removed",
        "failed",
        { type: "membership", id: "m-2", label: "second@example.com" },
        { reason: "last_admin_after_login_deleted" },
      ],
    ]);
  });

  it("refuses to remove yourself, which would delete the login you are signed in with", async () => {
    member({ id: "m-self", userId: "u-admin", email: "admin@example.com", role: "admin" });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-self")).toEqual({
      ok: false,
      message: "You can't remove yourself. Ask another admin to remove you.",
    });
    expect(deleteLogin).not.toHaveBeenCalled();
  });

  it("refuses a membership from another tenant", async () => {
    member({ id: "m-x", email: "x@example.com", tenantId: "t-other" });
    const { removeMember } = await import("./actions");
    expect(await removeMember("m-x")).toEqual({ ok: false, message: "Member not found." });
    expect(deleteLogin).not.toHaveBeenCalled();
  });
});

// customer edition A, Task 13F: changeMemberRole must write the role change through writeRole,
// which opens no transaction of its own, because it already runs inside its own withTx. Aurora
// DSQL rejects a nested transaction outright, and so does makeTestDb(), but every test in this
// file mocks withTx entirely, so no real transaction runs here to be refused, which is why this
// is pinned as a plain call assertion.
describe("changeMemberRole", () => {
  it("changes a member's role by calling writeRole", async () => {
    member({ id: "m-1", email: "member@example.com", role: "viewer" });
    const { changeMemberRole } = await import("./actions");
    expect(await changeMemberRole("m-1", "editor")).toEqual({ ok: true });
    expect(writeRole).toHaveBeenCalledWith("m-1", "editor");
  });

  it("refuses to demote the install admin, compared case-insensitively, and records the refusal", async () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "Owner@Example.com");
    member({ id: "m-1", email: "owner@example.com", role: "admin" });
    const { changeMemberRole } = await import("./actions");
    expect(await changeMemberRole("m-1", "editor")).toEqual({
      ok: false,
      message:
        "owner@example.com is the install admin, set by Admin email on the dashboard's stack, so they stay an admin. To change the install admin, update that setting.",
    });
    expect(writeRole).not.toHaveBeenCalled();
    expect(outsideRows()).toEqual([
      [
        "member.role_changed",
        "failed",
        { type: "membership", id: "m-1", label: "owner@example.com" },
        { reason: "install_admin", from: "admin", to: "editor" },
      ],
    ]);
  });

  it("changes anyone else's role as before", async () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "owner@example.com");
    member({ id: "m-2", email: "bob@example.com", role: "viewer" });
    const { changeMemberRole } = await import("./actions");
    expect(await changeMemberRole("m-2", "editor")).toEqual({ ok: true });
    expect(writeRole).toHaveBeenCalledWith("m-2", "editor");
    expect(recorded()).toMatchObject({ action: "member.role_changed", detail: { from: "viewer", to: "editor" } });
  });
});
