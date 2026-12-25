// SPDX-License-Identifier: Apache-2.0
import { resolve } from "node:path";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { Forbidden, NoAccessError } from "@/lib/auth/errors";
import type { Role } from "@/lib/auth/roles";
import type { TenancyDb } from "@/lib/tenancy/db";
import {
  auditEvents,
  connectedAccounts,
  membershipAccountScopes,
  memberships,
  tenants,
  users,
} from "@/lib/tenancy/schema";
import { makeTestDb } from "@/lib/tenancy/test/db";
import { DASHBOARD_ROOT, exportedActions, isServerActionFile, toDashboardRelative, walk } from "@/test/source-scan";

/**
 * WHO GETS IN (open source v2 design, section 3, "The one real danger").
 *
 * `requireTenantAccess` once did two jobs: the license lock and the membership check. The lock went;
 * these tests hold the membership check, the role check and the account scope in place for every way
 * in: pages, server actions and both CSV exports. They run the real guard, tenant and scope code
 * against a real (PGlite) database, so only the session is made up.
 *
 * Agent access has the same tests beside its own code: lib/mcp/http.test.ts, "the login" (no
 * membership, a member removed, a scope narrowed), and lib/mcp/accounts.test.ts.
 */

const { getSession, live, cookieStore } = vi.hoisted(() => ({
  getSession: vi.fn(),
  live: { db: null as unknown },
  cookieStore: new Map<string, string>(),
}));
vi.mock("@/lib/auth/session", () => ({ getSession }));
vi.mock("next/headers", () => ({
  cookies: async () => ({
    get: (name: string) => (cookieStore.has(name) ? { name, value: cookieStore.get(name) } : undefined),
    set: (name: string, value: string) => void cookieStore.set(name, value),
    delete: (name: string) => void cookieStore.delete(name),
  }),
  headers: async () => new Headers(),
}));
vi.mock("next/cache", () => ({ revalidatePath: vi.fn(), revalidateTag: vi.fn() }));
vi.mock("@/lib/tenancy/db", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/db")>()),
  getDb: () => live.db as TenancyDb,
}));
vi.mock("@/lib/tenancy/crypto", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/tenancy/crypto")>()),
  kmsCrypto: {
    encrypt: async (s: string) => Buffer.from(s, "utf8"),
    decrypt: async (b: Uint8Array) => Buffer.from(b).toString("utf8"),
  },
}));
const gatherLatestFindings = vi.hoisted(() => vi.fn());
vi.mock("@/lib/findings-source", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/findings-source")>()),
  gatherLatestFindings,
  gatherSuppressions: async () => ({}),
}));

import { requireTenantAccess } from "./guard";
import { requireRole } from "@/lib/auth/rbac";
import { SELECTED_ACCOUNT_COOKIE } from "@/lib/multiaccount/cookie";
import { resolveRequestContext } from "@/lib/tenancy/request-context";

const GRANTED = "111122223333";
const HIDDEN = "444455556666";

let db: TenancyDb;

async function account(tenantId: string, accountId: string): Promise<string> {
  const [row] = await db
    .insert(connectedAccounts)
    .values({
      tenantId,
      accountId,
      label: accountId,
      roleArn: `arn:aws:iam::${accountId}:role/opsybots-dashboard-reader`,
      externalIdCipher: Buffer.from("ext-id"),
      region: "us-east-1",
      resourcePrefix: "opsybots",
      status: "active",
    })
    .returning();
  return row!.id;
}

/** Signs in as a member with `role`, or as a known user with no membership when `role` is null. */
async function signInAs(role: Role | null, opts: { grant?: string[] } = {}): Promise<void> {
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const ids = new Map([[HIDDEN, await account(t!.id, HIDDEN)], [GRANTED, await account(t!.id, GRANTED)]]);
  const [u] = await db.insert(users).values({ cognitoSub: "sub-1", email: "sam@example.com" }).returning();
  if (role) {
    const [m] = await db
      .insert(memberships)
      .values({ tenantId: t!.id, userId: u!.id, role, scoped: opts.grant !== undefined })
      .returning();
    for (const id of opts.grant ?? []) {
      await db.insert(membershipAccountScopes).values({ membershipId: m!.id, connectedAccountId: ids.get(id)! });
    }
  }
  getSession.mockResolvedValue({ sub: "sub-1", email: "sam@example.com" });
}

/** Where a call sent the browser, or null when it threw something that is not a redirect. */
function redirectedTo(error: unknown): string | null {
  const digest = (error as { digest?: unknown } | null)?.digest;
  return typeof digest === "string" && digest.startsWith("NEXT_REDIRECT;") ? digest.split(";")[2]! : null;
}

beforeEach(async () => {
  db = await makeTestDb();
  live.db = db;
  cookieStore.clear();
  getSession.mockReset().mockResolvedValue(null);
  gatherLatestFindings.mockReset().mockResolvedValue([]);
});

const OUTSIDERS: [string, () => Promise<void>][] = [
  ["someone signed out", async () => {}],
  ["someone signed in with no membership", () => signInAs(null)],
];

describe("pages (the (app) layout's gate)", () => {
  it.each(OUTSIDERS)("sends %s to /no-access", async (_name, arrange) => {
    await arrange();
    const error = await requireTenantAccess().then(
      () => null,
      (e: unknown) => e,
    );
    expect(redirectedTo(error)).toBe("/no-access");
  });

  it.each(["viewer", "editor", "admin"] as const)("lets a %s in", async (role) => {
    await signInAs(role);
    await expect(requireTenantAccess()).resolves.toBeUndefined();
  });

  it("does not make a viewer an admin", async () => {
    await signInAs("viewer");
    await expect(requireRole("viewer")).resolves.toBeUndefined();
    await expect(requireRole("editor")).rejects.toBeInstanceOf(Forbidden);
    await expect(requireRole("admin")).rejects.toBeInstanceOf(Forbidden);
  });
});

/** Every server action in the signed-in part of the app, found by reading the source. */
const ACTIONS: [string, string][] = (() => {
  const files: string[] = [];
  walk(resolve(DASHBOARD_ROOT, "app/(app)"), files);
  return files
    .filter(isServerActionFile)
    .map(toDashboardRelative)
    .sort()
    .flatMap((rel) => exportedActions(rel).map((name): [string, string] => [rel, name]));
})();

const load = async (rel: string): Promise<Record<string, (...args: unknown[]) => Promise<unknown>>> =>
  import(/* @vite-ignore */ resolve(DASHBOARD_ROOT, rel));

/**
 * The three actions that act only on the caller's own cookie or login, so they answer an outsider with
 * their own "no" instead of a gate. For any other action a "no" proves nothing: it may only mean that
 * these made-up arguments did not parse.
 */
const OWN_LOGIN_ONLY = new Set(["disconnectAgents", "changeMyPassword", "disableMyTotp"]);

/** What an outsider got: a redirect to /no-access, a NoAccessError, or an answer that says no. */
async function refusal(call: () => Promise<unknown>): Promise<string> {
  try {
    const answer = (await call()) as { ok?: unknown; error?: unknown } | null;
    // disconnectAgents only ever acts on the caller's own cookie, and answers with { error }.
    const no = answer?.ok === false || typeof answer?.error === "string";
    return no ? "said no" : `ANSWERED ${JSON.stringify(answer)}`;
  } catch (e) {
    if (redirectedTo(e) === "/no-access") return "/no-access";
    return e instanceof NoAccessError ? "NoAccessError" : `THREW ${String(e)}`;
  }
}

describe("server actions, which run before any layout", () => {
  it("found them", () => {
    expect(ACTIONS.length).toBeGreaterThan(35);
  });

  describe.each(OUTSIDERS)("called by %s", (_who, arrange) => {
    it.each(ACTIONS)("%s %s refuses, and changes nothing", async (rel, name) => {
      await arrange();
      const before = await db.select().from(connectedAccounts);
      const action = (await load(rel))[name]!;
      const got = await refusal(() => action(GRANTED, "security-scanner", "x"));
      expect(["/no-access", "NoAccessError", ...(OWN_LOGIN_ONLY.has(name) ? ["said no"] : [])]).toContain(got);
      expect(await db.select().from(connectedAccounts)).toEqual(before);
      // An outsider has no tenant to record against, so any row would be one written for somebody else's.
      expect(await db.select().from(auditEvents)).toEqual([]);
    });
  });

  /** The lowest role each action answers. A new action fails here until its role is written down. */
  const LOWEST_ROLE: Record<string, Role> = {
    checkConnection: "admin",
    checkBedrockAccess: "admin",
    slackChannelsFor: "admin",
    renameConnection: "admin",
    removePending: "admin",
    startTeardown: "admin",
    confirmTeardown: "admin",
    cancelTeardown: "admin",
    triggerRun: "editor",
    pollForNewRun: "editor",
    setAgentPaused: "editor",
    startUpgrade: "admin",
    recheckUpgrade: "admin",
    startDisconnect: "admin",
    confirmDisconnect: "admin",
    cancelDisconnect: "admin",
    setRuleCadence: "editor",
    startReconfigure: "admin",
    recheckReconfigure: "admin",
    startOnboarding: "admin",
    startExistingConnect: "admin",
    saveSuppressions: "editor",
    addSuppression: "editor",
    getFindingDetail: "viewer",
    loadMoreFindings: "viewer",
    changeMemberRole: "admin",
    addMember: "admin",
    resendLogin: "admin",
    resetPassword: "admin",
    removeMember: "admin",
    setMemberScope: "admin",
    requestReportRegenerate: "editor",
    pollReportRegenerate: "editor",
    disconnectAgents: "viewer",
    setMyWeeklyEmail: "viewer",
    saveSlackChannel: "admin",
    removeSlackChannel: "admin",
    testSlackChannel: "admin",
    updateDisplayName: "viewer",
    changeMyPassword: "viewer",
    disableMyTotp: "viewer",
    checkNowAction: "admin",
    recheckAccountAction: "admin",
    renameWorkspace: "admin",
  };
  it("every action's lowest role is written down", () => {
    expect(ACTIONS.map(([, name]) => name).sort()).toEqual(Object.keys(LOWEST_ROLE).sort());
  });

  /** Arguments that parse, for the actions that read their input before they check the role. */
  const entry = { finding_id: "f-1", mode: "ack", reason: "known", added_by: "sam", added_at: "2026-12-24" };
  const VALID_INPUT: Record<string, unknown> = {
    startOnboarding: {
      accountId: "777788889999",
      label: "New",
      launchRegion: "us-east-1",
      scanRegions: "us-east-1",
      agents: ["security-scanner"],
    },
    startExistingConnect: {
      accountId: "777788889999",
      label: "New",
      region: "us-east-1",
      stackName: "opsybots",
      resourcePrefix: "opsybots",
    },
    saveSuppressions: { agent_id: "security-scanner", account_id: null, doc: { version: 1, suppressions: [entry] } },
    addSuppression: { agent_id: "security-scanner", account_id: null, entry },
  };

  // Two polls tell a refused caller "nothing yet", exactly what they tell anyone while they wait, so
  // their answer cannot show which it was.
  const SAME_ANSWER = new Set(["pollForNewRun", "pollReportRegenerate"]);
  const BELOW = { editor: "viewer", admin: "editor" } as const;
  const RESTRICTED = ACTIONS.flatMap(([rel, name]) => {
    const lowest = LOWEST_ROLE[name];
    if (!lowest || lowest === "viewer" || SAME_ANSWER.has(name)) return [];
    return [[name, BELOW[lowest], lowest, rel] as const];
  });

  it.each(RESTRICTED)("%s refuses %s: it needs %s", async (name, below, _lowest, rel) => {
    await signInAs(below);
    const before = await db.select().from(connectedAccounts);
    const action = (await load(rel))[name]!;
    const answer = await action(VALID_INPUT[name] ?? GRANTED, "security-scanner", "x").catch((e: unknown) => {
      if (e instanceof Forbidden) return { message: e.message };
      throw e;
    });
    // slackChannelsFor answers null; an admin gets a list for this account, empty or not.
    if (name === "slackChannelsFor") expect(answer).toBeNull();
    else expect(JSON.stringify(answer)).toMatch(/Admins only\.|Editors only\.|requires an admin role\.|don't have permission/);
    expect(await db.select().from(connectedAccounts)).toEqual(before);
    const outcomes = (await db.select().from(auditEvents)).map((row) => row.outcome);
    expect(outcomes.filter((outcome) => outcome !== "denied")).toEqual([]);
  });

  it("slackChannelsFor answers an admin, so the null above is the refusal", async () => {
    await signInAs("admin");
    const { slackChannelsFor } = await import("@/app/(app)/accounts/actions");
    expect(await slackChannelsFor(GRANTED)).toEqual({ posting: [], notWorking: [] });
  });
});

describe("the CSV exports, which check for themselves", () => {
  const request = (path: string) => new Request(`https://dashboard.example.com${path}`);
  const EXPORTS: [string, () => Promise<{ GET(r: Request): Promise<Response> }>][] = [
    ["/api/findings/export", () => import("@/app/api/findings/export/route")],
    ["/api/activity/export", () => import("@/app/api/activity/export/route")],
  ];

  describe.each(EXPORTS)("%s", (path, route) => {
    it.each(OUTSIDERS)("gives %s nothing", async (_name, arrange) => {
      await arrange();
      const res = await (await route()).GET(request(path));
      expect(res.status).toBe(404);
      expect(await res.text()).toBe("Not found.");
      expect(gatherLatestFindings).not.toHaveBeenCalled();
    });

    it("answers an admin", async () => {
      await signInAs("admin");
      expect((await (await route()).GET(request(path))).status).toBe(200);
    });
  });

  it("the activity log is for admins only", async () => {
    await signInAs("viewer");
    const { GET } = await import("@/app/api/activity/export/route");
    expect((await GET(request("/api/activity/export"))).status).toBe(403);
  });

  it("the findings export never reads an account outside the member's scope, whatever the cookie says", async () => {
    await signInAs("viewer", { grant: [GRANTED] });
    cookieStore.set(SELECTED_ACCOUNT_COOKIE, HIDDEN);
    const { GET } = await import("@/app/api/findings/export/route");
    expect((await GET(request("/api/findings/export"))).status).toBe(200);
    expect(gatherLatestFindings).toHaveBeenCalledTimes(1);
    expect(gatherLatestFindings.mock.calls[0]![0]).toMatchObject({ accountId: GRANTED });
  });
});

describe("the account a page reads", () => {
  it("is one the member was granted, even when the cookie names another", async () => {
    await signInAs("editor", { grant: [GRANTED] });
    cookieStore.set(SELECTED_ACCOUNT_COOKIE, HIDDEN);
    expect((await resolveRequestContext()).accountId).toBe(GRANTED);
  });

  it("is none at all for a member granted nothing", async () => {
    await signInAs("editor", { grant: [] });
    cookieStore.set(SELECTED_ACCOUNT_COOKIE, HIDDEN);
    expect((await resolveRequestContext()).accountId).toBeNull();
  });
});
