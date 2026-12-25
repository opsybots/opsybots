// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach, afterEach } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { OPS_EVENTS } from "@/lib/observability/ops-event";

// vi.hoisted, not a plain top-level const: page.test.ts also statically imports OPS_EVENTS from
// this same module, which resolves the mock factory eagerly, before an ordinary const below this
// line would have run (the module's own body executes only after its imports settle).
const { logOpsInfo } = vi.hoisted(() => ({ logOpsInfo: vi.fn() }));
vi.mock("@/lib/observability/ops-event", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/lib/observability/ops-event")>()),
  logOpsInfo,
}));

/**
 * /members. The client component is replaced by a stub that captures its props, so these tests pin
 * exactly what the server hands the UI; the UI has its own render test
 * (customer-members-client.test.ts).
 */

let customerProps: unknown;
vi.mock("./customer-members-client", () => ({
  CustomerMembersClient: (props: unknown) => {
    customerProps = props;
    return null;
  },
}));
vi.mock("next/navigation", () => ({
  redirect: (to: string) => {
    throw new Error(`REDIRECT ${to}`);
  },
}));

vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: async () => ({ tenantId: "t-1", userId: "u-1", role: "admin" }),
}));

const MEMBERS = [
  { membershipId: "m-1", userId: "u-1", email: "owner@example.com", name: null, role: "admin", scoped: false, createdAt: new Date("2026-09-01T00:00:00Z") },
  { membershipId: "m-2", userId: "u-2", email: "Bob@Example.com", name: "Bob", role: "viewer", scoped: false, createdAt: new Date("2026-09-02T00:00:00Z") },
  { membershipId: "m-3", userId: "u-3", email: "carol@example.com", name: null, role: "editor", scoped: true, createdAt: new Date("2026-09-03T00:00:00Z") },
];
let members: typeof MEMBERS;
const pendingEmails = vi.fn(async (): Promise<Set<string>> => new Set(["bob@example.com"]));
const getCognitoAdmin = vi.fn(() => ({ pendingEmails }));

vi.mock("@/lib/tenancy/memberships-repo", () => ({
  getMembershipsRepo: () => ({ listForTenant: async () => members }),
}));
vi.mock("@/lib/tenancy/scopes-repo", () => ({
  getScopesRepo: () => ({
    listAccountIdsForMembership: async (id: string) => (id === "m-3" ? ["111111111111"] : []),
  }),
}));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({ listOptionsForTenant: async () => [{ accountId: "111111111111", label: "prod" }] }),
}));
vi.mock("@/lib/people/cognito-admin", () => ({ getCognitoAdmin }));

const named = (name: string) => Object.assign(new Error(name), { name });

async function render(): Promise<string> {
  const { default: MembersPage } = await import("./page");
  return renderToStaticMarkup(await MembersPage());
}

beforeEach(() => {
  // Restores each vi.fn's original implementation and drops unconsumed once-values.
  vi.resetAllMocks();
  customerProps = undefined;
  members = MEMBERS;
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("/members", () => {
  it("hands the member list to Add member, flagging who is waiting to sign in and the install admin", async () => {
    vi.stubEnv("OPSYBOTS_INSTALL_ADMIN_EMAIL", "Owner@Example.com");
    await render();
    expect(customerProps).toEqual({
      members: [
        { membershipId: "m-1", email: "owner@example.com", name: null, role: "admin", scoped: false, accountIds: [], waitingForSignIn: false, installAdmin: true, self: true },
        { membershipId: "m-2", email: "Bob@Example.com", name: "Bob", role: "viewer", scoped: false, accountIds: [], waitingForSignIn: true, installAdmin: false, self: false },
        { membershipId: "m-3", email: "carol@example.com", name: null, role: "editor", scoped: true, accountIds: ["111111111111"], waitingForSignIn: false, installAdmin: false, self: false },
      ],
      accountOptions: [{ accountId: "111111111111", label: "prod" }],
      agentAccess: false,
    });
  });

  it("tells the list whether agent access is on, so a reset's warning names agents only then", async () => {
    vi.stubEnv("OPSYBOTS_MCP_URL", "https://abc123.execute-api.us-east-1.amazonaws.com/app/mcp");
    vi.stubEnv("OPSYBOTS_MCP_SIGN_IN_URL", "https://opsybots-abc123.auth.us-east-1.amazoncognito.com");
    vi.stubEnv("OPSYBOTS_MCP_APPS_CLIENT_ID", "apps");
    vi.stubEnv("OPSYBOTS_MCP_OPS_AGENT_CLIENT_ID", "ops");
    vi.stubEnv("COGNITO_REGION", "us-east-1");
    vi.stubEnv("COGNITO_USER_POOL_ID", "us-east-1_TestPool");
    await render();
    expect((customerProps as { agentAccess: boolean }).agentAccess).toBe(true);
  });

  it("shows no /billing link and no invitations", async () => {
    const out = await render();
    expect(out).toContain("Add teammates and manage their roles.");
    expect(out).not.toContain("/billing");
    expect(out).not.toContain("Subscribe");
    expect(out).not.toContain("Invite");
  });

  it("still renders when Cognito cannot be read, showing nobody as waiting to sign in, and emits an info marker", async () => {
    pendingEmails.mockRejectedValueOnce(named("AccessDeniedException"));
    await render();
    const props = customerProps as { members: Array<{ waitingForSignIn: boolean }> };
    expect(props.members.map((m) => m.waitingForSignIn)).toEqual([false, false, false]);
    expect(logOpsInfo).toHaveBeenCalledWith(OPS_EVENTS.membersLoginStatusUnavailable, {
      errorName: "AccessDeniedException",
    });
  });
});
