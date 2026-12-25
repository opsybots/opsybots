// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { renderToStaticMarkup } from "react-dom/server";
import { OPS_EVENTS } from "@/lib/observability/ops-event";
import type { ReleaseCheckRow } from "@/lib/updates/release-check-repo";
import type { ReleaseIndex } from "@/lib/updates/release-index";

/**
 * The update notice (customer-edition check-in and updates spec 4.7, "The notice"): one line on every
 * (app) page for an admin, in each of its variants, rendered through the REAL notice loader. Only the
 * sources are faked (the stored release_check row and the active accounts), so this also proves what the notice never does on any page: construct an AWS
 * client, read the dashboard's stack, or decrypt a connected account.
 */

const h = vi.hoisted(() => ({
  role: "admin" as "admin" | "editor" | "viewer",
  read: vi.fn(),
  installAccountId: vi.fn(),
  resolveTenant: vi.fn(),
  listSummariesForTenant: vi.fn(),
  listForTenant: vi.fn(),
  getForTenant: vi.fn(),
  clientsFor: vi.fn(),
  liveStackSend: vi.fn(),
  readDashboardStack: vi.fn(),
}));

const RANK = { viewer: 0, editor: 1, admin: 2 } as const;
vi.mock("@/lib/auth/rbac", () => ({
  CAPABILITIES: { read: "viewer", suppress: "editor", administer: "admin" },
  hasRole: async (min: keyof typeof RANK) => RANK[h.role] >= RANK[min],
}));
// The running version the plan is made against, fixed so the index below means the same thing in
// every release of this file.
vi.mock("@/lib/agents.generated", async (io) => ({
  ...(await io<typeof import("@/lib/agents.generated")>()),
  GENERATED_DEFAULT_ARTIFACT_VERSION: "v0.42.0",
}));
vi.mock("@/lib/updates/release-check-repo", () => ({ makeReleaseCheckRepo: () => ({ read: h.read }) }));
vi.mock("@/lib/tenancy/db", () => ({ getDb: () => ({}) }));
vi.mock("@/lib/install/account-id", () => ({ installAccountId: h.installAccountId }));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant: h.resolveTenant }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({
  getAccountsRepo: () => ({
    listSummariesForTenant: h.listSummariesForTenant,
    listForTenant: h.listForTenant,
    getForTenant: h.getForTenant,
  }),
}));
vi.mock("@/lib/aws/client", async (io) => ({ ...(await io<typeof import("@/lib/aws/client")>()), clientsFor: h.clientsFor }));
vi.mock("@/lib/updates/stack-status", async (io) => ({
  ...(await io<typeof import("@/lib/updates/stack-status")>()),
  liveStackSend: h.liveStackSend,
  readDashboardStack: h.readDashboardStack,
}));

import { UpdateNotice } from "./update-notice";

const PROD = "210987654321";
const STAGING = "333344445555";

/** Two 0.x lines, 0.42 running: 0.43 is the update. */
const INDEX: ReleaseIndex = {
  updatedAt: "2026-12-01T00:00:00Z",
  lines: [
    { line: "0.43", firstReleasedOn: "2026-11-01", supportEndsOn: null, latest: "v0.43.0" },
    { line: "0.42", firstReleasedOn: "2026-10-19", supportEndsOn: null, latest: "v0.42.0" },
  ],
  releases: [
    { version: "v0.43.0", line: "0.43", releasedOn: "2026-11-01", kind: "feature", advisories: [] },
    { version: "v0.42.0", line: "0.42", releasedOn: "2026-10-19", kind: "feature", advisories: [] },
  ],
};
/** Nothing after the running version. */
const CURRENT: ReleaseIndex = { ...INDEX, releases: INDEX.releases.slice(1) };

const row = (over: Partial<ReleaseCheckRow> = {}): ReleaseCheckRow => ({
  index: INDEX,
  indexCheckedAt: new Date("2026-12-05T10:00:00Z"),
  lastError: null,
  accounts: null,
  accountsReadBy: null,
  ...over,
});
const stored = (accountId: string, lowest: string) => ({
  connectedAccountId: accountId,
  awsAccountId: accountId,
  lowest,
  readAt: "2026-12-05T09:00:00.000Z",
});
const active = (accountId: string) => ({ accountId, label: accountId, status: "active", region: "eu-west-1", enabledAgents: null, managedByStack: null });

async function render(): Promise<string> {
  const el = await UpdateNotice();
  return el ? renderToStaticMarkup(el) : "";
}

beforeEach(() => {
  for (const fn of [
    h.read,
    h.installAccountId,
    h.resolveTenant,
    h.listSummariesForTenant,
    h.listForTenant,
    h.getForTenant,
    h.clientsFor,
    h.liveStackSend,
    h.readDashboardStack,
  ]) {
    fn.mockReset();
  }
  h.role = "admin";
  // A mirrored install, so 0.x releases have a dashboard template to update to (spec 4.5).
  vi.stubEnv("AWS_REGION", "us-east-1");
  vi.stubEnv("OPSYBOTS_ARTIFACT_BUCKET", "acme-mirror");
  vi.stubEnv("OPSYBOTS_STACK_ID", "arn:aws:cloudformation:us-east-1:123456789012:stack/acme-dashboard/0f1e2d3c-4b5a-6978-8a9b-0c1d2e3f4a5b");
  h.resolveTenant.mockResolvedValue({ tenantId: "t-1", scope: { kind: "all" } });
  h.listSummariesForTenant.mockResolvedValue([active(PROD), active(STAGING)]);
  h.read.mockResolvedValue(row());
});

afterEach(() => {
  vi.unstubAllEnvs();
});

describe("with CheckForUpdates set to no", () => {
  it("shows no update from a list downloaded before checks were turned off", async () => {
    expect(await render()).toContain("v0.43.0");
    vi.stubEnv("OPSYBOTS_CHECK_FOR_UPDATES", "no");
    expect(await render()).toBe("");
  });
});

describe("UpdateNotice", () => {
  it("offers the update, linked to Settings, Updates, in the calm tone", async () => {
    const html = await render();
    expect(html).toContain("OpsyBots v0.43.0 is ready to install.");
    expect(html).not.toContain("security fixes");
    expect(html).toContain('href="/settings/updates"');
    expect(html).toContain(">Update now</a>");
    expect(html).toContain("bg-accent/5");
    expect(html).not.toContain("status-attention");
  });

  it("says when the update carries security fixes, in the attention tone", async () => {
    const security = {
      ...INDEX,
      releases: INDEX.releases.map((r) => (r.version === "v0.43.0" ? { ...r, kind: "security" as const } : r)),
    };
    h.read.mockResolvedValue(row({ index: security }));
    const html = await render();
    expect(html).toContain("OpsyBots v0.43.0 is ready to install. It includes security fixes.");
    expect(html).toContain(">Update now</a>");
    expect(html).toContain("bg-status-attention/10");
  });

  it("counts the accounts left once the dashboard is current", async () => {
    h.read.mockResolvedValue(row({ index: CURRENT, accounts: [stored(PROD, "v0.41.0"), stored(STAGING, "v0.40.0")] }));
    const html = await render();
    expect(html).toContain("Finish updating OpsyBots: 2 accounts left.");
    expect(html).toContain(">Continue</a>");
    expect(html).toContain('href="/settings/updates"');
  });

  it("shows nothing when there is nothing to update", async () => {
    h.read.mockResolvedValue(row({ index: CURRENT, accounts: [stored(PROD, "v0.42.0")] }));
    expect(await render()).toBe("");
  });

  it("renders nothing for an editor or a viewer, and reads nothing for them", async () => {
    for (const role of ["editor", "viewer"] as const) {
      h.role = role;
      expect(await render()).toBe("");
    }
    expect(h.read).not.toHaveBeenCalled();
    expect(h.listSummariesForTenant).not.toHaveBeenCalled();
  });

  it("constructs no AWS client, reads no stack or AWS account number and decrypts no account, whichever variant it shows", async () => {
    await render();
    h.read.mockResolvedValue(row({ index: CURRENT, accounts: [stored(PROD, "v0.41.0")] }));
    await render();
    expect(h.clientsFor).not.toHaveBeenCalled();
    expect(h.liveStackSend).not.toHaveBeenCalled();
    expect(h.readDashboardStack).not.toHaveBeenCalled();
    expect(h.installAccountId).not.toHaveBeenCalled();
    expect(h.listForTenant).not.toHaveBeenCalled();
    expect(h.getForTenant).not.toHaveBeenCalled();
  });

  it("never throws into the layout: a failed read renders nothing and logs the error NAME only", async () => {
    const write = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    try {
      h.read.mockRejectedValue(Object.assign(new Error("connect ECONNREFUSED dsql.example 210987654321"), { name: "DatabaseError" }));
      expect(await render()).toBe("");
      const lines = write.mock.calls.map((c) => JSON.parse(String(c[0])));
      expect(lines).toEqual([{ opsEvent: OPS_EVENTS.updatesNoticeFailed, level: "info", error: "DatabaseError" }]);
      expect(String(write.mock.calls[0]![0])).not.toContain("ECONNREFUSED");
    } finally {
      write.mockRestore();
    }
  });
});
