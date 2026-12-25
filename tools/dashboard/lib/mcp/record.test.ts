// SPDX-License-Identifier: Apache-2.0
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, it, expect, beforeAll, vi, afterEach } from "vitest";
import { eq } from "drizzle-orm";
import { DASHBOARD_ROOT } from "@/test/source-scan";
import { makeTestDb } from "@/lib/tenancy/test/db";
import type { TenancyDb } from "@/lib/tenancy/db";
import { tenants, users, auditEvents } from "@/lib/tenancy/schema";
import type { TenantContext } from "@/lib/tenancy/current-tenant";
import type { AgentAccess } from "./config";
import type { Caller } from "./accounts";
import { APPS, appName, logCall, recordRead } from "./record";

const access = {
  url: "https://api.example.com/app/mcp",
  scope: "https://api.example.com/app/mcp/findings.read",
  issuer: "https://issuer.example.com",
  metadataUrl: "https://api.example.com/app/.well-known/oauth-protected-resource",
  signInUrl: "https://signin.example.com",
  appsClientId: "apps1",
  opsAgentClientId: "ops1",
} as AgentAccess;

const prod = { id: "111122223333", label: "prod" };
const staging = { id: "222233334444", label: "staging" };
const NOW = new Date("2026-12-20T09:00:00Z");

let db: TenancyDb;
let caller: Caller;

beforeAll(async () => {
  db = await makeTestDb();
  const [t] = await db.insert(tenants).values({ name: "Acme" }).returning();
  const [u] = await db
    .insert(users)
    .values({ cognitoSub: "sub-1", email: "alice@example.com" })
    .returning();
  caller = {
    tenant: {
      tenantId: t!.id,
      name: "Acme",
      userId: u!.id,
      email: "alice@example.com",
      role: "editor",
    } as TenantContext,
    clientId: "apps1",
    sourceIp: "203.0.113.7",
  };
});

const rows = () => db.select().from(auditEvents).where(eq(auditEvents.action, "agent_app.read_findings"));

describe("recordRead", () => {
  it("writes one row per person, app, account and UTC day, however many calls", async () => {
    const day = new Date("2026-12-20T09:00:00Z");
    await Promise.all([1, 2, 3].map(() => recordRead(caller, access, prod, day, db)));
    expect(await rows()).toHaveLength(1);
    await recordRead({ ...caller, clientId: "ops1" }, access, prod, day, db);
    await recordRead(caller, access, staging, day, db);
    await recordRead(caller, access, prod, new Date("2026-12-21T00:00:01Z"), db);
    expect(await rows()).toHaveLength(4);
  });

  it("describes the read in the row", async () => {
    const r = (await rows()).find((x) => x.detail && (x.detail as { clientId: string }).clientId === "ops1")!;
    expect(r.actorEmail).toBe("alice@example.com");
    expect(r.actorRole).toBe("editor");
    expect(r.outcome).toBe("success");
    expect(r.targetType).toBe("connected_account");
    expect(r.targetId).toBe("111122223333");
    expect(r.targetLabel).toBe("prod");
    expect(r.sourceIp).toBe("203.0.113.7");
    expect(r.detail).toEqual({ app: "AWS Ops Agent", clientId: "ops1" });
    expect(r.id).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-8[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  });

  it("does not throw when the database does", async () => {
    const brokenDb = {
      transaction: () => {
        throw new Error("down");
      },
    } as unknown as TenancyDb;
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    await expect(recordRead(caller, access, prod, NOW, brokenDb)).resolves.toBeUndefined();
    expect(String(spy.mock.calls[0]![0])).toContain("audit_write_failed");
    spy.mockRestore();
  });
});

describe("appName", () => {
  it.each([
    ["ops1", "AWS Ops Agent"],
    ["https://claude.ai/oauth/claude-code-client-metadata", "Claude Code"],
    ["https://claude.ai/oauth/mcp-oauth-client-metadata", "Claude"],
    ["https://vscode.dev/oauth/client-metadata.json", "VS Code"],
    ["https://chatgpt.com/oauth/codex/client.json", "Codex"],
    ["https://chatgpt.com/oauth/codex/my-server/client.json", "Codex"],
    ["apps1", "an AI agent"],
    ["https://chatgpt.com/oauth/codex/a/b/client.json", "an AI agent"],
    ["https://chatgpt.com/oauth/codex//client.json", "an AI agent"],
    ["https://chatgpt.com/oauth/codex/x/client.json?y", "an AI agent"],
    ["https://claude.ai/oauth/claude-code-client-metadata?x", "an AI agent"],
  ])("names %s as %s", (clientId, name) => expect(appName(clientId, access)).toBe(name));
});

describe("the apps the template lets sign in", () => {
  /** The `URLPatterns` of the template's AgentAppsPolicy. */
  function allowedPatterns(): string[] {
    const template = join(DASHBOARD_ROOT, "..", "..", "cloudformation", "opsybots-dashboard.yaml");
    const lines = readFileSync(template, "utf8").split("\n");
    const start = lines.indexOf("  AgentAppsPolicy:");
    expect(start, "the template has an AgentAppsPolicy").toBeGreaterThan(-1);
    const length = lines.slice(start + 1).findIndex((l) => /^ {0,2}[^\s#]/.test(l));
    const policy = lines.slice(start + 1, start + 1 + length);
    const list = policy.slice(policy.indexOf("      URLPatterns:") + 1);
    return list.flatMap((l) => /^ {8}- (\S+)$/.exec(l)?.[1] ?? []);
  }
  // A `*` in a pattern stands for one path segment, as the Codex entry in APPS reads it.
  const addresses = allowedPatterns().map((p) => p.replace("*", "my-server"));

  it("reads the list", () => expect(addresses.length).toBeGreaterThan(0));

  it.each(addresses)("has a name in APPS for %s", (address) => {
    expect(appName(address, access)).not.toBe("an AI agent");
  });

  it.each(APPS)("allows $name, which APPS names", ({ address }) => {
    expect(addresses.filter((a) => address.test(a))).not.toEqual([]);
  });
});

describe("logCall", () => {
  afterEach(() => vi.restoreAllMocks());

  it("writes one line with the names and ids only", () => {
    const spy = vi.spyOn(process.stderr, "write").mockImplementation(() => true);
    logCall({ tool: "list_findings", caller, accountId: "111122223333", ms: 12, result: "ok" });
    expect(spy).toHaveBeenCalledTimes(1);
    expect(JSON.parse(String(spy.mock.calls[0]![0]))).toEqual({
      opsEvent: "agent_tool_call",
      level: "info",
      tool: "list_findings",
      userId: caller.tenant.userId,
      clientId: "apps1",
      accountId: "111122223333",
      ms: 12,
      result: "ok",
    });
  });
});
