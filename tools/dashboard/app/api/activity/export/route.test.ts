// SPDX-License-Identifier: Apache-2.0
import { describe, it, expect, vi, beforeEach } from "vitest";
import { Forbidden } from "@/lib/auth/errors";

const requireRole = vi.fn();
const resolveTenant = vi.fn();
const listForTenantWithAuth = vi.fn();

vi.mock("@/lib/auth/rbac", () => ({ requireRole: (...a: unknown[]) => requireRole(...a) }));
vi.mock("@/lib/tenancy/current-tenant", () => ({
  resolveTenant: (...a: unknown[]) => resolveTenant(...a),
}));
vi.mock("@/lib/audit/audit-repo", () => ({
  getAuditRepo: () => ({ listForTenantWithAuth: (...a: unknown[]) => listForTenantWithAuth(...a) }),
}));

const { GET } = await import("@/app/api/activity/export/route");
const { NoAccessError } = await import("@/lib/auth/errors");

// Mirrors route.ts's own MAX_ROWS. Kept here rather than exported from the route module: Next's
// App Router route handlers only recognize a fixed set of exports (HTTP verbs plus config like
// `dynamic`), so this stays a local literal instead, matching how the CSV-level tests calibrate to
// the module they test rather than importing a shared constant.
const MAX_ROWS = 10_000;

function tenant(tenantId = "t-1") {
  return { tenantId };
}

function ev(over: Record<string, unknown> = {}) {
  return {
    id: "e-1",
    tenantId: "t-1",
    actorUserId: "u-1",
    actorEmail: "a@example.com",
    actorRole: "admin",
    action: "member.removed",
    outcome: "success",
    targetType: "membership",
    targetId: "m-1",
    targetLabel: "b@example.com",
    detail: {},
    sourceIp: "203.0.113.7",
    createdAt: new Date("2026-08-29T10:00:00.000Z"),
    ...over,
  };
}

function evN(n: number) {
  return Array.from({ length: n }, (_, i) => ev({ id: `e-${i}` }));
}

function req(qs = "") {
  return new Request(`https://dash.example.com/api/activity/export${qs}`);
}

describe("GET /api/activity/export", () => {
  beforeEach(() => {
    requireRole.mockReset().mockResolvedValue(undefined);
    resolveTenant.mockReset().mockResolvedValue(tenant());
    listForTenantWithAuth.mockReset().mockResolvedValue([]);
  });

  it("refuses a non-admin caller and never touches the repo", async () => {
    requireRole.mockRejectedValue(new Forbidden());
    const res = await GET(req());
    expect(res.status).toBe(403);
    expect(listForTenantWithAuth).not.toHaveBeenCalled();
  });

  it("answers cleanly for an authenticated user with no tenant membership", async () => {
    requireRole.mockRejectedValue(new NoAccessError());
    const res = await GET(req());
    expect(res.status).toBe(404);
    expect(listForTenantWithAuth).not.toHaveBeenCalled();
  });

  // The same answer when it is resolveTenant that finds no membership, not the role check.
  it("answers cleanly when the tenant itself does not resolve, and never touches the repo", async () => {
    resolveTenant.mockRejectedValue(new NoAccessError("user has no tenant membership"));
    const res = await GET(req());
    expect(res.status).toBe(404);
    expect(listForTenantWithAuth).not.toHaveBeenCalled();
  });

  it("scopes the query to the caller's own resolved tenant", async () => {
    resolveTenant.mockResolvedValue(tenant("t-42"));
    await GET(req());
    expect(listForTenantWithAuth).toHaveBeenCalledWith("t-42", expect.anything());
  });

  // The core Task 10 regression: filtering moved into SQL (Task 8), so the export must pass the
  // outcome/category/actor query params straight into listForTenantWithAuth's opts rather than
  // fetching a page and filtering it in memory, which would silently under-report a compliance
  // artifact.
  it("passes outcome/category/actor query params through to the repo's SQL filter", async () => {
    await GET(req("?outcome=denied&category=posture&actor=a%40example.com"));
    expect(listForTenantWithAuth).toHaveBeenCalledWith(
      "t-1",
      expect.objectContaining({ outcome: "denied", category: "posture", actorEmail: "a@example.com" }),
    );
  });

  it("ignores an invalid outcome or category rather than passing it through or 500ing", async () => {
    const res = await GET(req("?outcome=bogus&category=nope"));
    expect(res.status).toBe(200);
    const opts = listForTenantWithAuth.mock.calls[0]![1] as Record<string, unknown>;
    expect(opts.outcome).toBeUndefined();
    expect(opts.category).toBeUndefined();
  });

  it("omits an unset filter rather than passing an empty string", async () => {
    await GET(req());
    const opts = listForTenantWithAuth.mock.calls[0]![1] as Record<string, unknown>;
    expect(opts.outcome).toBeUndefined();
    expect(opts.category).toBeUndefined();
    expect(opts.actorEmail).toBeUndefined();
  });

  it("emits a CSV attachment with the expected headers and body", async () => {
    listForTenantWithAuth.mockResolvedValue([ev()]);
    const res = await GET(req());
    expect(res.headers.get("content-type")).toBe("text/csv;charset=utf-8");
    expect(res.headers.get("content-disposition")).toContain("attachment");
    expect(res.headers.get("content-disposition")).toContain(".csv");
    expect(res.headers.get("cache-control")).toBe("no-store");
    const csv = await res.text();
    expect(csv).toContain("timestamp,actor,action,outcome,target");
    expect(csv).toContain("member.removed");
  });

  it("answers 500 without leaking internals on an unexpected repo failure", async () => {
    listForTenantWithAuth.mockRejectedValue(new Error("db exploded"));
    const res = await GET(req());
    expect(res.status).toBe(500);
    const body = await res.text();
    expect(body).not.toContain("db exploded");
  });

  // A silent row cap on a compliance export is the same "looks complete,
  // isn't" failure mode as filtering after LIMIT. These pin both branches, plus the fetch-one-extra
  // mechanism that makes the branches distinguishable at all.
  describe("truncation notice", () => {
    it("always asks the repo for one row past the cap, so it can tell 'exactly at the cap' from 'more exist'", async () => {
      await GET(req());
      const opts = listForTenantWithAuth.mock.calls[0]![1] as Record<string, unknown>;
      expect(opts.limit).toBe(MAX_ROWS + 1);
    });

    it("appends no truncation notice when the result fits within the cap", async () => {
      listForTenantWithAuth.mockResolvedValue([ev()]);
      const res = await GET(req());
      const csv = await res.text();
      expect(csv).not.toContain("NOTICE");
      expect(csv).not.toContain("truncated");
    });

    it("appends no truncation notice when the result lands EXACTLY at the cap (nothing was dropped)", async () => {
      listForTenantWithAuth.mockResolvedValue(evN(MAX_ROWS));
      const res = await GET(req());
      const csv = await res.text();
      expect(csv).not.toContain("NOTICE");
      const lines = csv.trim().split("\n");
      expect(lines).toHaveLength(1 + MAX_ROWS); // header + every row, no notice
    });

    it("appends an unmistakable truncation notice when more rows exist beyond the cap", async () => {
      listForTenantWithAuth.mockResolvedValue(evN(MAX_ROWS + 1));
      const res = await GET(req());
      const csv = await res.text();
      const lines = csv.trim().split("\n");
      // header + MAX_ROWS data rows (never MAX_ROWS + 1: the probe row is trimmed back off) + 1 notice row
      expect(lines).toHaveLength(1 + MAX_ROWS + 1);
      const notice = lines[lines.length - 1]!;
      expect(notice.startsWith("NOTICE,,,,")).toBe(true);
      expect(notice).toContain("truncated");
    });
  });
});

// The export holds exactly what the Activity page shows: every untenanted row, and the IP column.
describe("GET /api/activity/export, rows and columns", () => {
  beforeEach(() => {
    requireRole.mockReset().mockResolvedValue(undefined);
    resolveTenant.mockReset().mockResolvedValue(tenant());
    listForTenantWithAuth.mockReset().mockResolvedValue([ev()]);
  });

  it("asks the repo for every untenanted row too", async () => {
    await GET(req());
    expect(listForTenantWithAuth).toHaveBeenCalledWith(
      "t-1",
      expect.objectContaining({ includeUntenanted: true }),
    );
  });

  it("writes the source IP as a sixth column", async () => {
    const csv = await (await GET(req())).text();
    expect(csv).toContain("timestamp,actor,action,outcome,target,source_ip");
    expect(csv).toContain("b@example.com,203.0.113.7");
  });

  it("keeps the truncation notice as wide as the header", async () => {
    listForTenantWithAuth.mockResolvedValue(evN(MAX_ROWS + 1));
    const lines = (await (await GET(req())).text()).trim().split("\n");
    const notice = lines[lines.length - 1]!;
    expect(notice.startsWith("NOTICE,,,,")).toBe(true);
    expect(notice.split(",")).toHaveLength(6);
  });
});
