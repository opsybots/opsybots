// SPDX-License-Identifier: Apache-2.0
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { NoAccessError } from "@/lib/auth/errors";
import { aggregateFindings, applyFilters, findingsByIds } from "@/lib/all-findings";
import { FINDING_IDS_PARAM, parseFindingIds } from "@/lib/brief-actions";
import { parseFindingFilters } from "@/lib/findings-filter-url";
import type { AgentRun, Finding } from "@/lib/schema/findings";
import { overlaySuppressions } from "@/lib/suppression-overlay";

const { resolveTenant, listOptionsForTenant, setSelectedAccount } = vi.hoisted(() => ({
  resolveTenant: vi.fn(),
  listOptionsForTenant: vi.fn(),
  setSelectedAccount: vi.fn(),
}));
vi.mock("@/lib/tenancy/current-tenant", () => ({ resolveTenant }));
vi.mock("@/lib/tenancy/accounts-repo", () => ({ getAccountsRepo: () => ({ listOptionsForTenant }) }));
vi.mock("@/lib/multiaccount/select-action", () => ({ setSelectedAccount }));

import { GET } from "./route";

const BARE = "https://abc123.execute-api.us-east-1.amazonaws.com";
const SCOPE = { kind: "all" };
const open = (qs: string) => GET(new NextRequest(`${BARE}/app/api/findings/open?${qs}`));

beforeEach(() => {
  vi.stubEnv("APP_BASE_URL", "https://dash.example.com/app");
  resolveTenant.mockReset().mockResolvedValue({ tenantId: "t1", scope: SCOPE });
  listOptionsForTenant.mockReset().mockResolvedValue([{ accountId: "111122223333", label: "Prod" }]);
  setSelectedAccount.mockReset();
});
afterEach(() => vi.unstubAllEnvs());

describe("GET /api/findings/open", () => {
  it("selects a visible account, then redirects to the finding on the request's host", async () => {
    const res = await open("account=111122223333&finding=f-1");
    expect(res.status).toBe(307);
    expect(res.headers.get("location")).toBe(`${BARE}/app/findings?ids=f-1&showSuppressed=1`);
    expect(listOptionsForTenant).toHaveBeenCalledWith("t1", SCOPE);
    expect(setSelectedAccount).toHaveBeenCalledTimes(1);
    expect(setSelectedAccount).toHaveBeenCalledWith("111122223333");
  });

  it.each(["//evil.com", "https://evil.com/x", "a&account=999988887777", "a#b", "../../login", "x".repeat(5000)])(
    "keeps the redirect on the findings page for a hostile finding value: %s",
    async (finding) => {
      const res = await open(new URLSearchParams({ account: "111122223333", finding }).toString());
      expect(res.status).toBe(307);
      const to = new URL(res.headers.get("location")!);
      expect(to.origin).toBe(BARE);
      expect(to.pathname).toBe("/app/findings");
      expect(to.hash).toBe("");
      expect([...to.searchParams]).toEqual([
        ["ids", finding],
        ["showSuppressed", "1"],
      ]);
      expect(setSelectedAccount).toHaveBeenCalledTimes(1);
      expect(setSelectedAccount).toHaveBeenCalledWith("111122223333");
    },
  );

  it("shows the finding's row even when it is accepted, with the page's own scope and filters", async () => {
    const finding = (finding_id: string) =>
      ({
        finding_id,
        severity: "high",
        title: finding_id,
        resource: { type: "t", ids: ["r"], region: "us-east-1" },
        recommendation: { summary: "s", confidence: "high", action_type: "manual_review" },
        tags: [],
        metadata: null,
      }) as unknown as Finding;
    const run = {
      run_id: "r1",
      scope: { aws_region: "us-east-1" },
      findings: [finding("f-1"), finding("f-2")],
    } as unknown as AgentRun;
    const accepted = { finding_id: "f-1", mode: "ack" as const, reason: "r", added_by: "a", added_at: "2026-01-01" };
    const complete = overlaySuppressions(
      aggregateFindings([{ agentId: "security-scanner", run }]),
      () => [accepted],
      "2026-12-20",
    );

    const res = await open("account=111122223333&finding=f-1");
    const query = new URL(res.headers.get("location")!).searchParams;
    const rows = (q: URLSearchParams) =>
      applyFilters(
        findingsByIds(complete, parseFindingIds(q.get(FINDING_IDS_PARAM) ?? undefined)),
        parseFindingFilters(q),
      ).map((f) => f.finding_id);
    expect(rows(query)).toEqual(["f-1"]);
    // The page hides an accepted finding unless the link asks for it.
    query.delete("showSuppressed");
    expect(rows(query)).toEqual([]);
  });

  it("answers 404 with one text for an account the login cannot see or that is not active", async () => {
    const res = await open("account=999988887777&finding=f-1");
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("This login cannot open that account.");
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it.each([
    "account=11112222333&finding=f-1",
    "account=1111222233334&finding=f-1",
    "account=11112222333a&finding=f-1",
    "finding=f-1",
    "account=111122223333",
    "account=111122223333&finding=",
  ])("answers 400 before looking anything up: %s", async (qs) => {
    const res = await open(qs);
    expect(res.status).toBe(400);
    expect(await res.text()).toBe("This link is incomplete.");
    expect(resolveTenant).not.toHaveBeenCalled();
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it("answers 404 when the login has no access at all", async () => {
    resolveTenant.mockRejectedValue(new NoAccessError());
    const res = await open("account=111122223333&finding=f-1");
    expect(res.status).toBe(404);
    expect(await res.text()).toBe("This login cannot open that account.");
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  // Next follows a redirect out of a Server Action itself, with no cookie jar, so a selection made
  // for that request would be lost and the finding would be looked up on the wrong account.
  it("answers an RSC request with an empty 204, and selects nothing", async () => {
    const url = `${BARE}/app/api/findings/open?account=111122223333&finding=f-1`;
    const res = await GET(new NextRequest(url, { headers: { RSC: "1" } }));
    expect(res.status).toBe(204);
    expect(await res.text()).toBe("");
    expect(res.headers.get("location")).toBeNull();
    expect(resolveTenant).not.toHaveBeenCalled();
    expect(listOptionsForTenant).not.toHaveBeenCalled();
    expect(setSelectedAccount).not.toHaveBeenCalled();
  });

  it("lets any other error through", async () => {
    resolveTenant.mockRejectedValue(new Error("db down"));
    await expect(open("account=111122223333&finding=f-1")).rejects.toThrow("db down");
  });
});
